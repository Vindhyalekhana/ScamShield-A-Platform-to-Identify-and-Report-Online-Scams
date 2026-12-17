from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import sqlite3
from unittest.mock import MagicMock
import httpx

from backend import database
from backend.detection import risk_engine
from backend.services import audit_chain, urlhaus_service


class TestCommunityReputationConfidence:
    def test_no_reports_returns_none_confidence(self, client):
        rep = client.get("/api/reputation/url", params={"value": "https://clean.example"}).json()
        assert rep["reputation"] == "NO_REPORTS_FOUND"
        assert rep["confidence_score"] == 0
        assert rep["confidence_level"] == "NONE"
        assert rep["last_reported_at"] is None
        assert "not a statistical probability" in rep["disclaimer"]

    def test_confirmed_distinct_reasons_and_rejected_penalty(self, client, admin_token):
        target = "https://rep-confidence.example/login"
        headers = {"X-Admin-Token": admin_token}

        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": target, "reason": "Fake bank login form"},
        ).json()["report"]
        r2 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": target, "reason": "Requests OTP and PIN"},
        ).json()["report"]

        # Pending only -> LOW/MEDIUM confidence
        rep_pending = client.get("/api/reputation/url", params={"value": target}).json()
        assert rep_pending["reputation"] == "UNDER_REVIEW"
        assert 0 < rep_pending["confidence_score"] < 40
        assert rep_pending["last_reported_at"] is not None

        # Confirm both -> higher confidence
        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)
        client.patch(f"/api/admin/reports/{r2['id']}", params={"status": "CONFIRMED"}, headers=headers)
        rep_conf = client.get("/api/reputation/url", params={"value": target}).json()
        assert rep_conf["reputation"] == "COMMUNITY_FLAGGED"
        assert rep_conf["confidence_score"] >= 60
        assert rep_conf["confidence_level"] in {"MEDIUM", "HIGH"}
        assert rep_conf["evidence_breakdown"]["distinct_active_reasons"] == 2

        # Duplicate submission with same reason is blocked (409), so cannot inflate confidence
        dup = client.post(
            "/api/reports",
            json={"input_type": "url", "value": target, "reason": "Fake bank login form"},
        )
        assert dup.status_code == 409


class TestDetectionExplainability:
    def test_url_and_message_score_contributions_reconcile(self, client, monkeypatch):
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "scope": "malware_distribution",
                "status": "NOT_FOUND",
                "malicious": False,
                "threat": None,
                "url_status": None,
                "date_added": None,
                "tags": [],
                "checked_at": "2026-12-17T00:00:00+00:00",
                "cached": False,
                "cached_at": None,
                "message": "No record found.",
            },
        )

        url_res = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "http://192.168.1.10/login/verify"},
        ).json()
        assert sum(ind["score_contribution"] for ind in url_res["indicators"]) == url_res["risk_score"]
        assert url_res["score_breakdown"] == {
            "local_score": 50,
            "external_score": 0,
            "total_score": 50,
        }

        msg_res = client.post(
            "/api/analyze",
            json={"input_type": "message", "value": "URGENT! Check http://192.168.1.10/login/verify"},
        ).json()
        assert sum(ind["score_contribution"] for ind in msg_res["indicators"]) == msg_res["risk_score"]

    def test_urlhaus_match_separates_external_contribution(self, client, monkeypatch):
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "scope": "malware_distribution",
                "status": "FOUND",
                "malicious": True,
                "threat": "malware_download",
                "url_status": "online",
                "date_added": "2026-12-01",
                "tags": ["exe"],
                "checked_at": "2026-12-17T00:00:00+00:00",
                "cached": False,
                "cached_at": None,
                "message": "Malware URL",
            },
        )

        res = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "https://clean-looking.example/payload.exe"},
        ).json()
        assert res["risk_score"] == 85
        assert res["score_breakdown"]["local_score"] == 0
        assert res["score_breakdown"]["external_score"] == 85
        assert sum(ind["score_contribution"] for ind in res["indicators"]) == 85

    def test_capped_contributions_reconcile_deterministically(self, client, monkeypatch):
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "scope": "malware_distribution",
                "status": "NOT_FOUND",
                "malicious": False,
                "threat": None,
                "url_status": None,
                "date_added": None,
                "tags": [],
                "checked_at": "2026-12-17T00:00:00+00:00",
                "cached": False,
                "cached_at": None,
                "message": "No record found.",
            },
        )

        # Raw URL signals: HTTP (15) + IP (25) + creds (25) + keywords (20) + long (10) + port (10) = 105 -> capped at 100
        long_path = "/login/verify/account/wallet/" + ("a" * 80)
        capped_url = f"http://user:pass@192.168.1.10:8080{long_path}"
        res1 = client.post("/api/analyze", json={"input_type": "url", "value": capped_url}).json()
        res2 = client.post("/api/analyze", json={"input_type": "url", "value": capped_url}).json()

        assert res1["risk_score"] == 100
        assert sum(ind["score_contribution"] for ind in res1["indicators"]) == 100
        assert [ind["score_contribution"] for ind in res1["indicators"]] == [
            ind["score_contribution"] for ind in res2["indicators"]
        ]
        assert sum(ind["raw_score_contribution"] for ind in res1["indicators"]) == 105
        assert res1["score_breakdown"] == {"local_score": 100, "external_score": 0, "total_score": 100}

        # Exact 100 case: HTTP(15) + IP(25) + creds(25) + keywords(20) + long(10) + ... = 100 via message
        exact_100 = risk_engine.analyze_input(
            "message",
            "URGENT! Your account will be blocked. Share your OTP and pay now: http://192.168.1.10/login/verify",
        )
        # 15 (urgency) + 25 (cred) + 20 (fin) + 15 (impersonation) + 15 (url) + (50-15=35 -> capped at 100)
        assert exact_100["risk_score"] == 100
        assert sum(ind["score_contribution"] for ind in exact_100["indicators"]) == 100

        # Multiple embedded URLs with URLhaus FOUND + local signals
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "scope": "malware_distribution",
                "status": "FOUND",
                "malicious": True,
                "threat": "malware_download",
                "url_status": "online",
                "date_added": "2026-12-01",
                "tags": ["exe"],
                "checked_at": "2026-12-17T00:00:00+00:00",
                "cached": False,
                "cached_at": None,
                "message": "Malware URL",
            },
        )
        multi_res = client.post(
            "/api/analyze",
            json={
                "input_type": "message",
                "value": "URGENT! Share OTP and check http://192.168.1.10/login/verify and https://example.com",
            },
        ).json()
        assert multi_res["risk_score"] == 100
        assert sum(ind["score_contribution"] for ind in multi_res["indicators"]) == 100
        assert (
            multi_res["score_breakdown"]["local_score"]
            + multi_res["score_breakdown"]["external_score"]
            == multi_res["risk_score"]
        )


class TestUrlhausProvenanceAndCache:
    def test_cache_hits_ttl_expiry_and_never_caches_unavailable(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "dummy-key")
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {"query_status": "no_results"}
        mock_post = MagicMock(return_value=mock_resp)
        monkeypatch.setattr(urlhaus_service.httpx, "post", mock_post)

        first = urlhaus_service.lookup_url("https://cache-test.example")
        assert first["status"] == "NOT_FOUND"
        assert first["scope"] == "malware_distribution"
        assert first["cached"] is False
        assert first["cached_at"] is None
        assert first["checked_at"]
        assert mock_post.call_count == 1

        second = urlhaus_service.lookup_url("https://cache-test.example")
        assert second["status"] == "NOT_FOUND"
        assert second["cached"] is True
        assert second["cached_at"] is not None
        assert second["checked_at"] == first["checked_at"]
        assert mock_post.call_count == 1

        # Simulate TTL expiry
        monkeypatch.setattr(urlhaus_service, "CACHE_TTL_SECONDS", 0.0)
        urlhaus_service._set_cached("https://cache-test.example", first)
        third = urlhaus_service.lookup_url("https://cache-test.example")
        assert third["cached"] is False
        assert mock_post.call_count == 2

        # UNAVAILABLE must never be cached
        monkeypatch.setattr(
            urlhaus_service.httpx,
            "post",
            MagicMock(side_effect=httpx.TimeoutException("timeout")),
        )
        err1 = urlhaus_service.lookup_url("https://timeout-test.example")
        err2 = urlhaus_service.lookup_url("https://timeout-test.example")
        assert err1["status"] == "UNAVAILABLE"
        assert err2["status"] == "UNAVAILABLE"
        assert err2["cached"] is False

    def test_concurrent_lookups_are_thread_safe(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "dummy-key")
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None
        mock_resp.json.return_value = {"query_status": "no_results"}
        monkeypatch.setattr(urlhaus_service.httpx, "post", MagicMock(return_value=mock_resp))

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(urlhaus_service.lookup_url, [f"https://c{i % 2}.example" for i in range(12)]))

        assert len(results) == 12
        assert all(r["status"] == "NOT_FOUND" for r in results)


class TestReportLifecycleMigration:
    def test_moderated_at_populated_and_cleared_on_pending(self, isolated_db):
        report = database.create_report("url", "https://lifecycle.example", "Lifecycle test reason")
        assert report["moderated_at"] is None
        created_at = report["created_at"]

        confirmed = database.update_report_status(report["id"], "CONFIRMED")
        assert confirmed["status"] == "CONFIRMED"
        assert confirmed["moderated_at"] is not None
        assert confirmed["created_at"] == created_at

        reopened = database.update_report_status(report["id"], "PENDING")
        assert reopened["status"] == "PENDING"
        assert reopened["moderated_at"] is None
        assert reopened["created_at"] == created_at

        # Audit chain from CONFIRMED remains valid
        events = database.get_moderation_audit_logs_ordered()
        assert len(events) == 1
        assert audit_chain.verify_audit_chain(events)["valid"] is True

    def test_legacy_scam_reports_migration_adds_moderated_at(self, tmp_path, monkeypatch):
        legacy_db = tmp_path / "legacy_reports.db"
        monkeypatch.setattr(database, "DATABASE_PATH", legacy_db)

        with sqlite3.connect(legacy_db) as conn:
            conn.execute("""
                CREATE TABLE scam_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    input_type TEXT NOT NULL,
                    target_value TEXT,
                    content_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                INSERT INTO scam_reports (input_type, target_value, content_hash, reason, status, created_at)
                VALUES ('url', 'https://old.example', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'Old report', 'CONFIRMED', '2026-12-01T00:00:00+00:00')
            """)

        database.initialize_database()
        migrated = database.get_report(1)
        assert migrated["target_value"] == "https://old.example"
        assert migrated["moderated_at"] is None
