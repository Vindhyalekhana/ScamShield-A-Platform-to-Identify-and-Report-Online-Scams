from unittest.mock import MagicMock

from backend.database import normalize_for_hash
from backend.detection import risk_engine
from backend.detection.message_analyzer import analyze_message


class TestMessageBoundaryAndEmbeddedUrls:
    def test_substring_false_positives_do_not_trigger_credential_request(self):
        benign = "I was shopping and sharing my opinion about what is happening tomorrow."
        result = analyze_message(benign)
        assert result["valid"] is True
        assert result["risk_score"] == 0
        assert result["risk_level"] == "MINIMAL"
        assert result["indicators"] == []

    def test_exact_word_pin_and_multiword_phrases_still_detected(self):
        msg = "Urgent: your account will be blocked. Share your PIN and one time password."
        result = analyze_message(msg)
        categories = {ind["category"] for ind in result["indicators"]}
        assert {"urgency", "credential_request", "impersonation"} <= categories
        assert result["risk_score"] >= 55

    def test_embedded_risky_url_is_analyzed_and_enriched(self, client, monkeypatch):
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "status": "NOT_FOUND",
                "malicious": False,
                "threat": None,
                "url_status": None,
                "date_added": None,
                "tags": [],
                "message": "No record found in URLhaus malware database.",
            },
        )
        # Benign-looking text except for a high-risk embedded IP+HTTP+login+verify URL (score 50)
        resp = client.post(
            "/api/analyze",
            json={
                "input_type": "message",
                "value": "Check this link: http://192.168.1.10/login/verify.",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["valid"] is True
        # Baseline 15 + incremental (50 - 15) = 50 (no double counting)
        assert data["risk_score"] == 50
        assert data["risk_level"] == "MEDIUM"
        categories = {ind["category"] for ind in data["indicators"]}
        assert "embedded_url_analysis" in categories
        assert data["external_intelligence"]["status"] == "NOT_FOUND"

    def test_embedded_url_limited_to_max_and_urlhaus_match_elevates_score(self, client, monkeypatch):
        mock_lookup = MagicMock(
            return_value={
                "provider": "URLhaus",
                "status": "FOUND",
                "malicious": True,
                "threat": "malware_download",
                "url_status": "online",
                "date_added": "2026-12-01",
                "tags": ["exe"],
                "message": "Malware URL",
            }
        )
        monkeypatch.setattr(risk_engine, "lookup_url", mock_lookup)

        msg = (
            "Links: https://one.example https://two.example "
            "https://three.example https://four.example"
        )
        resp = client.post("/api/analyze", json={"input_type": "message", "value": msg})
        assert resp.status_code == 200
        data = resp.json()
        assert mock_lookup.call_count == risk_engine.MAX_EMBEDDED_URLS
        assert data["risk_score"] >= 85
        assert data["risk_level"] == "HIGH"


class TestRootUrlNormalizationAndAdminSecurity:
    def test_root_url_trailing_slash_normalizes_identically(self, client):
        assert normalize_for_hash("url", "https://example.com") == normalize_for_hash(
            "url", "https://example.com/"
        )
        # Distinct subpath remains distinct
        assert normalize_for_hash("url", "https://example.com") != normalize_for_hash(
            "url", "https://example.com/login"
        )

        r1 = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "https://root-norm.example",
                "reason": "Root URL phishing test",
            },
        )
        assert r1.status_code == 201

        rep = client.get("/api/reputation/url", params={"value": "https://root-norm.example/"})
        assert rep.status_code == 200
        assert rep.json()["total_reports"] == 1

    def test_admin_auth_rate_limit_blocks_repeated_failures(self, client, admin_token, monkeypatch):
        monkeypatch.setenv("ADMIN_AUTH_MAX_FAILURES", "2")
        monkeypatch.setenv("ADMIN_AUTH_WINDOW_SECONDS", "60")

        # Valid auth does not consume failure allowance
        ok = client.get("/api/admin/statistics", headers={"X-Admin-Token": admin_token})
        assert ok.status_code == 200

        assert client.get("/api/admin/statistics", headers={"X-Admin-Token": "wrong-1"}).status_code == 401
        assert client.get("/api/admin/statistics", headers={"X-Admin-Token": "wrong-2"}).status_code == 401

        blocked = client.get("/api/admin/statistics", headers={"X-Admin-Token": admin_token})
        assert blocked.status_code == 429
        assert "retry-after" in blocked.headers

    def test_cors_preflight_allows_x_admin_token_header(self, client):
        resp = client.options(
            "/api/admin/statistics",
            headers={
                "Origin": "http://127.0.0.1:5500",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-Admin-Token",
            },
        )
        assert resp.status_code == 200
        allow_headers = resp.headers.get("access-control-allow-headers", "").lower()
        assert "x-admin-token" in allow_headers


class TestPublicStatisticsAndReportFilters:
    def test_public_statistics_and_report_filters_without_pii(self, client, admin_token):
        headers = {"X-Admin-Token": admin_token}
        r_url = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://filter-one.example/login",
                "reason": "Phishing login page",
            },
        ).json()["report"]
        client.post(
            "/api/reports",
            json={
                "input_type": "phone",
                "value": "+919876543210",
                "reason": "Scam support call",
            },
        )
        client.post(
            "/api/reports",
            json={
                "input_type": "message",
                "value": "Share your OTP immediately",
                "reason": "OTP theft SMS",
            },
        )
        client.patch(f"/api/admin/reports/{r_url['id']}", params={"status": "CONFIRMED"}, headers=headers)

        pub = client.get("/api/statistics/public")
        assert pub.status_code == 200
        stats = pub.json()
        assert stats["total_reports"] == 3
        assert stats["by_status"] == {"PENDING": 2, "CONFIRMED": 1, "REJECTED": 0}
        assert stats["by_type"] == {"url": 1, "phone": 1, "message": 1}
        assert len(stats["by_date"]) == 1
        assert stats["by_date"][0]["count"] == 3
        # Ensure no PII / targets / reasons leak in public statistics
        assert "filter-one.example" not in pub.text
        assert "9876543210" not in pub.text
        assert "Phishing login page" not in pub.text

        confirmed_only = client.get("/api/reports", params={"status": "CONFIRMED"})
        assert confirmed_only.status_code == 200
        assert confirmed_only.json()["total"] == 1
        assert confirmed_only.json()["reports"][0]["id"] == r_url["id"]

        phone_only = client.get("/api/reports", params={"input_type": "phone"})
        assert phone_only.status_code == 200
        assert phone_only.json()["total"] == 1
        assert phone_only.json()["reports"][0]["input_type"] == "phone"

        bad_filter = client.get("/api/reports", params={"status": "INVALID"})
        assert bad_filter.status_code == 422
