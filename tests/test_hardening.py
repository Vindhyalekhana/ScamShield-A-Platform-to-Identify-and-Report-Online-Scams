from backend.database import normalize_for_hash


class TestInputNormalization:
    def test_url_normalization_preserves_paths_and_queries(self):
        h1 = normalize_for_hash("url", "https://EXAMPLE.com:443/Login?a=1")
        h2 = normalize_for_hash("url", "example.com/Login?a=1")
        assert h1 == h2

        distinct_path = normalize_for_hash("url", "https://example.com/Other?a=1")
        distinct_query = normalize_for_hash("url", "https://example.com/Login?a=2")
        distinct_port = normalize_for_hash("url", "https://example.com:8443/Login?a=1")
        assert h1 != distinct_path
        assert h1 != distinct_query
        assert h1 != distinct_port

    def test_phone_normalization_matches_across_formatting(self, client):
        r1 = client.post(
            "/api/reports",
            json={
                "input_type": "phone",
                "value": "+91 98765-43210",
                "reason": "Impersonation scam call",
            },
        )
        assert r1.status_code == 201
        assert r1.json()["report"]["target_value"] == "+91 98765-43210"

        # Same number formatted differently should match the same reputation hash
        rep = client.get("/api/reputation/phone", params={"value": "+919876543210"})
        assert rep.status_code == 200
        assert rep.json()["total_reports"] == 1
        assert rep.json()["reputation"] == "UNDER_REVIEW"

        # Duplicate report with different formatting + same reason is blocked
        r2 = client.post(
            "/api/reports",
            json={
                "input_type": "phone",
                "value": "+919876543210",
                "reason": "Impersonation scam call",
            },
        )
        assert r2.status_code == 409


class TestRateLimitingAndPrivacy:
    def test_analyze_rate_limit_returns_429(self, client, monkeypatch):
        monkeypatch.setenv("ANALYZE_RATE_LIMIT", "2")
        monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")

        for _ in range(2):
            resp = client.post(
                "/api/analyze",
                json={"input_type": "message", "value": "Hello world"},
            )
            assert resp.status_code == 200

        blocked = client.post(
            "/api/analyze",
            json={"input_type": "message", "value": "Hello world"},
        )
        assert blocked.status_code == 429
        assert "retry-after" in blocked.headers

    def test_report_rate_limit_returns_429_and_admin_remains_accessible(
        self, client, admin_token, monkeypatch
    ):
        monkeypatch.setenv("REPORT_RATE_LIMIT", "1")
        monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")

        ok_resp = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://limit-one.example",
                "reason": "First phishing report",
            },
        )
        assert ok_resp.status_code == 201

        blocked = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://limit-two.example",
                "reason": "Second phishing report",
            },
        )
        assert blocked.status_code == 429

        admin_resp = client.get(
            "/api/admin/statistics",
            headers={"X-Admin-Token": admin_token},
        )
        assert admin_resp.status_code == 200

    def test_report_reason_redacts_pii(self, client):
        resp = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://pii-test.example",
                "reason": "Contacted victim@example.com for account 1234567890",
            },
        )
        assert resp.status_code == 201
        reason = resp.json()["report"]["reason"]
        assert "victim@example.com" not in reason
        assert "1234567890" not in reason
        assert "[REDACTED_EMAIL]" in reason
        assert "[REDACTED_NUMBER]" in reason


class TestModerationAuditLog:
    def test_audit_log_records_moderation_and_requires_admin(self, client, admin_token):
        # Public/unauthorized access blocked
        assert client.get("/api/admin/audit-logs").status_code == 401

        report = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://audit-test.example",
                "reason": "Suspicious login portal",
            },
        ).json()["report"]

        headers = {"X-Admin-Token": admin_token}
        mod = client.patch(
            f"/api/admin/reports/{report['id']}",
            params={"status": "CONFIRMED"},
            headers=headers,
        )
        assert mod.status_code == 200

        audit_resp = client.get("/api/admin/audit-logs", headers=headers)
        assert audit_resp.status_code == 200
        data = audit_resp.json()
        assert data["total"] == 1
        entry = data["audit_logs"][0]
        assert entry["report_id"] == report["id"]
        assert entry["action"] == "CONFIRMED"
        assert entry["created_at"]
        assert admin_token not in audit_resp.text
