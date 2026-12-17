from backend import main


class TestHealthAndAnalyzeApi:
    def test_health_endpoint(self, client):
        response = client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["application"] == "ScamShield"

    def test_analyze_valid_inputs(self, client):
        url_resp = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "http://192.168.1.10/login/verify"},
        )
        assert url_resp.status_code == 200
        assert url_resp.json()["risk_score"] == 50
        assert url_resp.json()["risk_level"] == "MEDIUM"

        msg_resp = client.post(
            "/api/analyze",
            json={"input_type": "message", "value": "URGENT! Share your OTP immediately."},
        )
        assert msg_resp.status_code == 200
        assert msg_resp.json()["valid"] is True
        assert msg_resp.json()["risk_score"] >= 40

        phone_resp = client.post(
            "/api/analyze",
            json={"input_type": "phone", "value": "+919876543210"},
        )
        assert phone_resp.status_code == 200
        assert phone_resp.json()["risk_score"] is None
        assert phone_resp.json()["reputation"] == "UNVERIFIED"

    def test_analyze_negative_and_oversized_inputs(self, client):
        # Empty string rejected by Pydantic min_length=1
        assert client.post("/api/analyze", json={"input_type": "url", "value": ""}).status_code == 422

        # Unsupported input_type rejected by Literal validation
        assert client.post("/api/analyze", json={"input_type": "email", "value": "a@b.com"}).status_code == 422

        # Oversized input (> 5000 chars) rejected by Pydantic max_length=5000
        oversized = "a" * 5001
        assert client.post("/api/analyze", json={"input_type": "message", "value": oversized}).status_code == 422

        # Whitespace-only passes min_length=1 but analyzer marks invalid
        ws_resp = client.post("/api/analyze", json={"input_type": "url", "value": "   "})
        assert ws_resp.status_code == 200
        assert ws_resp.json()["valid"] is False

        # Malformed URL and invalid phone return valid=False
        bad_url = client.post("/api/analyze", json={"input_type": "url", "value": "javascript:alert(1)"})
        assert bad_url.status_code == 200
        assert bad_url.json()["valid"] is False

        bad_phone = client.post("/api/analyze", json={"input_type": "phone", "value": "abc123"})
        assert bad_phone.status_code == 200
        assert bad_phone.json()["valid"] is False


class TestReportingAndReputationApi:
    def test_create_list_and_get_url_report(self, client):
        create_resp = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://phish-test.example/login",
                "reason": "Requests banking login credentials",
            },
        )
        assert create_resp.status_code == 201
        created = create_resp.json()
        assert created["success"] is True
        report = created["report"]
        assert report["status"] == "PENDING"
        assert report["target_value"] == "http://phish-test.example/login"
        assert len(report["content_hash"]) == 64

        list_resp = client.get("/api/reports")
        assert list_resp.status_code == 200
        assert list_resp.json()["total"] == 1

        get_resp = client.get(f"/api/reports/{report['id']}")
        assert get_resp.status_code == 200
        assert get_resp.json()["id"] == report["id"]

    def test_message_report_does_not_persist_raw_content(self, client):
        secret_msg = "URGENT! Share your OTP 123456 immediately."
        resp = client.post(
            "/api/reports",
            json={
                "input_type": "message",
                "value": secret_msg,
                "reason": "Phishing SMS asking for OTP",
            },
        )
        assert resp.status_code == 201
        report = resp.json()["report"]
        assert report["target_value"] is None
        assert len(report["content_hash"]) == 64

    def test_duplicate_reports_and_validation_errors(self, client):
        payload = {
            "input_type": "phone",
            "value": "+919876543210",
            "reason": "Repeated impersonation call",
        }
        r1 = client.post("/api/reports", json=payload)
        r2 = client.post("/api/reports", json=payload)
        assert r1.status_code == 201
        assert r2.status_code == 409

        # Independent report with a distinct reason is preserved
        r3 = client.post(
            "/api/reports",
            json={
                "input_type": "phone",
                "value": "+919876543210",
                "reason": "Fake bank KYC verification call",
            },
        )
        assert r3.status_code == 201
        assert r3.json()["report"]["id"] != r1.json()["report"]["id"]

        # Invalid target value
        bad_val = client.post(
            "/api/reports",
            json={"input_type": "phone", "value": "invalid-phone", "reason": "Test reason"},
        )
        assert bad_val.status_code == 400

        # Reason too short
        short_reason = client.post(
            "/api/reports",
            json={"input_type": "phone", "value": "+919876543210", "reason": "bad"},
        )
        assert short_reason.status_code == 422

        # Non-existent report ID
        assert client.get("/api/reports/99999").status_code == 404

        # Invalid limit query parameter
        assert client.get("/api/reports?limit=0").status_code == 422
        assert client.get("/api/reports?limit=101").status_code == 422

    def test_report_reason_whitespace_and_length_validation(self, client):
        base = {"input_type": "url", "value": "http://reason-test.example"}

        # Five spaces -> 422
        assert client.post("/api/reports", json={**base, "reason": "     "}).status_code == 422
        # Empty string -> 422
        assert client.post("/api/reports", json={**base, "reason": ""}).status_code == 422
        # Four characters -> 422
        assert client.post("/api/reports", json={**base, "reason": "abcd"}).status_code == 422

        # Exactly five valid characters -> 201
        exact_resp = client.post("/api/reports", json={**base, "reason": "abcde"})
        assert exact_resp.status_code == 201
        assert exact_resp.json()["report"]["reason"] == "abcde"

        # Valid text with leading/trailing spaces -> 201, trimmed
        padded_resp = client.post("/api/reports", json={**base, "reason": "  Phishing URL  "})
        assert padded_resp.status_code == 201
        assert padded_resp.json()["report"]["reason"] == "Phishing URL"

    def test_cors_preflight_allows_patch_for_configured_origin(self, client):
        resp = client.options(
            "/api/admin/reports/1",
            headers={
                "Origin": "http://127.0.0.1:5500",
                "Access-Control-Request-Method": "PATCH",
            },
        )
        assert resp.status_code == 200
        assert "PATCH" in resp.headers.get("access-control-allow-methods", "")
        assert resp.headers.get("access-control-allow-origin") == "http://127.0.0.1:5500"

    def test_reputation_lifecycle_pending_confirmed_rejected(self, client, admin_token):
        target = "http://reputation-check.example/verify"
        # Initially no reports
        rep0 = client.get("/api/reputation/url", params={"value": target})
        assert rep0.status_code == 200
        assert rep0.json()["reputation"] == "NO_REPORTS_FOUND"

        # Submit report -> UNDER_REVIEW
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": target, "reason": "Fake verification link"},
        ).json()["report"]
        rep1 = client.get("/api/reputation/url", params={"value": target}).json()
        assert rep1["reputation"] == "UNDER_REVIEW"
        assert rep1["pending_reports"] == 1

        # Confirm report -> COMMUNITY_FLAGGED
        headers = {"X-Admin-Token": admin_token}
        mod_confirm = client.patch(
            f"/api/admin/reports/{r1['id']}",
            params={"status": "CONFIRMED"},
            headers=headers,
        )
        assert mod_confirm.status_code == 200
        rep2 = client.get("/api/reputation/url", params={"value": target}).json()
        assert rep2["reputation"] == "COMMUNITY_FLAGGED"
        assert rep2["confirmed_reports"] == 1

        # Rejected-only target -> NO_REPORTS_FOUND with rejected_reports == 1
        rejected_target = "http://false-positive.example"
        r2 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": rejected_target, "reason": "Mistaken report"},
        ).json()["report"]
        client.patch(
            f"/api/admin/reports/{r2['id']}",
            params={"status": "REJECTED"},
            headers=headers,
        )
        rep3 = client.get("/api/reputation/url", params={"value": rejected_target}).json()
        assert rep3["reputation"] == "NO_REPORTS_FOUND"
        assert rep3["rejected_reports"] == 1

        # Invalid input to reputation endpoint -> 400
        assert client.get("/api/reputation/phone", params={"value": "abc"}).status_code == 400


class TestAdminModerationAndSecurity:
    def test_admin_unconfigured_returns_503(self, client, monkeypatch):
        monkeypatch.setattr(main, "ADMIN_TOKEN", None)
        resp = client.get("/api/admin/statistics", headers={"X-Admin-Token": "anything"})
        assert resp.status_code == 503

    def test_admin_missing_and_wrong_token_return_401(self, client, admin_token):
        assert client.get("/api/admin/statistics").status_code == 401
        assert client.get("/api/admin/statistics", headers={"X-Admin-Token": "wrong-token"}).status_code == 401
        assert client.patch("/api/admin/reports/1", params={"status": "CONFIRMED"}).status_code == 401

    def test_admin_moderation_edge_cases_and_statistics(self, client, admin_token):
        headers = {"X-Admin-Token": admin_token}

        # Non-existent report
        assert client.patch(
            "/api/admin/reports/9999",
            params={"status": "CONFIRMED"},
            headers=headers,
        ).status_code == 404

        # Create two reports
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://bad1.example", "reason": "Phishing site one"},
        ).json()["report"]
        r2 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://bad2.example", "reason": "Phishing site two"},
        ).json()["report"]

        # Invalid moderation status
        assert client.patch(
            f"/api/admin/reports/{r1['id']}",
            params={"status": "DELETED"},
            headers=headers,
        ).status_code == 422

        # Confirm r1
        c1 = client.patch(
            f"/api/admin/reports/{r1['id']}",
            params={"status": "CONFIRMED"},
            headers=headers,
        )
        assert c1.status_code == 200
        assert c1.json()["report"]["status"] == "CONFIRMED"

        # Re-moderating non-pending report returns 409
        c1_again = client.patch(
            f"/api/admin/reports/{r1['id']}",
            params={"status": "REJECTED"},
            headers=headers,
        )
        assert c1_again.status_code == 409

        # Reject r2
        c2 = client.patch(
            f"/api/admin/reports/{r2['id']}",
            params={"status": "REJECTED"},
            headers=headers,
        )
        assert c2.status_code == 200
        assert c2.json()["report"]["status"] == "REJECTED"

        # Statistics reflect 1 confirmed, 1 rejected, 0 pending
        stats = client.get("/api/admin/statistics", headers=headers)
        assert stats.status_code == 200
        assert stats.json() == {
            "total_reports": 2,
            "pending_reports": 0,
            "confirmed_reports": 1,
            "rejected_reports": 1,
        }
