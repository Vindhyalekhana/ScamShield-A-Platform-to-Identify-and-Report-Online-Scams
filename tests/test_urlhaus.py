from unittest.mock import MagicMock
import httpx

from backend.services import urlhaus_service
from backend.detection import risk_engine


class TestUrlhausService:
    def test_missing_api_key_returns_not_configured(self, monkeypatch):
        monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)
        result = urlhaus_service.lookup_url("https://example.com")
        assert result["provider"] == "URLhaus"
        assert result["status"] == "NOT_CONFIGURED"
        assert result["malicious"] is None

    def test_match_found_returns_structured_result(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_response.json.return_value = {
            "query_status": "ok",
            "threat": "malware_download",
            "url_status": "online",
            "dateadded": "2026-12-01 10:00:00 UTC",
            "tags": ["exe", "trojan"],
        }
        mock_post = MagicMock(return_value=mock_response)
        monkeypatch.setattr(urlhaus_service.httpx, "post", mock_post)

        result = urlhaus_service.lookup_url("http://malware.example/payload.exe")
        assert result["status"] == "FOUND"
        assert result["malicious"] is True
        assert result["threat"] == "malware_download"
        assert result["url_status"] == "online"
        assert result["date_added"] == "2026-12-01 10:00:00 UTC"
        assert result["tags"] == ["exe", "trojan"]

        # Verify Auth-Key sent via header and URL via form data
        _, kwargs = mock_post.call_args
        assert kwargs["headers"]["Auth-Key"] == "test-dummy-key"
        assert kwargs["data"] == {"url": "http://malware.example/payload.exe"}

    def test_no_results_returns_not_found(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_response.json.return_value = {"query_status": "no_results"}
        monkeypatch.setattr(urlhaus_service.httpx, "post", MagicMock(return_value=mock_response))

        result = urlhaus_service.lookup_url("https://example.com")
        assert result["status"] == "NOT_FOUND"
        assert result["malicious"] is False

    def test_timeout_returns_unavailable(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        monkeypatch.setattr(
            urlhaus_service.httpx,
            "post",
            MagicMock(side_effect=httpx.TimeoutException("Timed out")),
        )
        result = urlhaus_service.lookup_url("https://example.com")
        assert result["status"] == "UNAVAILABLE"
        assert result["malicious"] is None

    def test_connection_error_returns_unavailable(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        monkeypatch.setattr(
            urlhaus_service.httpx,
            "post",
            MagicMock(side_effect=httpx.ConnectError("Connection failed")),
        )
        result = urlhaus_service.lookup_url("https://example.com")
        assert result["status"] == "UNAVAILABLE"
        assert result["malicious"] is None

    def test_http_error_returns_unavailable(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        req = httpx.Request("POST", urlhaus_service.URLHAUS_API_URL)
        resp = httpx.Response(502, request=req)
        mock_response = MagicMock()
        mock_response.raise_for_status.side_effect = httpx.HTTPStatusError(
            "Bad Gateway", request=req, response=resp
        )
        monkeypatch.setattr(urlhaus_service.httpx, "post", MagicMock(return_value=mock_response))

        result = urlhaus_service.lookup_url("https://example.com")
        assert result["status"] == "UNAVAILABLE"
        assert result["malicious"] is None

    def test_invalid_json_returns_unavailable(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_response.json.side_effect = ValueError("Invalid JSON")
        monkeypatch.setattr(urlhaus_service.httpx, "post", MagicMock(return_value=mock_response))

        result = urlhaus_service.lookup_url("https://example.com")
        assert result["status"] == "UNAVAILABLE"
        assert result["malicious"] is None

    def test_unexpected_structure_returns_unavailable(self, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "test-dummy-key")
        mock_response = MagicMock()
        mock_response.raise_for_status.return_value = None
        mock_response.json.return_value = {"unexpected": "data"}
        monkeypatch.setattr(urlhaus_service.httpx, "post", MagicMock(return_value=mock_response))

        result = urlhaus_service.lookup_url("https://example.com")
        assert result["status"] == "UNAVAILABLE"
        assert result["malicious"] is None


class TestRiskEngineAndApiUrlhausIntegration:
    def test_url_analysis_with_positive_urlhaus_match(self, client, monkeypatch):
        monkeypatch.setenv("URLHAUS_AUTH_KEY", "secret-should-never-leak")
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "status": "FOUND",
                "malicious": True,
                "threat": "malware_download",
                "url_status": "online",
                "date_added": "2026-12-01 10:00:00 UTC",
                "tags": ["exe"],
                "message": "URLhaus reported this URL as a malware-distribution resource.",
            },
        )

        resp = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "https://clean-looking.example/file.exe"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_score"] >= 85
        assert data["risk_level"] == "HIGH"
        assert data["external_intelligence"]["status"] == "FOUND"
        assert any(ind["category"] == "external_intelligence" for ind in data["indicators"])
        assert "secret-should-never-leak" not in resp.text

    def test_url_analysis_with_no_urlhaus_match_retains_local_risk(self, client, monkeypatch):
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

        resp = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "http://192.168.1.10/login/verify"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["risk_score"] == 50
        assert data["risk_level"] == "MEDIUM"
        assert data["external_intelligence"]["status"] == "NOT_FOUND"
        assert data["external_intelligence"]["malicious"] is False

    def test_url_analysis_when_urlhaus_unavailable_still_works(self, client, monkeypatch):
        monkeypatch.setattr(
            risk_engine,
            "lookup_url",
            lambda url: {
                "provider": "URLhaus",
                "status": "UNAVAILABLE",
                "malicious": None,
                "threat": None,
                "url_status": None,
                "date_added": None,
                "tags": [],
                "message": "URLhaus lookup timed out.",
            },
        )

        resp = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "http://192.168.1.10/login/verify"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["valid"] is True
        assert data["risk_score"] == 50
        assert data["risk_level"] == "MEDIUM"
        assert data["external_intelligence"]["status"] == "UNAVAILABLE"

    def test_message_and_phone_analysis_do_not_call_urlhaus(self, client, monkeypatch):
        mock_lookup = MagicMock(side_effect=AssertionError("URLhaus must not be called"))
        monkeypatch.setattr(risk_engine, "lookup_url", mock_lookup)

        msg_resp = client.post(
            "/api/analyze",
            json={"input_type": "message", "value": "URGENT! Share your OTP immediately."},
        )
        assert msg_resp.status_code == 200
        assert msg_resp.json()["external_intelligence"] is None

        phone_resp = client.post(
            "/api/analyze",
            json={"input_type": "phone", "value": "+919876543210"},
        )
        assert phone_resp.status_code == 200
        assert phone_resp.json()["external_intelligence"] is None
        mock_lookup.assert_not_called()
