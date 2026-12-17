from backend.detection.url_analyzer import analyze_url
from backend.detection.message_analyzer import analyze_message
from backend.detection.phone_analyzer import analyze_phone
from backend.detection.risk_engine import analyze_input


class TestUrlAnalyzer:
    def test_valid_https_url_minimal_risk(self):
        result = analyze_url("https://example.com/about")
        assert result["valid"] is True
        assert result["risk_score"] == 0
        assert result["risk_level"] == "MINIMAL"
        assert result["indicators"] == []

    def test_adds_https_scheme_when_missing(self):
        result = analyze_url("example.com/home")
        assert result["valid"] is True
        assert result["normalized_url"] == "https://example.com/home"

    def test_http_ip_and_suspicious_terms_medium_risk(self):
        result = analyze_url("http://192.168.1.10/login/verify")
        assert result["valid"] is True
        assert result["risk_score"] == 50
        assert result["risk_level"] == "MEDIUM"
        assert len(result["indicators"]) == 3

    def test_high_risk_url_with_multiple_signals_capped_at_100(self):
        long_path = "/login/verify/account/wallet/update/" + ("a" * 80)
        url = f"http://user:pass@192.168.1.1:8080{long_path}"
        result = analyze_url(url)
        assert result["valid"] is True
        assert result["risk_score"] <= 100
        assert result["risk_level"] == "HIGH"

    def test_shortener_and_punycode_and_deep_subdomain(self):
        short_res = analyze_url("https://bit.ly/3xyz")
        assert short_res["valid"] is True
        assert any("shortening" in ind.lower() for ind in short_res["indicators"])

        puny_res = analyze_url("https://a.b.c.d.xn--p1ai/claim")
        assert puny_res["valid"] is True
        assert any("punycode" in ind.lower() for ind in puny_res["indicators"])
        assert any("subdomain" in ind.lower() for ind in puny_res["indicators"])

    def test_empty_and_whitespace_urls_rejected(self):
        assert analyze_url("")["valid"] is False
        assert analyze_url("   ")["valid"] is False
        assert analyze_url("https://example.com/my page")["valid"] is False

    def test_malformed_and_unsupported_schemes_rejected(self):
        assert analyze_url("javascript:alert(1)")["valid"] is False
        assert analyze_url("ftp://files.example.com")["valid"] is False
        assert analyze_url("http://")["valid"] is False
        assert analyze_url("http://example.com:99999")["valid"] is False


class TestMessageAnalyzer:
    def test_benign_message_minimal_risk(self):
        result = analyze_message("Hi, let us meet for coffee at 4 PM tomorrow.")
        assert result["valid"] is True
        assert result["risk_score"] == 0
        assert result["risk_level"] == "MINIMAL"
        assert result["indicators"] == []

    def test_phishing_message_high_risk(self):
        msg = (
            "URGENT! Your bank account will be blocked. "
            "Share your OTP immediately and pay now: http://fake-bank.example"
        )
        result = analyze_message(msg)
        assert result["valid"] is True
        assert result["risk_score"] == 75
        assert result["risk_level"] == "HIGH"
        categories = {ind["category"] for ind in result["indicators"]}
        assert {"urgency", "credential_request", "financial_request", "embedded_url"} <= categories

    def test_impersonation_category_detected(self):
        result = analyze_message("This is customer support from the income tax department.")
        assert result["valid"] is True
        assert any(ind["category"] == "impersonation" for ind in result["indicators"])

    def test_empty_message_rejected(self):
        assert analyze_message("")["valid"] is False
        assert analyze_message("   \n\t  ")["valid"] is False


class TestPhoneAnalyzer:
    def test_valid_international_and_formatted_numbers(self):
        for raw, expected in [
            ("+919876543210", "+919876543210"),
            ("+1 (415) 555-0199", "+14155550199"),
            ("9876543210", "9876543210"),
        ]:
            result = analyze_phone(raw)
            assert result["valid"] is True
            assert result["normalized_number"] == expected
            assert result["risk_score"] is None
            assert result["risk_level"] == "UNKNOWN"
            assert result["reputation"] == "UNVERIFIED"

    def test_invalid_phone_numbers_rejected(self):
        for invalid in ["", "   ", "abc123", "123456", "+" + "1" * 16, "123-456-7890 ext 1"]:
            result = analyze_phone(invalid)
            assert result["valid"] is False
            assert result["risk_score"] == 0
            assert result["risk_level"] == "UNKNOWN"


class TestRiskEngine:
    def test_routes_url_message_and_phone(self):
        url_res = analyze_input("url", "http://192.168.1.10/login/verify")
        assert url_res["valid"] is True
        assert url_res["input_type"] == "url"
        assert url_res["risk_score"] == 50
        assert all(isinstance(ind, dict) for ind in url_res["indicators"])

        msg_res = analyze_input("MESSAGE", "Share your OTP immediately!")
        assert msg_res["valid"] is True
        assert msg_res["input_type"] == "message"
        assert msg_res["risk_score"] == 40

        phone_res = analyze_input("phone", "+919876543210")
        assert phone_res["valid"] is True
        assert phone_res["risk_score"] is None
        assert phone_res["reputation"] == "UNVERIFIED"

    def test_unsupported_type_and_empty_value(self):
        bad_type = analyze_input("email", "user@example.com")
        assert bad_type["valid"] is False
        assert bad_type["risk_score"] is None
        assert bad_type["risk_level"] == "UNKNOWN"

        empty_val = analyze_input("url", "   ")
        assert empty_val["valid"] is False
        assert empty_val["risk_score"] is None
