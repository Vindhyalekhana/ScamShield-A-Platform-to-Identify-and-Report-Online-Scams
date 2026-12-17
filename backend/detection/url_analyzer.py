import ipaddress
import re
from urllib.parse import urlparse


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
}

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "account", "secure",
    "update", "banking", "password", "wallet",
    "claim", "reward", "prize", "payment", "kyc",
}


def analyze_url(value: str) -> dict:
    raw_url = value.strip()

    if not raw_url:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": "Please provide a URL."
        }

    if any(char.isspace() for char in raw_url):
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": "The URL contains whitespace."
        }

    normalized_url = raw_url

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", normalized_url):
        normalized_url = "https://" + normalized_url

    parsed = urlparse(normalized_url)

    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": "Invalid or unsupported URL."
        }

    hostname = parsed.hostname.lower()
    indicators = []
    indicator_breakdown = []
    score = 0

    def add_indicator(desc: str, points: int) -> None:
        nonlocal score
        score += points
        indicators.append(desc)
        indicator_breakdown.append({
            "category": "url_indicator",
            "description": desc,
            "score_contribution": points,
            "signal_source": "local_heuristic",
        })

    if parsed.scheme == "http":
        add_indicator("Uses unencrypted HTTP.", 15)

    try:
        ipaddress.ip_address(hostname)
        add_indicator("Uses an IP address instead of a domain name.", 25)
    except ValueError:
        pass

    if parsed.username or parsed.password:
        add_indicator("Contains embedded credentials in the URL.", 25)

    if "xn--" in hostname:
        add_indicator("Contains a punycode-encoded domain.", 20)

    if hostname in SHORTENERS:
        add_indicator("Uses a known URL shortening service.", 20)

    if len(hostname.split(".")) > 4:
        add_indicator("Contains an unusually deep subdomain structure.", 15)

    matched_keywords = [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if keyword in (parsed.path + "?" + parsed.query).lower()
    ]

    if matched_keywords:
        keyword_score = min(len(matched_keywords) * 5, 20)
        add_indicator(
            "Contains potentially suspicious URL terms: " + ", ".join(matched_keywords),
            keyword_score,
        )

    if len(normalized_url) > 100:
        add_indicator("Unusually long URL.", 10)

    try:
        port = parsed.port
        if port and port not in {80, 443}:
            add_indicator("Uses a non-standard port.", 10)
    except ValueError:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": "Invalid port in URL."
        }

    score = min(score, 100)

    if score >= 70:
        risk_level = "HIGH"
    elif score >= 40:
        risk_level = "MEDIUM"
    elif score >= 15:
        risk_level = "LOW"
    else:
        risk_level = "MINIMAL"

    return {
        "valid": True,
        "normalized_url": normalized_url,
        "risk_score": score,
        "risk_level": risk_level,
        "indicators": indicators,
        "indicator_breakdown": indicator_breakdown,
        "message": (
            "Potentially risky URL. Exercise caution."
            if score >= 40
            else "No major indicators detected by the current rules."
        ),
        "disclaimer": (
            "This is a heuristic assessment, not proof that a URL is "
            "safe or malicious. The URL has not been visited."
        )
    }
