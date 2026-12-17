from backend.detection.url_analyzer import analyze_url
from backend.detection.message_analyzer import analyze_message
from backend.detection.phone_analyzer import analyze_phone
from backend.services.urlhaus_service import lookup_url


ANALYZERS = {
    "url": analyze_url,
    "message": analyze_message,
    "phone": analyze_phone,
}


def _score_to_risk_level(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "MINIMAL"


def analyze_input(input_type: str, value: str) -> dict:
    """
    Unified entry point for URL, message and phone analysis.
    """

    input_type = input_type.strip().lower()

    if input_type not in ANALYZERS:
        return {
            "valid": False,
            "input_type": input_type,
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "external_intelligence": None,
            "message": "Unsupported input type. Use url, message or phone."
        }

    if not isinstance(value, str) or not value.strip():
        return {
            "valid": False,
            "input_type": input_type,
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "external_intelligence": None,
            "message": "Input value cannot be empty."
        }

    result = ANALYZERS[input_type](value)

    # Normalize indicators into a consistent structure.
    normalized_indicators = []

    for indicator in result.get("indicators", []):
        if isinstance(indicator, str):
            normalized_indicators.append({
                "category": "url_indicator",
                "description": indicator
            })
        else:
            normalized_indicators.append(indicator)

    response = {
        "valid": result.get("valid", False),
        "input_type": input_type,
        "risk_score": result.get("risk_score"),
        "risk_level": result.get("risk_level", "UNKNOWN"),
        "indicators": normalized_indicators,
        "external_intelligence": None,
        "message": result.get("message", ""),
    }

    # Preserve additional analyzer information.
    for key, item in result.items():
        if key not in {
            "valid",
            "risk_score",
            "risk_level",
            "indicators",
            "message"
        }:
            response[key] = item

    # Enrich valid URLs with external threat intelligence (URLhaus).
    if input_type == "url" and response["valid"]:
        target_url = response.get("normalized_url") or value.strip()
        external_intel = lookup_url(target_url)
        response["external_intelligence"] = external_intel

        if external_intel.get("status") == "FOUND":
            threat = external_intel.get("threat")
            threat_detail = f" ({threat})" if threat else ""
            normalized_indicators.append({
                "category": "external_intelligence",
                "source": external_intel.get("provider", "URLhaus"),
                "description": (
                    f"URLhaus lists this URL as a malware-distribution resource{threat_detail}."
                ),
            })
            elevated_score = min(max(response["risk_score"] or 0, 85), 100)
            response["risk_score"] = elevated_score
            response["risk_level"] = _score_to_risk_level(elevated_score)
            response["message"] = (
                "Malware-distribution URL reported by external threat intelligence. "
                "Exercise extreme caution."
            )

    return response
