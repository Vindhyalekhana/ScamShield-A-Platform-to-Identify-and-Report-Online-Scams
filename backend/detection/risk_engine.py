from backend.detection.url_analyzer import analyze_url
from backend.detection.message_analyzer import analyze_message
from backend.detection.phone_analyzer import analyze_phone
from backend.services.urlhaus_service import lookup_url


ANALYZERS = {
    "url": analyze_url,
    "message": analyze_message,
    "phone": analyze_phone,
}

MAX_EMBEDDED_URLS = 3


def _score_to_risk_level(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "MINIMAL"


def _apply_urlhaus_enrichment(response: dict, target_url: str, indicators: list) -> dict:
    external_intel = lookup_url(target_url)

    if external_intel.get("status") == "FOUND":
        threat = external_intel.get("threat")
        threat_detail = f" ({threat})" if threat else ""
        desc = f"URLhaus lists this URL as a malware-distribution resource{threat_detail}."
        if not any(ind.get("description") == desc for ind in indicators):
            indicators.append({
                "category": "external_intelligence",
                "source": external_intel.get("provider", "URLhaus"),
                "description": desc,
            })
        elevated_score = min(max(response["risk_score"] or 0, 85), 100)
        response["risk_score"] = elevated_score
        response["risk_level"] = _score_to_risk_level(elevated_score)
        response["message"] = (
            "Malware-distribution URL reported by external threat intelligence. "
            "Exercise extreme caution."
        )

    return external_intel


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
        response["external_intelligence"] = _apply_urlhaus_enrichment(
            response, target_url, normalized_indicators
        )

    # Analyze embedded URLs inside valid messages without double-counting the
    # baseline +15 embedded_url signal or visiting the URLs.
    elif input_type == "message" and response["valid"]:
        embedded_urls = []
        for ind in normalized_indicators:
            if ind.get("category") == "embedded_url":
                embedded_urls = ind.get("matched_terms", [])[:MAX_EMBEDDED_URLS]
                break

        if embedded_urls:
            max_url_score = 0
            seen_url_descriptions = set()
            selected_intel = None

            for raw_url in embedded_urls:
                url_result = analyze_url(raw_url)
                if not url_result.get("valid"):
                    continue

                max_url_score = max(max_url_score, url_result.get("risk_score", 0))
                for url_desc in url_result.get("indicators", []):
                    full_desc = f"Embedded URL ({url_result['normalized_url']}): {url_desc}"
                    if full_desc not in seen_url_descriptions:
                        seen_url_descriptions.add(full_desc)
                        normalized_indicators.append({
                            "category": "embedded_url_analysis",
                            "description": full_desc,
                        })

                intel = _apply_urlhaus_enrichment(
                    response,
                    url_result.get("normalized_url") or raw_url,
                    normalized_indicators,
                )
                if selected_intel is None or intel.get("status") == "FOUND":
                    selected_intel = intel

            # Add incremental risk from the riskiest embedded URL beyond the
            # baseline +15 already awarded for containing a URL.
            if max_url_score > 15 and response.get("risk_score") is not None:
                incremental = max_url_score - 15
                updated_score = min(response["risk_score"] + incremental, 100)
                response["risk_score"] = updated_score
                response["risk_level"] = _score_to_risk_level(updated_score)
                if updated_score >= 40 and response["message"] == "No major indicators detected by the current rules.":
                    response["message"] = "Potential scam indicators detected. Verify independently."

            response["external_intelligence"] = selected_intel

    return response
