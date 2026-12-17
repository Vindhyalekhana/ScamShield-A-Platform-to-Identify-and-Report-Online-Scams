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


def _reconcile_score_contributions(indicators: list[dict], target_score: int) -> None:
    """
    Ensure displayed score_contribution values sum exactly to target_score.
    Preserves raw_score_contribution when proportional scaling is applied under the 100 cap.
    Uses deterministic largest-remainder (Hamilton) apportionment.
    """
    positive_indices = [
        idx for idx, ind in enumerate(indicators)
        if ind.get("score_contribution", 0) > 0
    ]
    if not positive_indices:
        return

    raw_total = sum(indicators[idx]["score_contribution"] for idx in positive_indices)
    if raw_total <= target_score:
        return

    scaled_floors = []
    remainders = []
    for idx in positive_indices:
        raw_val = indicators[idx]["score_contribution"]
        indicators[idx].setdefault("raw_score_contribution", raw_val)
        exact = (raw_val * target_score) / raw_total
        floored = int(exact)
        scaled_floors.append(floored)
        remainders.append((exact - floored, -idx, idx))

    deficit = target_score - sum(scaled_floors)
    for pos, idx in enumerate(positive_indices):
        indicators[idx]["score_contribution"] = scaled_floors[pos]

    if deficit > 0:
        remainders.sort(reverse=True)
        for _, _, idx in remainders[:deficit]:
            indicators[idx]["score_contribution"] += 1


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
        previous_score = response["risk_score"] or 0
        elevated_score = min(max(previous_score, 85), 100)
        delta = max(0, elevated_score - previous_score)

        if not any(ind.get("description") == desc for ind in indicators):
            indicators.append({
                "category": "external_intelligence",
                "source": external_intel.get("provider", "URLhaus"),
                "signal_source": "external_intelligence",
                "description": desc,
                "score_contribution": delta,
            })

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

    # Normalize indicators into a consistent structure with score contributions.
    normalized_indicators = []
    breakdown = result.get("indicator_breakdown")

    if isinstance(breakdown, list) and breakdown:
        for item in breakdown:
            normalized_indicators.append(dict(item))
    else:
        for indicator in result.get("indicators", []):
            if isinstance(indicator, str):
                normalized_indicators.append({
                    "category": "url_indicator",
                    "description": indicator,
                    "score_contribution": 0,
                    "signal_source": "local_heuristic",
                })
            else:
                normalized_indicators.append(dict(indicator))

    response = {
        "valid": result.get("valid", False),
        "input_type": input_type,
        "risk_score": result.get("risk_score"),
        "risk_level": result.get("risk_level", "UNKNOWN"),
        "indicators": normalized_indicators,
        "external_intelligence": None,
        "message": result.get("message", ""),
    }

    # Preserve additional analyzer information (excluding internal breakdown list).
    for key, item in result.items():
        if key not in {
            "valid",
            "risk_score",
            "risk_level",
            "indicators",
            "indicator_breakdown",
            "message",
        }:
            response[key] = item

    local_score_before_external = response.get("risk_score")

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
            best_url_label = None
            seen_url_descriptions = set()
            selected_intel = None

            for raw_url in embedded_urls:
                url_result = analyze_url(raw_url)
                if not url_result.get("valid"):
                    continue

                url_score = url_result.get("risk_score", 0)
                if url_score > max_url_score:
                    max_url_score = url_score
                    best_url_label = url_result["normalized_url"]

                for url_desc in url_result.get("indicators", []):
                    full_desc = f"Embedded URL ({url_result['normalized_url']}): {url_desc}"
                    if full_desc not in seen_url_descriptions:
                        seen_url_descriptions.add(full_desc)
                        normalized_indicators.append({
                            "category": "embedded_url_analysis",
                            "description": full_desc,
                            "score_contribution": 0,
                            "signal_source": "local_heuristic",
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
                prev_score = response["risk_score"]
                updated_score = min(prev_score + incremental, 100)
                actual_added = max(0, updated_score - prev_score)
                response["risk_score"] = updated_score
                response["risk_level"] = _score_to_risk_level(updated_score)
                if updated_score >= 40 and response["message"] == "No major indicators detected by the current rules.":
                    response["message"] = "Potential scam indicators detected. Verify independently."

                # Attribute actual_added to the first indicator of the riskiest embedded URL.
                if actual_added > 0 and best_url_label:
                    for ind in normalized_indicators:
                        if ind.get("category") == "embedded_url_analysis" and best_url_label in ind.get("description", ""):
                            ind["score_contribution"] = actual_added
                            break

            local_score_before_external = (
                response.get("risk_score")
                if not (selected_intel and selected_intel.get("status") == "FOUND")
                else local_score_before_external
            )
            response["external_intelligence"] = selected_intel

    if response["valid"] and response.get("risk_score") is not None:
        total_score = response["risk_score"]
        _reconcile_score_contributions(normalized_indicators, total_score)
        ext_contrib = sum(
            ind.get("score_contribution", 0)
            for ind in normalized_indicators
            if ind.get("signal_source") == "external_intelligence"
        )
        response["score_breakdown"] = {
            "local_score": max(0, total_score - ext_contrib),
            "external_score": ext_contrib,
            "total_score": total_score,
        }

    return response
