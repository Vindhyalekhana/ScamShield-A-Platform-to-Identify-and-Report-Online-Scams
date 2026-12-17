import re


PATTERNS = {
    "urgency": {
        "keywords": [
            "immediately", "urgent", "act now", "limited time",
            "account suspended", "account blocked", "expires today",
            "within 24 hours"
        ],
        "score": 15,
        "description": "Uses urgency or pressure tactics."
    },
    "credential_request": {
        "keywords": [
            "password", "otp", "one time password", "pin",
            "cvv", "login credentials", "verification code"
        ],
        "score": 25,
        "description": "Mentions sensitive authentication information."
    },
    "financial_request": {
        "keywords": [
            "send money", "transfer money", "bank details",
            "payment required", "claim your refund", "pay now",
            "processing fee", "upi payment"
        ],
        "score": 20,
        "description": "Contains potentially suspicious financial requests."
    },
    "impersonation": {
        "keywords": [
            "customer support", "bank official", "government officer",
            "income tax department", "police department",
            "your account will be blocked"
        ],
        "score": 15,
        "description": "May involve impersonation of an organisation or authority."
    }
}

# Precompile boundary-aware regexes so short tokens (e.g. "pin") do not
# false-match inside unrelated words (e.g. "shopping", "opinion", "happening").
COMPILED_PATTERNS = {
    category: {
        **config,
        "matchers": [
            (keyword, re.compile(rf"\b{re.escape(keyword)}\b", re.IGNORECASE))
            for keyword in config["keywords"]
        ],
    }
    for category, config in PATTERNS.items()
}

URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+",
    re.IGNORECASE
)


def _clean_extracted_url(raw_url: str) -> str:
    return raw_url.rstrip(".,;:!?)\"'")


def analyze_message(value: str) -> dict:
    message = value.strip()

    if not message:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": "Please provide a message."
        }

    indicators = []
    score = 0

    for category, config in COMPILED_PATTERNS.items():
        matched = [
            keyword
            for keyword, pattern in config["matchers"]
            if pattern.search(message)
        ]

        if matched:
            score += config["score"]
            indicators.append({
                "category": category,
                "description": config["description"],
                "matched_terms": matched,
                "score_contribution": config["score"],
                "signal_source": "local_heuristic",
            })

    raw_urls = URL_PATTERN.findall(message)
    detected_urls = []
    seen_urls = set()
    for raw_url in raw_urls:
        cleaned = _clean_extracted_url(raw_url)
        if cleaned and cleaned not in seen_urls:
            seen_urls.add(cleaned)
            detected_urls.append(cleaned)

    if detected_urls:
        score += 15
        indicators.append({
            "category": "embedded_url",
            "description": "Message contains one or more URLs.",
            "matched_terms": detected_urls,
            "score_contribution": 15,
            "signal_source": "local_heuristic",
        })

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
        "risk_score": score,
        "risk_level": risk_level,
        "indicators": indicators,
        "message": (
            "Potential scam indicators detected. Verify independently."
            if score >= 40
            else "No major indicators detected by the current rules."
        ),
        "disclaimer": (
            "This is a heuristic assessment. Context matters, and "
            "the result does not prove that a message is fraudulent."
        )
    }
