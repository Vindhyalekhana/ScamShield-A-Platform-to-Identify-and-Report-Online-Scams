import re


def analyze_phone(value: str) -> dict:
    raw_number = value.strip()

    if not raw_number:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": "Please provide a phone number."
        }

    cleaned = re.sub(r"[\s().-]", "", raw_number)

    if not re.fullmatch(r"\+?[0-9]{7,15}", cleaned):
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "indicators": [],
            "message": (
                "Invalid phone number format. Enter 7–15 digits, "
                "optionally beginning with +."
            )
        }

    return {
        "valid": True,
        "normalized_number": cleaned,
        "risk_score": None,
        "risk_level": "UNKNOWN",
        "indicators": [],
        "reputation": "UNVERIFIED",
        "message": (
            "Phone number format is valid. Its reputation has not "
            "yet been verified through community reports."
        ),
        "disclaimer": (
            "A valid phone number is not necessarily trustworthy. "
            "Format validation does not establish caller identity."
        )
    }
