import os
import httpx


URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
DEFAULT_TIMEOUT = 5.0


def _get_timeout() -> float:
    raw_timeout = os.getenv("URLHAUS_TIMEOUT", str(DEFAULT_TIMEOUT)).strip()
    try:
        parsed = float(raw_timeout)
        return parsed if parsed > 0 else DEFAULT_TIMEOUT
    except ValueError:
        return DEFAULT_TIMEOUT


def _unavailable_result(message: str) -> dict:
    return {
        "provider": "URLhaus",
        "status": "UNAVAILABLE",
        "malicious": None,
        "threat": None,
        "url_status": None,
        "date_added": None,
        "tags": [],
        "message": message,
    }


def lookup_url(url: str) -> dict:
    """
    Query the URLhaus lookup API for a given URL.
    Never logs or exposes the API Auth-Key.
    """
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return {
            "provider": "URLhaus",
            "status": "NOT_CONFIGURED",
            "malicious": None,
            "threat": None,
            "url_status": None,
            "date_added": None,
            "tags": [],
            "message": "URLhaus API key is not configured. External lookup skipped.",
        }

    timeout = _get_timeout()

    try:
        response = httpx.post(
            URLHAUS_API_URL,
            data={"url": url},
            headers={"Auth-Key": auth_key},
            timeout=timeout,
        )
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return _unavailable_result("URLhaus lookup timed out.")
    except httpx.HTTPStatusError as exc:
        return _unavailable_result(
            f"URLhaus API returned HTTP {exc.response.status_code}."
        )
    except httpx.RequestError:
        return _unavailable_result("Unable to reach URLhaus service.")
    except ValueError:
        return _unavailable_result("URLhaus returned an invalid JSON response.")

    if not isinstance(payload, dict) or "query_status" not in payload:
        return _unavailable_result("URLhaus returned an unexpected response structure.")

    query_status = payload.get("query_status")

    if query_status == "ok":
        tags = payload.get("tags")
        return {
            "provider": "URLhaus",
            "status": "FOUND",
            "malicious": True,
            "threat": payload.get("threat"),
            "url_status": payload.get("url_status"),
            "date_added": payload.get("dateadded") or payload.get("date_added"),
            "tags": tags if isinstance(tags, list) else [],
            "message": "URLhaus reported this URL as a malware-distribution resource.",
        }

    if query_status == "no_results":
        return {
            "provider": "URLhaus",
            "status": "NOT_FOUND",
            "malicious": False,
            "threat": None,
            "url_status": None,
            "date_added": None,
            "tags": [],
            "message": "No record found in URLhaus malware database.",
        }

    return _unavailable_result("URLhaus returned an unrecognized query status.")
