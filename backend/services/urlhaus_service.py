from collections import OrderedDict
from datetime import datetime, timezone
import os
import threading
import time
import httpx


URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
DEFAULT_TIMEOUT = 5.0
CACHE_TTL_SECONDS = 300.0
MAX_CACHE_SIZE = 256
SCOPE = "malware_distribution"

_cache_lock = threading.Lock()
_urlhaus_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()


def clear_cache() -> None:
    with _cache_lock:
        _urlhaus_cache.clear()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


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
        "scope": SCOPE,
        "status": "UNAVAILABLE",
        "malicious": None,
        "threat": None,
        "url_status": None,
        "date_added": None,
        "tags": [],
        "checked_at": _utc_now_iso(),
        "cached": False,
        "cached_at": None,
        "message": message,
    }


def _get_cached(url: str) -> dict | None:
    now = time.monotonic()
    with _cache_lock:
        entry = _urlhaus_cache.get(url)
        if entry is None:
            return None
        expires_at, stored = entry
        if now >= expires_at:
            del _urlhaus_cache[url]
            return None
        _urlhaus_cache.move_to_end(url)
        result = dict(stored)
        result["cached"] = True
        result["cached_at"] = _utc_now_iso()
        return result


def _set_cached(url: str, result: dict) -> None:
    if result.get("status") not in {"FOUND", "NOT_FOUND"}:
        return
    expires_at = time.monotonic() + CACHE_TTL_SECONDS
    with _cache_lock:
        if url in _urlhaus_cache:
            _urlhaus_cache.move_to_end(url)
        _urlhaus_cache[url] = (expires_at, dict(result))
        while len(_urlhaus_cache) > MAX_CACHE_SIZE:
            _urlhaus_cache.popitem(last=False)


def lookup_url(url: str) -> dict:
    """
    Query the URLhaus lookup API for a given URL with bounded 5-minute TTL caching
    for FOUND and NOT_FOUND results. Never caches UNAVAILABLE or NOT_CONFIGURED,
    and never logs or exposes the API Auth-Key.
    """
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return {
            "provider": "URLhaus",
            "scope": SCOPE,
            "status": "NOT_CONFIGURED",
            "malicious": None,
            "threat": None,
            "url_status": None,
            "date_added": None,
            "tags": [],
            "checked_at": _utc_now_iso(),
            "cached": False,
            "cached_at": None,
            "message": "URLhaus API key is not configured. External lookup skipped.",
        }

    cached_result = _get_cached(url)
    if cached_result is not None:
        return cached_result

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
        result = {
            "provider": "URLhaus",
            "scope": SCOPE,
            "status": "FOUND",
            "malicious": True,
            "threat": payload.get("threat"),
            "url_status": payload.get("url_status"),
            "date_added": payload.get("dateadded") or payload.get("date_added"),
            "tags": tags if isinstance(tags, list) else [],
            "checked_at": _utc_now_iso(),
            "cached": False,
            "cached_at": None,
            "message": "URLhaus reported this URL as a malware-distribution resource.",
        }
        _set_cached(url, result)
        return result

    if query_status == "no_results":
        result = {
            "provider": "URLhaus",
            "scope": SCOPE,
            "status": "NOT_FOUND",
            "malicious": False,
            "threat": None,
            "url_status": None,
            "date_added": None,
            "tags": [],
            "checked_at": _utc_now_iso(),
            "cached": False,
            "cached_at": None,
            "message": "No record found in URLhaus malware database.",
        }
        _set_cached(url, result)
        return result

    return _unavailable_result("URLhaus returned an unrecognized query status.")
