import hashlib
import json


GENESIS_HASH = "0" * 64


def build_canonical_event(
    event_id: int,
    report_id: int,
    action: str,
    timestamp: str,
    previous_hash: str,
) -> dict:
    """
    Build a deterministic, PII-free canonical audit event payload.
    """
    return {
        "event_id": int(event_id),
        "report_id": int(report_id),
        "action": str(action),
        "timestamp": str(timestamp),
        "previous_hash": str(previous_hash),
    }


def serialize_canonical_event(canonical_event: dict) -> str:
    """Deterministically serialize a canonical audit event to compact JSON."""
    return json.dumps(canonical_event, sort_keys=True, separators=(",", ":"))


def compute_event_hash(
    event_id: int,
    report_id: int,
    action: str,
    timestamp: str,
    previous_hash: str,
) -> str:
    """Compute SHA-256 hex digest of the canonical audit event."""
    canonical = build_canonical_event(
        event_id=event_id,
        report_id=report_id,
        action=action,
        timestamp=timestamp,
        previous_hash=previous_hash,
    )
    serialized = serialize_canonical_event(canonical)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def verify_audit_chain(events: list[dict]) -> dict:
    """
    Independently verify the integrity and ordering of an audit hash chain.
    Detects modified events, missing events, and reordered events.
    """
    if not events:
        return {
            "valid": True,
            "checked_events": 0,
            "broken_at_event_id": None,
            "reason": "No audit events recorded.",
        }

    expected_prev_hash = GENESIS_HASH
    previous_event_id = None

    for event in events:
        event_id = event.get("id")
        if previous_event_id is not None and (event_id is None or event_id <= previous_event_id):
            return {
                "valid": False,
                "checked_events": len(events),
                "broken_at_event_id": event_id,
                "reason": "Audit event ordering is invalid or out of sequence.",
            }

        if event.get("previous_hash") != expected_prev_hash:
            return {
                "valid": False,
                "checked_events": len(events),
                "broken_at_event_id": event_id,
                "reason": "Previous hash mismatch detected (missing, reordered, or tampered event).",
            }

        expected_hash = compute_event_hash(
            event_id=event_id,
            report_id=event.get("report_id"),
            action=event.get("action"),
            timestamp=event.get("created_at"),
            previous_hash=event.get("previous_hash"),
        )

        if event.get("event_hash") != expected_hash:
            return {
                "valid": False,
                "checked_events": len(events),
                "broken_at_event_id": event_id,
                "reason": "Event hash mismatch detected (event data was modified).",
            }

        expected_prev_hash = expected_hash
        previous_event_id = event_id

    return {
        "valid": True,
        "checked_events": len(events),
        "broken_at_event_id": None,
        "reason": "All audit events verified successfully.",
    }
