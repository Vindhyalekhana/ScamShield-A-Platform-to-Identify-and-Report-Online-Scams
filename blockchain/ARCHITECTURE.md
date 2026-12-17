# ScamShield Audit Verification Architecture

## Hybrid Design

```text
Admin moderates report (PATCH /api/admin/reports/{id})
        │
        ▼
SQLite moderation_audit_log (Primary Record)
  ├── id, report_id, action, created_at
  ├── previous_hash (links to prior event_hash or 64-zero genesis)
  └── event_hash = SHA-256(canonical_json)
        │
        ├──► Independent Verification (POST /api/admin/audit-logs/verify)
        │      Detects modified, missing, or reordered events
        │
        └──► Optional Anchor Operation (POST /api/admin/audit-logs/{id}/anchor)
               ├── PENDING  (initial state)
               ├── ANCHORED (tx_hash + anchored_at recorded; idempotent)
               └── FAILED   (RPC unavailable; SQLite record preserved)
```

## Canonical Audit Event

Each audit event is serialized deterministically (`json.dumps(..., sort_keys=True, separators=(",", ":"))`) using only:
- `event_id`
- `report_id`
- `action` (`CONFIRMED` or `REJECTED`)
- `timestamp` (UTC ISO-8601)
- `previous_hash`

No PII, report reasons, URLs, phone numbers, message bodies, or admin tokens are included.

## Known Limitations

1. **Local Demonstration:** Smart contract verification is designed for Remix VM; live on-chain RPC signing is not enabled without configuring an external node and signer.
2. **Genesis Deletion:** While deleting or reordering any middle or first event breaks the `previous_hash` chain, truncating only the very last row of `moderation_audit_log` cannot be detected without comparing against an external anchor (which is why on-chain anchoring complements the local hash chain).
3. **Single-Owner Contract:** `ScamShieldAudit.sol` uses a single `owner` address for simplicity in the MVP.
