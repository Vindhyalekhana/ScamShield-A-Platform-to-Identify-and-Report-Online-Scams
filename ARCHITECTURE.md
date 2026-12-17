# ScamShield System Architecture

```text
User / Admin
     │
     ▼
FastAPI Backend (backend/main.py)
 ├── /api/analyze     ──► risk_engine.py ──► url / message / phone analyzers + URLhaus
 ├── /api/reports     ──► database.py    ──► SQLite scam_reports (normalized SHA-256 + PII redaction)
 ├── /api/reputation  ──► database.py    ──► Community reputation summary
 └── /api/admin/*     ──► verify_admin   ──► Moderation + audit_chain.py + blockchain_service.py
```

## Audit Verification Modes

1. **Local SQLite Hash-Chain Verification**: Every moderation action (`CONFIRMED` / `REJECTED`) appends an entry to `moderation_audit_log` linked via `previous_hash` and `event_hash`. `POST /api/admin/audit-logs/verify` recomputes and verifies the chain.
2. **Actual EVM Transaction Submission**: `POST /api/admin/audit-logs/{event_id}/anchor` builds, signs (using `SCAMSHIELD_PRIVATE_KEY` in memory), and submits a raw transaction calling `ScamShieldAudit.recordAuditHash(eventId, reportId, eventHash)`.
3. **Confirmed On-Chain Anchoring**: The backend waits for the transaction receipt (`status == 1`), validates the receipt transaction hash, and calls `verifyAuditHash(eventHash)` on-chain before updating `anchor_status` to `ANCHORED`.
4. **Manual Remix VM Testing**: `blockchain/contracts/ScamShieldAudit.sol` can be compiled and tested interactively in Remix IDE without external RPC setup.

See [blockchain/ARCHITECTURE.md](blockchain/ARCHITECTURE.md) for contract-level details and limitations.
