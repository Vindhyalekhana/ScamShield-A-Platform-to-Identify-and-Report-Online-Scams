# ScamShield

Multi-signal scam detection, community reporting, threat-intelligence enrichment, and tamper-evident audit verification platform.

## Architecture Layers

1. **Detection Engine (`backend/detection/`)**: Heuristic URL, message, and phone analyzers combined by `risk_engine.py`.
2. **External Threat Intelligence (`backend/services/urlhaus_service.py`)**: Optional URLhaus malware-distribution lookup.
3. **Reporting & Moderation (`backend/database.py`, `backend/main.py`)**: SQLite-backed community reporting, reputation lookup, rate limiting, PII redaction, and admin moderation.
4. **Tamper-Evident Audit Verification**:
   - **Local SQLite Hash Chain (`backend/services/audit_chain.py`)**: Deterministic SHA-256 hash chain over canonical moderation events.
   - **Actual EVM Transaction Submission (`backend/services/blockchain_service.py`)**: Signs and submits `recordAuditHash` transactions via `web3.py` to an EVM RPC node (e.g., local Anvil).
   - **Confirmed On-Chain Anchoring**: Events are marked `ANCHORED` only after receipt verification (`status == 1`) and post-confirmation `verifyAuditHash` validation.
   - **Manual Remix VM Testing**: Independent browser-based Solidity verification using Remix IDE.

## Quick Start

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

Run tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

See [blockchain/DEPLOYMENT.md](blockchain/DEPLOYMENT.md) for local Anvil and Remix VM setup instructions.
