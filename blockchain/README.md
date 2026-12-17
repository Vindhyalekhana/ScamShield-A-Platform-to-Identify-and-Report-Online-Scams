# ScamShield Blockchain Audit Verification

This directory contains the Solidity smart contract, compiled ABI, and documentation for ScamShield's **tamper-evident moderation audit verification** layer.

## Four Verification Concepts

1. **Local SQLite Hash-Chain Verification**: Moderation events are chained in SQLite (`moderation_audit_log`) using deterministic canonical JSON and SHA-256 (`backend/services/audit_chain.py`).
2. **Actual EVM Transaction Submission**: `backend/services/blockchain_service.py` uses `web3.py` to sign and submit `recordAuditHash` transactions to an EVM JSON-RPC node (such as local Anvil).
3. **Confirmed On-Chain Anchoring**: An audit event is marked `ANCHORED` only after both transaction receipt confirmation (`status == 1`) and a post-confirmation `verifyAuditHash` contract read succeed.
4. **Manual Remix VM Testing**: Interactive browser-based contract testing in Remix IDE (separate from the Python backend).

## Privacy & Security Guarantees

- **Zero PII on-chain:** Only `eventId`, `reportId`, `eventHash` (`bytes32`), and `recordedAt` (`uint256`) are stored in the smart contract.
- **No private-key exposure:** `SCAMSHIELD_PRIVATE_KEY` is read from environment variables and never logged, returned, or exposed in API responses.
- **Non-blocking SQLite primary:** If RPC is unreachable or a transaction reverts, SQLite audit records remain intact and `anchor_status` is set to `FAILED`.

## Files

- `contracts/ScamShieldAudit.sol` — Owner-controlled audit hash registry smart contract.
- `abi/ScamShieldAudit.json` — Contract ABI loaded by `blockchain_service.py`.
- `ARCHITECTURE.md` — Hybrid SQLite + hash-chain + EVM architecture.
- `DEPLOYMENT.md` — Local Anvil node + Remix IDE / Remix VM deployment and verification guide.
