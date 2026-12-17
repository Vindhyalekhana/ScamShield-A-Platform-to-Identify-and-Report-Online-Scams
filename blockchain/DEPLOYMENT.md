# Blockchain Deployment & Verification Guide

ScamShield supports two local EVM workflows:
- **Local Anvil Node (Backend Integration):** Used by `blockchain_service.py` via `web3.py` for automated transaction signing, submission, receipt verification, and on-chain hash confirmation.
- **Remix IDE / Remix VM (Manual Testing):** Browser-based EVM simulator for interactive contract inspection (not directly accessible to the Python backend).

> [!WARNING]
> Only use development-only accounts and keys with Anvil or Remix VM. Never use real funds or production private keys in local `.env` files.

---

## Option A — Local Anvil Development Blockchain (Backend Integration)

### 1. Start Anvil
Install Foundry (`anvil`, `forge`, `cast`) if not already installed, then start a local node on chain ID `31337`:

```powershell
anvil --chain-id 31337
```

Anvil prints development accounts and private keys (for local testing only).

### 2. Deploy `ScamShieldAudit.sol`
Deploy the contract using Foundry `forge create` with one of Anvil's development private keys:

```powershell
forge create blockchain/contracts/ScamShieldAudit.sol:ScamShieldAudit `
  --rpc-url http://127.0.0.1:8545 `
  --private-key <ANVIL_DEV_PRIVATE_KEY>
```

Note the `Deployed to:` contract address.

### 3. Configure Environment Variables
Set the backend environment variables in your PowerShell session (never commit these):

```powershell
$env:BLOCKCHAIN_RPC_URL = "http://127.0.0.1:8545"
$env:SCAMSHIELD_CONTRACT_ADDRESS = "<DEPLOYED_CONTRACT_ADDRESS>"
$env:SCAMSHIELD_PRIVATE_KEY = "<ANVIL_DEV_PRIVATE_KEY>"
$env:BLOCKCHAIN_CHAIN_ID = "31337"
$env:BLOCKCHAIN_TX_TIMEOUT = "30"
```

`blockchain_service.py` automatically loads the ABI from `blockchain/abi/ScamShieldAudit.json`.

### 4. Start FastAPI & Anchor an Audit Event
1. Start FastAPI:
   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
   ```
2. Authenticate in the Admin Panel (or via `X-Admin-Token`), moderate a pending report to create an audit event, and click **Anchor** (or `POST /api/admin/audit-logs/{event_id}/anchor`).
3. Verify the returned `tx_hash` and `status: "ANCHORED"`.
4. Optionally inspect on-chain via `cast call`:
   ```powershell
   cast call <DEPLOYED_CONTRACT_ADDRESS> "verifyAuditHash(bytes32)(bool,uint256,uint256,uint256)" 0x<EVENT_HASH> --rpc-url http://127.0.0.1:8545
   ```

---

## Option B — Remix IDE & Remix VM (Manual Contract Verification)

1. Open [Remix IDE](https://remix.ethereum.org/) and load `blockchain/contracts/ScamShieldAudit.sol`.
2. Compile with **Solidity 0.8.20** (or compatible `0.8.x`).
3. In **Deploy & Run Transactions**, select **Remix VM** and deploy `ScamShieldAudit`.
4. Test `recordAuditHash(eventId, reportId, 0x<64-char-hex>)`, `verifyAuditHash(0x<64-char-hex>)`, duplicate hash/event ID reverts, and non-owner `onlyOwner` reverts.

---

## Production Deployment Limitations

- **Key Management:** Production deployments must use an HSM, KMS, or dedicated hardware/vault signer rather than raw `SCAMSHIELD_PRIVATE_KEY` environment variables.
- **Gas & Nonce Management:** High-throughput production anchoring requires persistent nonce queuing and gas-price/fee-bump strategies.
- **Network Choice:** Local Anvil and Remix VM state is ephemeral; production requires a persistent EVM network.
