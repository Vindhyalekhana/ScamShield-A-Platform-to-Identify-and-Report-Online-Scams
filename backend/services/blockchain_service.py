from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from web3 import Web3
from web3.exceptions import ContractLogicError, TimeExhausted, Web3Exception

from backend.database import get_audit_event, update_audit_anchor_status


BASE_DIR = Path(__file__).resolve().parent.parent.parent
DEFAULT_ABI_PATH = BASE_DIR / "blockchain" / "abi" / "ScamShieldAudit.json"
TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
EVENT_HASH_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})$")


class BlockchainUnavailableError(Exception):
    """Raised when the configured blockchain RPC/contract is unavailable or misconfigured."""


class BlockchainTransactionError(Exception):
    """Raised when an EVM transaction fails, reverts, times out, or fails verification."""


def _get_timeout() -> float:
    raw = os.getenv("BLOCKCHAIN_TX_TIMEOUT", "30").strip()
    try:
        parsed = float(raw)
        return parsed if parsed > 0 else 30.0
    except ValueError:
        return 30.0


def _load_contract_abi() -> list:
    abi_path = Path(os.getenv("SCAMSHIELD_ABI_PATH", str(DEFAULT_ABI_PATH)))
    if not abi_path.exists():
        raise BlockchainUnavailableError("Contract ABI file not found.")
    try:
        with abi_path.open("r", encoding="utf-8") as handle:
            abi = json.load(handle)
    except (OSError, ValueError) as exc:
        raise BlockchainUnavailableError("Failed to load contract ABI.") from exc

    if not isinstance(abi, list) or not abi:
        raise BlockchainUnavailableError("Invalid contract ABI structure.")
    return abi


def _normalize_event_hash_bytes(event_hash: str) -> bytes:
    if not isinstance(event_hash, str):
        raise ValueError("Invalid event hash format.")
    match = EVENT_HASH_RE.fullmatch(event_hash.strip())
    if not match:
        raise ValueError("Event hash must be a 64-character hex SHA-256 digest.")
    raw_bytes = bytes.fromhex(match.group(1))
    if raw_bytes == b"\x00" * 32:
        raise ValueError("Event hash cannot be all zeros.")
    return raw_bytes


def _normalize_tx_hash(raw_tx_hash) -> str:
    if isinstance(raw_tx_hash, (bytes, bytearray)):
        hex_hash = "0x" + raw_tx_hash.hex()
    elif hasattr(raw_tx_hash, "hex"):
        hex_val = raw_tx_hash.hex()
        hex_hash = hex_val if hex_val.startswith("0x") else f"0x{hex_val}"
    elif isinstance(raw_tx_hash, str):
        hex_hash = raw_tx_hash if raw_tx_hash.startswith("0x") else f"0x{raw_tx_hash}"
    else:
        raise BlockchainTransactionError("Invalid transaction hash returned by RPC node.")

    if not TX_HASH_RE.fullmatch(hex_hash):
        raise BlockchainTransactionError("Malformed transaction hash returned by RPC node.")
    return hex_hash.lower()


def submit_anchor_transaction(event_id: int, report_id: int, event_hash: str) -> str:
    """
    Sign and submit a real EVM transaction calling ScamShieldAudit.recordAuditHash,
    verify the transaction receipt, and confirm the stored hash on-chain.
    Never logs, returns, or exposes the signing private key.
    """
    event_hash_bytes = _normalize_event_hash_bytes(event_hash)

    rpc_url = os.getenv("BLOCKCHAIN_RPC_URL", "").strip()
    contract_addr = os.getenv("SCAMSHIELD_CONTRACT_ADDRESS", "").strip()
    private_key = os.getenv("SCAMSHIELD_PRIVATE_KEY", "").strip()
    expected_chain_id_raw = os.getenv("BLOCKCHAIN_CHAIN_ID", "").strip()

    if not rpc_url or not contract_addr or not private_key:
        raise BlockchainUnavailableError(
            "Blockchain RPC, contract address, or signing key is not configured."
        )

    if not Web3.is_address(contract_addr):
        raise BlockchainUnavailableError("Invalid ScamShield contract address.")
    checksum_address = Web3.to_checksum_address(contract_addr)

    timeout = _get_timeout()
    abi = _load_contract_abi()

    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": timeout}))
    try:
        if not w3.is_connected():
            raise BlockchainUnavailableError("Unable to connect to blockchain RPC node.")
        actual_chain_id = int(w3.eth.chain_id)
    except BlockchainUnavailableError:
        raise
    except Exception as exc:
        raise BlockchainUnavailableError("Unable to reach blockchain RPC node.") from exc

    if expected_chain_id_raw:
        try:
            expected_chain_id = int(expected_chain_id_raw)
        except ValueError as exc:
            raise BlockchainUnavailableError("Invalid BLOCKCHAIN_CHAIN_ID configuration.") from exc
        if actual_chain_id != expected_chain_id:
            raise BlockchainUnavailableError(
                f"Chain ID mismatch: expected {expected_chain_id}, connected to {actual_chain_id}."
            )

    try:
        account = w3.eth.account.from_key(private_key)
    except Exception as exc:
        raise BlockchainUnavailableError("Invalid signing key configuration.") from exc

    contract = w3.eth.contract(address=checksum_address, abi=abi)

    # Check if already anchored on-chain to avoid duplicate submissions.
    try:
        already_exists, _, _, _ = contract.functions.verifyAuditHash(event_hash_bytes).call()
    except Exception as exc:
        raise BlockchainUnavailableError("Failed to query contract state.") from exc

    if already_exists:
        raise BlockchainTransactionError("Audit hash is already recorded on-chain.")

    try:
        nonce = w3.eth.get_transaction_count(account.address, "pending")
        tx = contract.functions.recordAuditHash(
            int(event_id),
            int(report_id),
            event_hash_bytes,
        ).build_transaction(
            {
                "from": account.address,
                "nonce": nonce,
                "chainId": actual_chain_id,
            }
        )
        signed_tx = w3.eth.account.sign_transaction(tx, private_key=private_key)
        raw_tx_hash = w3.eth.send_raw_transaction(signed_tx.raw_transaction)
        tx_hash = _normalize_tx_hash(raw_tx_hash)
    except ContractLogicError as exc:
        raise BlockchainTransactionError(f"Smart contract reverted transaction: {exc}") from exc
    except ValueError as exc:
        msg = str(exc).lower()
        if "insufficient funds" in msg:
            raise BlockchainTransactionError("Insufficient funds for gas.") from exc
        if "nonce" in msg:
            raise BlockchainTransactionError("Transaction nonce conflict.") from exc
        raise BlockchainTransactionError("Blockchain RPC rejected transaction.") from exc
    except Web3Exception as exc:
        raise BlockchainTransactionError("Blockchain transaction submission failed.") from exc
    except BlockchainTransactionError:
        raise
    except Exception as exc:
        raise BlockchainTransactionError("Unexpected error during transaction submission.") from exc

    try:
        receipt = w3.eth.wait_for_transaction_receipt(raw_tx_hash, timeout=timeout)
    except TimeExhausted as exc:
        raise BlockchainTransactionError("Timed out waiting for transaction receipt.") from exc
    except Exception as exc:
        raise BlockchainTransactionError("Failed to retrieve transaction receipt.") from exc

    if not receipt or receipt.get("status") != 1:
        raise BlockchainTransactionError("Blockchain transaction reverted or failed.")

    receipt_tx_hash = _normalize_tx_hash(receipt.get("transactionHash"))
    if receipt_tx_hash != tx_hash:
        raise BlockchainTransactionError("Transaction receipt hash mismatch.")

    # Confirm the hash is actually stored on-chain before marking ANCHORED.
    try:
        exists, onchain_event_id, onchain_report_id, _ = contract.functions.verifyAuditHash(
            event_hash_bytes
        ).call()
    except Exception as exc:
        raise BlockchainTransactionError("Failed to verify recorded hash on-chain.") from exc

    if not exists or int(onchain_event_id) != int(event_id) or int(onchain_report_id) != int(report_id):
        raise BlockchainTransactionError("On-chain audit verification failed after receipt.")

    return tx_hash


def anchor_audit_event(event_id: int) -> dict:
    """
    Idempotently anchor an existing SQLite audit event on-chain.
    Never deletes or blocks the primary SQLite audit record if anchoring fails.
    """
    event = get_audit_event(event_id)
    if not event:
        return {
            "success": False,
            "idempotent": False,
            "status": "NOT_FOUND",
            "message": "Audit event not found.",
            "event": None,
        }

    if event.get("anchor_status") == "ANCHORED" and event.get("tx_hash"):
        return {
            "success": True,
            "idempotent": True,
            "status": "ANCHORED",
            "message": "Audit event is already anchored on-chain.",
            "event": event,
        }

    try:
        tx_hash = submit_anchor_transaction(
            event_id=event["id"],
            report_id=event["report_id"],
            event_hash=event["event_hash"],
        )
        if not isinstance(tx_hash, str) or not TX_HASH_RE.fullmatch(tx_hash):
            raise BlockchainTransactionError("Invalid transaction hash returned by blockchain provider.")
        anchored_at = datetime.now(timezone.utc).isoformat()
        updated = update_audit_anchor_status(
            event_id=event_id,
            anchor_status="ANCHORED",
            tx_hash=tx_hash,
            anchored_at=anchored_at,
        )
        return {
            "success": True,
            "idempotent": False,
            "status": "ANCHORED",
            "message": "Audit hash anchored successfully.",
            "event": updated,
        }
    except Exception as exc:
        updated = update_audit_anchor_status(
            event_id=event_id,
            anchor_status="FAILED",
        )
        return {
            "success": False,
            "idempotent": False,
            "status": "FAILED",
            "message": str(exc) or "Blockchain anchoring failed; SQLite audit record preserved.",
            "event": updated,
        }
