import sqlite3
from unittest.mock import MagicMock
from web3.exceptions import ContractLogicError, TimeExhausted

from backend import database
from backend.services import audit_chain, blockchain_service


DEV_PRIVATE_KEY = "0x" + ("11" * 32)
DEV_CONTRACT_ADDRESS = "0x1234567890123456789012345678901234567890"
SAMPLE_EVENT_HASH = "a" * 64
SAMPLE_TX_HASH_BYTES = bytes.fromhex("ab" * 32)
SAMPLE_TX_HASH_HEX = "0x" + ("ab" * 32)


def _configure_blockchain_env(monkeypatch, chain_id="31337"):
    monkeypatch.setenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545")
    monkeypatch.setenv("SCAMSHIELD_CONTRACT_ADDRESS", DEV_CONTRACT_ADDRESS)
    monkeypatch.setenv("SCAMSHIELD_PRIVATE_KEY", DEV_PRIVATE_KEY)
    monkeypatch.setenv("BLOCKCHAIN_CHAIN_ID", chain_id)
    monkeypatch.setenv("BLOCKCHAIN_TX_TIMEOUT", "5")


def _build_mock_w3(
    connected=True,
    chain_id=31337,
    pre_exists=False,
    post_verify=(True, 1, 1, 1700000000),
    receipt_status=1,
    receipt_tx_hash=SAMPLE_TX_HASH_BYTES,
    raw_tx_hash=SAMPLE_TX_HASH_BYTES,
    wait_side_effect=None,
    build_side_effect=None,
):
    mock_w3 = MagicMock()
    mock_w3.is_connected.return_value = connected
    mock_w3.eth.chain_id = chain_id
    mock_w3.eth.get_transaction_count.return_value = 0

    mock_account = MagicMock()
    mock_account.address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    mock_w3.eth.account.from_key.return_value = mock_account

    signed_tx = MagicMock()
    signed_tx.raw_transaction = b"\x01\x02\x03"
    mock_w3.eth.account.sign_transaction.return_value = signed_tx
    mock_w3.eth.send_raw_transaction.return_value = raw_tx_hash

    if wait_side_effect is not None:
        mock_w3.eth.wait_for_transaction_receipt.side_effect = wait_side_effect
    else:
        mock_w3.eth.wait_for_transaction_receipt.return_value = {
            "status": receipt_status,
            "transactionHash": receipt_tx_hash,
        }

    mock_contract = MagicMock()
    verify_call = MagicMock()
    verify_call.call.side_effect = [
        (pre_exists, 0, 0, 0),
        post_verify,
    ]
    mock_contract.functions.verifyAuditHash.return_value = verify_call

    record_fn = MagicMock()
    if build_side_effect is not None:
        record_fn.build_transaction.side_effect = build_side_effect
    else:
        record_fn.build_transaction.return_value = {"to": DEV_CONTRACT_ADDRESS, "data": "0x"}
    mock_contract.functions.recordAuditHash.return_value = record_fn

    mock_w3.eth.contract.return_value = mock_contract
    return mock_w3


class TestAuditChain:
    def test_canonical_serialization_and_sha256_are_deterministic(self):
        c1 = audit_chain.build_canonical_event(
            event_id=1,
            report_id=10,
            action="CONFIRMED",
            timestamp="2026-12-17T05:00:00+00:00",
            previous_hash=audit_chain.GENESIS_HASH,
        )
        s1 = audit_chain.serialize_canonical_event(c1)
        h1 = audit_chain.compute_event_hash(
            1, 10, "CONFIRMED", "2026-12-17T05:00:00+00:00", audit_chain.GENESIS_HASH
        )
        h2 = audit_chain.compute_event_hash(
            1, 10, "CONFIRMED", "2026-12-17T05:00:00+00:00", audit_chain.GENESIS_HASH
        )
        assert s1 == '{"action":"CONFIRMED","event_id":1,"previous_hash":"' + ("0" * 64) + '","report_id":10,"timestamp":"2026-12-17T05:00:00+00:00"}'
        assert h1 == h2
        assert len(h1) == 64

    def test_hash_chain_creation_and_verification(self, client, admin_token):
        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://chain1.example", "reason": "Phishing test 1"},
        ).json()["report"]
        r2 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://chain2.example", "reason": "Phishing test 2"},
        ).json()["report"]

        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)
        client.patch(f"/api/admin/reports/{r2['id']}", params={"status": "REJECTED"}, headers=headers)

        events = database.get_moderation_audit_logs_ordered()
        assert len(events) == 2
        assert events[0]["previous_hash"] == audit_chain.GENESIS_HASH
        assert events[1]["previous_hash"] == events[0]["event_hash"]

        verification = audit_chain.verify_audit_chain(events)
        assert verification["valid"] is True
        assert verification["checked_events"] == 2

    def test_modified_event_detection(self, client, admin_token):
        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://tamper.example", "reason": "Tamper test"},
        ).json()["report"]
        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)

        events = database.get_moderation_audit_logs_ordered()
        events[0]["action"] = "REJECTED"

        verification = audit_chain.verify_audit_chain(events)
        assert verification["valid"] is False
        assert verification["broken_at_event_id"] == events[0]["id"]

    def test_missing_and_reordered_event_detection(self, client, admin_token):
        headers = {"X-Admin-Token": admin_token}
        ids = []
        for idx in range(3):
            r = client.post(
                "/api/reports",
                json={"input_type": "url", "value": f"http://order{idx}.example", "reason": f"Order test {idx}"},
            ).json()["report"]
            client.patch(f"/api/admin/reports/{r['id']}", params={"status": "CONFIRMED"}, headers=headers)
            ids.append(r["id"])

        events = database.get_moderation_audit_logs_ordered()
        assert len(events) == 3

        # Missing middle event
        missing_middle = [events[0], events[2]]
        res_missing = audit_chain.verify_audit_chain(missing_middle)
        assert res_missing["valid"] is False
        assert res_missing["broken_at_event_id"] == events[2]["id"]

        # Reordered events
        reordered = [events[1], events[0], events[2]]
        res_reordered = audit_chain.verify_audit_chain(reordered)
        assert res_reordered["valid"] is False


class TestBlockchainAnchoringAndAdminApi:
    def test_unavailable_blockchain_marks_failed_and_preserves_sqlite(self, client, admin_token, monkeypatch):
        monkeypatch.delenv("BLOCKCHAIN_RPC_URL", raising=False)
        monkeypatch.delenv("SCAMSHIELD_CONTRACT_ADDRESS", raising=False)

        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://offline-bc.example", "reason": "Offline anchor test"},
        ).json()["report"]
        mod = client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)
        assert mod.status_code == 200

        events = database.get_moderation_audit_logs_ordered()
        event_id = events[0]["id"]

        anchor_resp = client.post(f"/api/admin/audit-logs/{event_id}/anchor", headers=headers)
        assert anchor_resp.status_code == 200
        body = anchor_resp.json()
        assert body["success"] is False
        assert body["status"] == "FAILED"
        assert body["event"]["id"] == event_id

        # SQLite audit log and hash chain remain intact
        verify_resp = client.post("/api/admin/audit-logs/verify", headers=headers)
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is True

    def test_idempotent_anchoring_and_duplicate_hash_rejection(self, client, admin_token, monkeypatch):
        recorded_hashes = set()

        def fake_submit(event_id: int, report_id: int, event_hash: str) -> str:
            if event_hash in recorded_hashes:
                raise RuntimeError("Duplicate audit hash")
            recorded_hashes.add(event_hash)
            return "0x" + ("ab" * 32)

        monkeypatch.setattr(blockchain_service, "submit_anchor_transaction", fake_submit)

        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://anchor-ok.example", "reason": "Anchor success test"},
        ).json()["report"]
        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)

        event_id = database.get_moderation_audit_logs_ordered()[0]["id"]

        # First anchor succeeds
        first = client.post(f"/api/admin/audit-logs/{event_id}/anchor", headers=headers)
        assert first.status_code == 200
        assert first.json()["success"] is True
        assert first.json()["status"] == "ANCHORED"
        assert first.json()["idempotent"] is False
        assert first.json()["event"]["tx_hash"] == "0x" + ("ab" * 32)

        # Second anchor is idempotent (does not call fake_submit again or fail)
        second = client.post(f"/api/admin/audit-logs/{event_id}/anchor", headers=headers)
        assert second.status_code == 200
        assert second.json()["success"] is True
        assert second.json()["idempotent"] is True

        # Direct duplicate hash submission is rejected
        event_hash = first.json()["event"]["event_hash"]
        try:
            fake_submit(event_id, r1["id"], event_hash)
            assert False, "Expected duplicate audit hash error"
        except RuntimeError as exc:
            assert "Duplicate audit hash" in str(exc)

    def test_verify_and_anchor_require_admin_auth(self, client, admin_token):
        assert client.post("/api/admin/audit-logs/verify").status_code == 401
        assert client.post("/api/admin/audit-logs/1/anchor").status_code == 401
        assert client.post(
            "/api/admin/audit-logs/9999/anchor",
            headers={"X-Admin-Token": admin_token},
        ).status_code == 404

    def test_empty_chain_and_invalid_tx_hash_handling(self, client, admin_token, monkeypatch):
        empty_res = audit_chain.verify_audit_chain([])
        assert empty_res["valid"] is True
        assert empty_res["checked_events"] == 0

        monkeypatch.setattr(
            blockchain_service,
            "submit_anchor_transaction",
            lambda event_id, report_id, event_hash: "invalid-tx-hash",
        )
        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://bad-tx.example", "reason": "Bad tx hash test"},
        ).json()["report"]
        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)
        event_id = database.get_moderation_audit_logs_ordered()[0]["id"]

        resp = client.post(f"/api/admin/audit-logs/{event_id}/anchor", headers=headers)
        assert resp.status_code == 200
        assert resp.json()["success"] is False
        assert resp.json()["status"] == "FAILED"

    def test_legacy_audit_table_migration_backfills_hashes(self, tmp_path, monkeypatch):
        legacy_db = tmp_path / "legacy.db"
        monkeypatch.setattr(database, "DATABASE_PATH", legacy_db)

        with sqlite3.connect(legacy_db) as conn:
            conn.execute("""
                CREATE TABLE scam_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    input_type TEXT NOT NULL,
                    target_value TEXT,
                    content_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE moderation_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute(
                "INSERT INTO moderation_audit_log (report_id, action, created_at) VALUES (1, 'CONFIRMED', '2026-12-17T00:00:00+00:00')"
            )

        database.initialize_database()
        events = database.get_moderation_audit_logs_ordered()
        assert len(events) == 1
        assert events[0]["previous_hash"] == audit_chain.GENESIS_HASH
        assert len(events[0]["event_hash"]) == 64
        assert audit_chain.verify_audit_chain(events)["valid"] is True


class TestWeb3TransactionSubmission:
    def test_successful_transaction_submission_and_verification(self, client, admin_token, monkeypatch):
        _configure_blockchain_env(monkeypatch)
        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://web3-ok.example", "reason": "Web3 anchor test"},
        ).json()["report"]
        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)
        event = database.get_moderation_audit_logs_ordered()[0]

        mock_w3 = _build_mock_w3(post_verify=(True, event["id"], event["report_id"], 1700000000))
        monkeypatch.setattr(blockchain_service, "Web3", MagicMock(return_value=mock_w3))
        blockchain_service.Web3.HTTPProvider = MagicMock()
        blockchain_service.Web3.is_address = MagicMock(return_value=True)
        blockchain_service.Web3.to_checksum_address = MagicMock(return_value=DEV_CONTRACT_ADDRESS)

        resp = client.post(f"/api/admin/audit-logs/{event['id']}/anchor", headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["success"] is True
        assert body["status"] == "ANCHORED"
        assert body["event"]["tx_hash"] == SAMPLE_TX_HASH_HEX
        assert DEV_PRIVATE_KEY not in resp.text

    def test_invalid_event_hash_and_invalid_contract_address(self, monkeypatch):
        _configure_blockchain_env(monkeypatch)
        try:
            blockchain_service.submit_anchor_transaction(1, 1, "not-a-hash")
            assert False, "Expected ValueError for invalid event hash"
        except ValueError as exc:
            assert "64-character hex" in str(exc)

        monkeypatch.setenv("SCAMSHIELD_CONTRACT_ADDRESS", "not-an-address")
        try:
            blockchain_service.submit_anchor_transaction(1, 1, SAMPLE_EVENT_HASH)
            assert False, "Expected BlockchainUnavailableError for invalid address"
        except blockchain_service.BlockchainUnavailableError as exc:
            assert "Invalid ScamShield contract address" in str(exc)
            assert DEV_PRIVATE_KEY not in str(exc)

    def test_rpc_unavailable_and_chain_id_mismatch(self, monkeypatch):
        _configure_blockchain_env(monkeypatch, chain_id="31337")
        mock_w3_down = _build_mock_w3(connected=False)
        monkeypatch.setattr(blockchain_service, "Web3", MagicMock(return_value=mock_w3_down))
        blockchain_service.Web3.HTTPProvider = MagicMock()
        blockchain_service.Web3.is_address = MagicMock(return_value=True)
        blockchain_service.Web3.to_checksum_address = MagicMock(return_value=DEV_CONTRACT_ADDRESS)

        try:
            blockchain_service.submit_anchor_transaction(1, 1, SAMPLE_EVENT_HASH)
            assert False, "Expected BlockchainUnavailableError when RPC down"
        except blockchain_service.BlockchainUnavailableError as exc:
            assert "Unable to connect" in str(exc)

        mock_w3_wrong_chain = _build_mock_w3(connected=True, chain_id=1)
        monkeypatch.setattr(blockchain_service, "Web3", MagicMock(return_value=mock_w3_wrong_chain))
        blockchain_service.Web3.HTTPProvider = MagicMock()
        blockchain_service.Web3.is_address = MagicMock(return_value=True)
        blockchain_service.Web3.to_checksum_address = MagicMock(return_value=DEV_CONTRACT_ADDRESS)

        try:
            blockchain_service.submit_anchor_transaction(1, 1, SAMPLE_EVENT_HASH)
            assert False, "Expected BlockchainUnavailableError on chain ID mismatch"
        except blockchain_service.BlockchainUnavailableError as exc:
            assert "Chain ID mismatch" in str(exc)

    def test_transaction_revert_timeout_and_bad_receipt_preserve_sqlite(self, client, admin_token, monkeypatch):
        _configure_blockchain_env(monkeypatch)
        headers = {"X-Admin-Token": admin_token}
        r1 = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://revert-test.example", "reason": "Revert test"},
        ).json()["report"]
        client.patch(f"/api/admin/reports/{r1['id']}", params={"status": "CONFIRMED"}, headers=headers)
        event = database.get_moderation_audit_logs_ordered()[0]

        scenarios = [
            # 1. Receipt status == 0 (revert)
            _build_mock_w3(receipt_status=0),
            # 2. ContractLogicError during build_transaction
            _build_mock_w3(build_side_effect=ContractLogicError("execution reverted")),
            # 3. Receipt timeout
            _build_mock_w3(wait_side_effect=TimeExhausted("timeout")),
            # 4. Invalid tx hash returned by send_raw_transaction
            _build_mock_w3(raw_tx_hash="0x1234"),
            # 5. Receipt tx hash mismatch
            _build_mock_w3(receipt_tx_hash=bytes.fromhex("cd" * 32)),
            # 6. On-chain verifyAuditHash returns exists=False
            _build_mock_w3(post_verify=(False, 0, 0, 0)),
        ]

        for mock_w3 in scenarios:
            monkeypatch.setattr(blockchain_service, "Web3", MagicMock(return_value=mock_w3))
            blockchain_service.Web3.HTTPProvider = MagicMock()
            blockchain_service.Web3.is_address = MagicMock(return_value=True)
            blockchain_service.Web3.to_checksum_address = MagicMock(return_value=DEV_CONTRACT_ADDRESS)

            resp = client.post(f"/api/admin/audit-logs/{event['id']}/anchor", headers=headers)
            assert resp.status_code == 200
            body = resp.json()
            assert body["success"] is False
            assert body["status"] == "FAILED"
            assert DEV_PRIVATE_KEY not in resp.text

        # SQLite audit log and hash chain remain intact after all failures
        verify = client.post("/api/admin/audit-logs/verify", headers=headers)
        assert verify.status_code == 200
        assert verify.json()["valid"] is True

    def test_onchain_duplicate_hash_rejected_before_submission(self, monkeypatch):
        _configure_blockchain_env(monkeypatch)
        mock_w3 = _build_mock_w3(pre_exists=True)
        monkeypatch.setattr(blockchain_service, "Web3", MagicMock(return_value=mock_w3))
        blockchain_service.Web3.HTTPProvider = MagicMock()
        blockchain_service.Web3.is_address = MagicMock(return_value=True)
        blockchain_service.Web3.to_checksum_address = MagicMock(return_value=DEV_CONTRACT_ADDRESS)

        try:
            blockchain_service.submit_anchor_transaction(1, 1, SAMPLE_EVENT_HASH)
            assert False, "Expected BlockchainTransactionError for duplicate on-chain hash"
        except blockchain_service.BlockchainTransactionError as exc:
            assert "already recorded" in str(exc)
            mock_w3.eth.send_raw_transaction.assert_not_called()
