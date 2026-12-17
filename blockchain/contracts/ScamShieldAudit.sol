// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ScamShieldAudit
 * @notice Tamper-evident audit hash registry for ScamShield moderation events.
 *         Stores only cryptographic hashes and minimal numeric identifiers (no PII).
 */
contract ScamShieldAudit {
    address public owner;

    struct AuditRecord {
        uint256 eventId;
        uint256 reportId;
        bytes32 eventHash;
        uint256 recordedAt;
        bool exists;
    }

    mapping(bytes32 => AuditRecord) private records;
    mapping(uint256 => bool) private recordedEventIds;
    bytes32[] private recordedHashes;

    event AuditHashRecorded(
        bytes32 indexed eventHash,
        uint256 indexed eventId,
        uint256 indexed reportId,
        uint256 recordedAt
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only contract owner can record audit hashes");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @notice Register a unique SHA-256 audit event hash on-chain.
     */
    function recordAuditHash(
        uint256 eventId,
        uint256 reportId,
        bytes32 eventHash
    ) external onlyOwner {
        require(eventId > 0, "Event ID must be positive");
        require(eventHash != bytes32(0), "Audit hash cannot be zero");
        require(!recordedEventIds[eventId], "Duplicate event ID");
        require(!records[eventHash].exists, "Duplicate audit hash");

        uint256 timestamp = block.timestamp;

        recordedEventIds[eventId] = true;
        records[eventHash] = AuditRecord({
            eventId: eventId,
            reportId: reportId,
            eventHash: eventHash,
            recordedAt: timestamp,
            exists: true
        });

        recordedHashes.push(eventHash);

        emit AuditHashRecorded(eventHash, eventId, reportId, timestamp);
    }

    /**
     * @notice Verify whether an audit hash has been recorded on-chain.
     */
    function verifyAuditHash(bytes32 eventHash)
        external
        view
        returns (
            bool exists,
            uint256 eventId,
            uint256 reportId,
            uint256 recordedAt
        )
    {
        AuditRecord memory record = records[eventHash];
        return (
            record.exists,
            record.eventId,
            record.reportId,
            record.recordedAt
        );
    }

    /**
     * @notice Return total number of recorded audit hashes.
     */
    function getAuditCount() external view returns (uint256) {
        return recordedHashes.length;
    }

    /**
     * @notice Return the audit hash stored at a given index.
     */
    function getHashAt(uint256 index) external view returns (bytes32) {
        require(index < recordedHashes.length, "Index out of bounds");
        return recordedHashes[index];
    }
}
