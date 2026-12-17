from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
from urllib.parse import urlparse, urlunparse

from backend.services.audit_chain import GENESIS_HASH, compute_event_hash


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATABASE_PATH = BASE_DIR / "backend" / "scamshield.db"
DATABASE_PATH = DEFAULT_DATABASE_PATH
_EPHEMERAL_SCAN_HMAC_KEY = secrets.token_bytes(32)


def _get_scan_hmac_key() -> bytes:
    """
    Return the server-side key for scan_activity HMAC-SHA256 fingerprints.
    Uses SCAMSHIELD_SCAN_HMAC_KEY if configured, otherwise an ephemeral
    per-process random key so phone/URL fingerprints cannot be enumerated.
    """
    configured = os.getenv("SCAMSHIELD_SCAN_HMAC_KEY", "").strip()
    if configured:
        return configured.encode("utf-8")
    return _EPHEMERAL_SCAN_HMAC_KEY

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
LONG_DIGITS_RE = re.compile(r"\b\d{6,}\b")


class DuplicateReportError(Exception):
    """Raised when an active duplicate report already exists."""


def normalize_for_hash(input_type: str, value: str) -> str:
    """
    Normalize input consistently for SHA-256 fingerprinting without
    merging distinct URLs (paths/queries/non-default ports).
    """
    cleaned = value.strip()

    if input_type == "url":
        candidate = cleaned
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
            candidate = "https://" + candidate
        parsed = urlparse(candidate)
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{hostname}:{port}"
        else:
            netloc = hostname
        if parsed.username:
            auth = parsed.username
            if parsed.password:
                auth += f":{parsed.password}"
            netloc = f"{auth}@{netloc}"
        path = parsed.path or "/"
        return urlunparse((scheme, netloc, path, parsed.params, parsed.query, parsed.fragment))

    if input_type == "phone":
        return re.sub(r"[\s().-]", "", cleaned)

    return cleaned


def sanitize_reason(reason: str) -> str:
    """Redact potential PII (emails and 6+ digit numbers) from public report reasons."""
    sanitized = EMAIL_RE.sub("[REDACTED_EMAIL]", reason.strip())
    sanitized = LONG_DIGITS_RE.sub("[REDACTED_NUMBER]", sanitized)
    return sanitized


def get_database_path() -> str | Path:
    """
    Resolve the active SQLite database path.
    Preserves test monkeypatches on DATABASE_PATH while honoring SCAMSHIELD_DB_PATH.
    """
    if DATABASE_PATH != DEFAULT_DATABASE_PATH:
        return DATABASE_PATH

    env_path = os.getenv("SCAMSHIELD_DB_PATH", "").strip()
    if env_path:
        if env_path == ":memory:":
            return ":memory:"
        candidate = Path(env_path)
        return candidate if candidate.is_absolute() else (BASE_DIR / candidate)

    return DATABASE_PATH


@contextmanager
def get_connection():
    db_target = get_database_path()
    is_memory = str(db_target) == ":memory:"
    if not is_memory:
        Path(db_target).parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_target, timeout=5.0)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    db_target = get_database_path()
    is_memory = str(db_target) == ":memory:"
    if not is_memory:
        Path(db_target).parent.mkdir(parents=True, exist_ok=True)

    with get_connection() as connection:
        if not is_memory:
            try:
                mode_row = connection.execute("PRAGMA journal_mode = WAL").fetchone()
            except sqlite3.OperationalError as exc:
                raise RuntimeError("Failed to enable SQLite WAL journal mode.") from exc
            if not mode_row or str(mode_row[0]).lower() != "wal":
                raise RuntimeError(
                    f"Unexpected SQLite journal mode after WAL initialization: {mode_row[0] if mode_row else None}"
                )
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scam_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_type TEXT NOT NULL
                    CHECK(input_type IN ('url', 'phone', 'message')),
                target_value TEXT,
                content_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING'
                    CHECK(status IN ('PENDING', 'CONFIRMED', 'REJECTED')),
                created_at TEXT NOT NULL,
                moderated_at TEXT
            )
        """)

        report_cols = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(scam_reports)").fetchall()
        }
        if "moderated_at" not in report_cols:
            connection.execute("ALTER TABLE scam_reports ADD COLUMN moderated_at TEXT")

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_reports_type
            ON scam_reports(input_type)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_reports_hash
            ON scam_reports(content_hash)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_reports_status
            ON scam_reports(status)
        """)

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_report
            ON scam_reports(input_type, content_hash, reason)
            WHERE status IN ('PENDING', 'CONFIRMED')
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS moderation_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                action TEXT NOT NULL
                    CHECK(action IN ('CONFIRMED', 'REJECTED')),
                created_at TEXT NOT NULL,
                previous_hash TEXT NOT NULL DEFAULT '',
                event_hash TEXT NOT NULL DEFAULT '',
                anchor_status TEXT NOT NULL DEFAULT 'PENDING'
                    CHECK(anchor_status IN ('PENDING', 'ANCHORED', 'FAILED')),
                tx_hash TEXT,
                anchored_at TEXT,
                FOREIGN KEY (report_id) REFERENCES scam_reports(id)
            )
        """)

        existing_cols = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(moderation_audit_log)").fetchall()
        }
        migrations = {
            "previous_hash": "ALTER TABLE moderation_audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''",
            "event_hash": "ALTER TABLE moderation_audit_log ADD COLUMN event_hash TEXT NOT NULL DEFAULT ''",
            "anchor_status": "ALTER TABLE moderation_audit_log ADD COLUMN anchor_status TEXT NOT NULL DEFAULT 'PENDING'",
            "tx_hash": "ALTER TABLE moderation_audit_log ADD COLUMN tx_hash TEXT",
            "anchored_at": "ALTER TABLE moderation_audit_log ADD COLUMN anchored_at TEXT",
        }
        for col, ddl in migrations.items():
            if col not in existing_cols:
                connection.execute(ddl)

        # Backfill any legacy audit rows that lack a hash chain link.
        legacy_rows = connection.execute("""
            SELECT id, report_id, action, created_at, previous_hash, event_hash
            FROM moderation_audit_log
            ORDER BY id ASC
        """).fetchall()
        prev_hash = GENESIS_HASH
        for row in legacy_rows:
            if not row["event_hash"]:
                computed = compute_event_hash(
                    event_id=row["id"],
                    report_id=row["report_id"],
                    action=row["action"],
                    timestamp=row["created_at"],
                    previous_hash=prev_hash,
                )
                connection.execute("""
                    UPDATE moderation_audit_log
                    SET previous_hash = ?, event_hash = ?
                    WHERE id = ?
                """, (prev_hash, computed, row["id"]))
                prev_hash = computed
            else:
                prev_hash = row["event_hash"]

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_type TEXT NOT NULL
                    CHECK(input_type IN ('url', 'phone', 'message')),
                content_hash TEXT NOT NULL,
                risk_score INTEGER,
                risk_level TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_activity_type
            ON scan_activity(input_type)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_activity_risk
            ON scan_activity(risk_level)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_activity_created
            ON scan_activity(created_at)
        """)


def create_report(input_type: str, value: str, reason: str):
    normalized_value = normalize_for_hash(input_type, value)
    content_hash = hashlib.sha256(
        normalized_value.encode("utf-8")
    ).hexdigest()

    # Preserve display value for URL/phone; never persist raw message content.
    target_value = (
        value.strip()
        if input_type in {"url", "phone"}
        else None
    )

    cleaned_reason = sanitize_reason(reason)
    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        existing = connection.execute("""
            SELECT id
            FROM scam_reports
            WHERE input_type = ?
              AND content_hash = ?
              AND LOWER(reason) = LOWER(?)
              AND status IN ('PENDING', 'CONFIRMED')
            LIMIT 1
        """, (input_type, content_hash, cleaned_reason)).fetchone()

        if existing:
            raise DuplicateReportError(
                "An active report with the same target and reason already exists."
            )

        try:
            cursor = connection.execute("""
                INSERT INTO scam_reports (
                    input_type,
                    target_value,
                    content_hash,
                    reason,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, 'PENDING', ?)
            """, (
                input_type,
                target_value,
                content_hash,
                cleaned_reason,
                created_at
            ))
        except sqlite3.IntegrityError as exc:
            raise DuplicateReportError(
                "An active report with the same target and reason already exists."
            ) from exc

        report_id = cursor.lastrowid

    return get_report(report_id)


def get_report(report_id: int):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT *
            FROM scam_reports
            WHERE id = ?
        """, (report_id,)).fetchone()

    return dict(row) if row else None


def get_reports(
    limit: int = 50,
    status: str | None = None,
    input_type: str | None = None,
    include_rejected: bool = True,
):
    clauses = []
    params = []

    if not include_rejected:
        clauses.append("status != 'REJECTED'")
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if input_type is not None:
        clauses.append("input_type = ?")
        params.append(input_type)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with get_connection() as connection:
        rows = connection.execute(f"""
            SELECT *
            FROM scam_reports
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
        """, tuple(params)).fetchall()

    return [dict(row) for row in rows]


def get_public_statistics():
    """
    Return privacy-safe aggregate report statistics using SQLite queries.
    Never returns URLs, phone numbers, report reasons, or content hashes.
    """
    with get_connection() as connection:
        status_rows = connection.execute("""
            SELECT status, COUNT(*) AS total
            FROM scam_reports
            GROUP BY status
        """).fetchall()

        type_rows = connection.execute("""
            SELECT input_type, COUNT(*) AS total
            FROM scam_reports
            GROUP BY input_type
        """).fetchall()

        date_rows = connection.execute("""
            SELECT substr(created_at, 1, 10) AS report_date, COUNT(*) AS total
            FROM scam_reports
            GROUP BY report_date
            ORDER BY report_date ASC
        """).fetchall()

    by_status = {"PENDING": 0, "CONFIRMED": 0, "REJECTED": 0}
    for row in status_rows:
        if row["status"] in by_status:
            by_status[row["status"]] = row["total"]

    by_type = {"url": 0, "phone": 0, "message": 0}
    for row in type_rows:
        if row["input_type"] in by_type:
            by_type[row["input_type"]] = row["total"]

    by_date = [
        {"date": row["report_date"], "count": row["total"]}
        for row in date_rows
        if row["report_date"]
    ]

    return {
        "total_reports": sum(by_status.values()),
        "by_status": by_status,
        "by_type": by_type,
        "by_date": by_date,
    }


def get_reputation(input_type: str, value: str):
    normalized_value = normalize_for_hash(input_type, value)
    content_hash = hashlib.sha256(
        normalized_value.encode("utf-8")
    ).hexdigest()

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT status, reason, created_at
            FROM scam_reports
            WHERE input_type = ?
              AND content_hash = ?
            ORDER BY id DESC
        """, (input_type, content_hash)).fetchall()

    counts = {
        "PENDING": 0,
        "CONFIRMED": 0,
        "REJECTED": 0
    }
    confirmed_reasons = set()
    pending_reasons = set()
    last_reported_at = None

    for row in rows:
        status = row["status"]
        if status in counts:
            counts[status] += 1
        reason_key = (row["reason"] or "").strip().lower()
        if status == "CONFIRMED" and reason_key:
            confirmed_reasons.add(reason_key)
        elif status == "PENDING" and reason_key:
            pending_reasons.add(reason_key)

        created_at = row["created_at"]
        if created_at and (last_reported_at is None or created_at > last_reported_at):
            last_reported_at = created_at

    if counts["CONFIRMED"] > 0:
        reputation = "COMMUNITY_FLAGGED"
    elif counts["PENDING"] > 0:
        reputation = "UNDER_REVIEW"
    else:
        reputation = "NO_REPORTS_FOUND"

    # Compute community evidence-strength heuristic (0-100), not a probability.
    # Uses distinct reasons so repeated duplicate submissions cannot inflate confidence.
    recency_bonus = 0
    if last_reported_at and (confirmed_reasons or pending_reasons):
        try:
            last_dt = datetime.fromisoformat(last_reported_at)
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - last_dt).total_seconds() / 86400.0
            if age_days <= 7:
                recency_bonus = 10
            elif age_days <= 30:
                recency_bonus = 5
        except ValueError:
            recency_bonus = 0

    confirmed_score = (
        min(35 + (len(confirmed_reasons) - 1) * 15, 65)
        if confirmed_reasons
        else 0
    )
    pending_score = (
        min(10 + (len(pending_reasons) - 1) * 5, 25)
        if pending_reasons
        else 0
    )
    rejected_penalty = counts["REJECTED"] * 15

    raw_confidence = confirmed_score + pending_score + recency_bonus - rejected_penalty
    if not rows:
        confidence_score = 0
    else:
        confidence_score = max(0, min(raw_confidence, 100))

    if confidence_score >= 70:
        confidence_level = "HIGH"
    elif confidence_score >= 40:
        confidence_level = "MEDIUM"
    elif confidence_score > 0:
        confidence_level = "LOW"
    else:
        confidence_level = "NONE"

    distinct_reasons = len(confirmed_reasons | pending_reasons)

    return {
        "input_type": input_type,
        "reputation": reputation,
        "total_reports": sum(counts.values()),
        "pending_reports": counts["PENDING"],
        "confirmed_reports": counts["CONFIRMED"],
        "rejected_reports": counts["REJECTED"],
        "confidence_score": confidence_score,
        "confidence_level": confidence_level,
        "last_reported_at": last_reported_at,
        "evidence_breakdown": {
            "confirmed_reports": counts["CONFIRMED"],
            "pending_reports": counts["PENDING"],
            "rejected_reports": counts["REJECTED"],
            "distinct_active_reasons": distinct_reasons,
            "recency_bonus": recency_bonus,
        },
        "disclaimer": (
            "Community reports and confidence scores reflect user-submitted evidence "
            "strength, not a statistical probability of malicious activity."
        )
    }


def update_report_status(report_id: int, status: str):
    if status not in {"CONFIRMED", "REJECTED", "PENDING"}:
        raise ValueError("Invalid report status.")

    audit_timestamp = datetime.now(timezone.utc).isoformat()
    moderated_at = audit_timestamp if status in {"CONFIRMED", "REJECTED"} else None

    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE scam_reports
            SET status = ?,
                moderated_at = ?
            WHERE id = ?
        """, (status, moderated_at, report_id))

        if cursor.rowcount == 0:
            return None

        if status in {"CONFIRMED", "REJECTED"}:
            prev_row = connection.execute("""
                SELECT event_hash
                FROM moderation_audit_log
                ORDER BY id DESC
                LIMIT 1
            """).fetchone()
            previous_hash = prev_row["event_hash"] if prev_row and prev_row["event_hash"] else GENESIS_HASH

            audit_cursor = connection.execute("""
                INSERT INTO moderation_audit_log (
                    report_id, action, created_at, previous_hash, event_hash, anchor_status
                )
                VALUES (?, ?, ?, ?, '', 'PENDING')
            """, (report_id, status, audit_timestamp, previous_hash))

            event_id = audit_cursor.lastrowid
            event_hash = compute_event_hash(
                event_id=event_id,
                report_id=report_id,
                action=status,
                timestamp=audit_timestamp,
                previous_hash=previous_hash,
            )
            connection.execute("""
                UPDATE moderation_audit_log
                SET event_hash = ?
                WHERE id = ?
            """, (event_hash, event_id))

    return get_report(report_id)


def get_report_statistics():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT status, COUNT(*) AS total
            FROM scam_reports
            GROUP BY status
        """).fetchall()

    counts = {
        "PENDING": 0,
        "CONFIRMED": 0,
        "REJECTED": 0
    }

    for row in rows:
        counts[row["status"]] = row["total"]

    return {
        "total_reports": sum(counts.values()),
        "pending_reports": counts["PENDING"],
        "confirmed_reports": counts["CONFIRMED"],
        "rejected_reports": counts["REJECTED"]
    }


def get_moderation_audit_logs(limit: int = 100):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, report_id, action, created_at,
                   previous_hash, event_hash, anchor_status, tx_hash, anchored_at
            FROM moderation_audit_log
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


def get_moderation_audit_logs_ordered():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, report_id, action, created_at,
                   previous_hash, event_hash, anchor_status, tx_hash, anchored_at
            FROM moderation_audit_log
            ORDER BY id ASC
        """).fetchall()

    return [dict(row) for row in rows]


def get_audit_event(event_id: int):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, report_id, action, created_at,
                   previous_hash, event_hash, anchor_status, tx_hash, anchored_at
            FROM moderation_audit_log
            WHERE id = ?
        """, (event_id,)).fetchone()

    return dict(row) if row else None


def update_audit_anchor_status(
    event_id: int,
    anchor_status: str,
    tx_hash: str | None = None,
    anchored_at: str | None = None,
):
    if anchor_status not in {"PENDING", "ANCHORED", "FAILED"}:
        raise ValueError("Invalid anchor status.")

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE moderation_audit_log
            SET anchor_status = ?,
                tx_hash = COALESCE(?, tx_hash),
                anchored_at = COALESCE(?, anchored_at)
            WHERE id = ?
        """, (anchor_status, tx_hash, anchored_at, event_id))

        if cursor.rowcount == 0:
            return None

    return get_audit_event(event_id)


def record_scan_activity(
    input_type: str,
    value: str,
    risk_score: int | None,
    risk_level: str,
):
    """
    Persist a privacy-preserving scan activity record using a server-side
    HMAC-SHA256 keyed fingerprint (prevents phone/URL dictionary enumeration;
    never stores raw messages, phone numbers, or complete URLs).
    """
    normalized_value = normalize_for_hash(input_type, value)
    content_hash = hmac.new(
        _get_scan_hmac_key(),
        normalized_value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO scan_activity (
                input_type,
                content_hash,
                risk_score,
                risk_level,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (input_type, content_hash, risk_score, risk_level, created_at))
        scan_id = cursor.lastrowid

    return {
        "id": scan_id,
        "input_type": input_type,
        "content_hash": content_hash,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "created_at": created_at,
    }


def get_scan_statistics():
    """Return aggregate scan activity counts using SQLite queries (no PII)."""
    with get_connection() as connection:
        type_rows = connection.execute("""
            SELECT input_type, COUNT(*) AS total
            FROM scan_activity
            GROUP BY input_type
        """).fetchall()

        risk_rows = connection.execute("""
            SELECT risk_level, COUNT(*) AS total
            FROM scan_activity
            GROUP BY risk_level
        """).fetchall()

        date_rows = connection.execute("""
            SELECT substr(created_at, 1, 10) AS scan_date, COUNT(*) AS total
            FROM scan_activity
            GROUP BY scan_date
            ORDER BY scan_date ASC
        """).fetchall()

    by_type = {"url": 0, "phone": 0, "message": 0}
    for row in type_rows:
        if row["input_type"] in by_type:
            by_type[row["input_type"]] = row["total"]

    by_risk_level = {}
    for row in risk_rows:
        by_risk_level[row["risk_level"]] = row["total"]

    by_date = [
        {"date": row["scan_date"], "count": row["total"]}
        for row in date_rows
        if row["scan_date"]
    ]

    return {
        "total_scans": sum(by_type.values()),
        "by_type": by_type,
        "by_risk_level": by_risk_level,
        "by_date": by_date,
    }


def get_recent_scans(limit: int = 20):
    """Return recent scan metadata without exposing raw user inputs."""
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, input_type, content_hash, risk_score, risk_level, created_at
            FROM scan_activity
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]
