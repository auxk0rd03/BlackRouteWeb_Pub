import hashlib
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.core.security import (
    get_or_create_signing_identity,
    harden_sqlite_file_permissions,
    redact_secrets,
    sign_payload_ecdsa_p256,
    verify_payload_ecdsa_p256,
)

_AUDIT_LOCK = threading.Lock()
_GENESIS_HASH = "0" * 64

AUDIT_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    signer_key_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action, outcome);
"""


def _open_audit_db(db_path: Optional[Path | str] = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(str(target), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


def init_audit_store(db_path: Optional[Path | str] = None) -> None:
    """Initialize durable audit_events table and harden SQLite file permissions."""
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    conn = _open_audit_db(target)
    try:
        conn.executescript(AUDIT_EVENTS_DDL)
        conn.commit()
    finally:
        conn.close()
    harden_sqlite_file_permissions(target)


def _append_audit_jsonl(record: Dict[str, Any]) -> None:
    audit_dir = Path(settings.AUDIT_DIR)
    if audit_dir.is_symlink():
        raise ValueError(f"Security Violation (CWE-377): Audit directory '{audit_dir}' is a symlink.")
    audit_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(audit_dir, 0o700)
    except OSError:
        pass

    log_file = audit_dir / "audit_log.jsonl"
    if log_file.is_symlink():
        raise ValueError(f"Security Violation (CWE-377): Audit log file '{log_file}' is a symlink.")

    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(log_file), flags, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(log_file, 0o600)
    except OSError:
        pass


def _compute_entry_hash(canonical_fields: Dict[str, Any], prev_hash: str) -> str:
    payload = json.dumps(canonical_fields, sort_keys=True, separators=(",", ":")) + prev_hash
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(
    actor: str,
    role: str,
    action: str,
    resource: str,
    source_ip: str,
    outcome: str,
    details: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Persist a redacted, hash-chained, ECDSA-P256-signed structured audit record
    into SQLite (`audit_events`) and append-only JSONL (`audit_log.jsonl`).
    """
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    clean_actor = redact_secrets(str(actor or "anonymous"))[:128]
    clean_role = redact_secrets(str(role or "none"))[:64]
    clean_action = str(action or "UNKNOWN")[:128]
    clean_resource = redact_secrets(str(resource or ""))[:512]
    clean_ip = redact_secrets(str(source_ip or "unknown"))[:128]
    clean_outcome = str(outcome or "UNKNOWN")[:64]

    raw_details = details if isinstance(details, dict) else {}
    redacted_details_str = redact_secrets(json.dumps(raw_details, sort_keys=True, default=str))

    event_id = f"EVT-{uuid.uuid4().hex}"
    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    with _AUDIT_LOCK:
        conn = _open_audit_db(target)
        try:
            conn.executescript(AUDIT_EVENTS_DDL)
            row = conn.execute("SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = str(row["entry_hash"]) if row else _GENESIS_HASH

            canonical_fields = {
                "event_id": event_id,
                "timestamp_utc": timestamp_utc,
                "actor": clean_actor,
                "role": clean_role,
                "action": clean_action,
                "resource": clean_resource,
                "source_ip": clean_ip,
                "outcome": clean_outcome,
                "details_json": redacted_details_str,
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_entry_hash(canonical_fields, prev_hash)
            sig = sign_payload_ecdsa_p256(entry_hash.encode("ascii"))

            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp_utc, actor, role, action, resource,
                    source_ip, outcome, details_json, prev_hash, entry_hash,
                    signature_hex, signer_key_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp_utc,
                    clean_actor,
                    clean_role,
                    clean_action,
                    clean_resource,
                    clean_ip,
                    clean_outcome,
                    redacted_details_str,
                    prev_hash,
                    entry_hash,
                    sig["signature_hex"],
                    sig["key_id"],
                ),
            )
            conn.commit()
        finally:
            conn.close()

        harden_sqlite_file_permissions(target)

        record = {
            **canonical_fields,
            "entry_hash": entry_hash,
            "signature_hex": sig["signature_hex"],
            "signer_key_id": sig["key_id"],
        }
        try:
            _append_audit_jsonl(record)
        except OSError:
            pass
        return record


def verify_audit_chain(db_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Verify hash-chain continuity and ECDSA P-256 signatures across all audit_events."""
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    if not target.exists():
        return {"valid": True, "total_events": 0, "errors": []}

    ident = get_or_create_signing_identity()
    pub_pem = ident["public_key_pem"]
    expected_key_id = ident["key_id"]

    conn = _open_audit_db(target)
    try:
        conn.executescript(AUDIT_EVENTS_DDL)
        rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
    finally:
        conn.close()

    errors: List[str] = []
    expected_prev = _GENESIS_HASH
    for r in rows:
        seq = r["seq"]
        if r["prev_hash"] != expected_prev:
            errors.append(f"seq={seq}: prev_hash mismatch")

        canonical_fields = {
            "event_id": r["event_id"],
            "timestamp_utc": r["timestamp_utc"],
            "actor": r["actor"],
            "role": r["role"],
            "action": r["action"],
            "resource": r["resource"],
            "source_ip": r["source_ip"],
            "outcome": r["outcome"],
            "details_json": r["details_json"],
            "prev_hash": r["prev_hash"],
        }
        recomputed = _compute_entry_hash(canonical_fields, r["prev_hash"])
        if recomputed != r["entry_hash"]:
            errors.append(f"seq={seq}: entry_hash tampering detected")

        if r["signer_key_id"] != expected_key_id:
            errors.append(f"seq={seq}: unknown signer_key_id '{r['signer_key_id']}'")
        elif not verify_payload_ecdsa_p256(r["entry_hash"].encode("ascii"), r["signature_hex"], pub_pem):
            errors.append(f"seq={seq}: ECDSA signature verification failed")

        expected_prev = r["entry_hash"]

    return {
        "valid": len(errors) == 0,
        "total_events": len(rows),
        "errors": errors,
    }


def list_audit_events(
    limit: int = 100,
    offset: int = 0,
    db_path: Optional[Path | str] = None,
) -> List[Dict[str, Any]]:
    """Return recent structured audit events in descending chronological order."""
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    if not target.exists():
        return []
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    conn = _open_audit_db(target)
    try:
        conn.executescript(AUDIT_EVENTS_DDL)
        rows = conn.execute(
            "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ? OFFSET ?",
            (safe_limit, safe_offset),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
