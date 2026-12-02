import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from fastapi import Depends, HTTPException, Request

from app.core.audit_log import record_audit_event
from app.core.config import settings
from app.core.security import (
    _get_enclave_cache_dir,
    _get_master_key,
    decrypt_sensitive_field,
    encrypt_sensitive_field,
    harden_sqlite_file_permissions,
)

SESSION_COOKIE_NAME = "blackroute_session"
LOGIN_CSRF_COOKIE_NAME = "blackroute_login_csrf"
PBKDF2_ITERATIONS = 600_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
_WEAK_PASSWORDS = frozenset({
    "password123!",
    "admin123456!",
    "welcome1234!",
    "qwerty12345!",
    "blackroute1!",
})
_SESSION_CSRF_AAD = b"BLACKROUTE-SESSION-CSRF-V1"

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "viewer": frozenset({"ui:view", "status:read", "archive:view", "compliance:read"}),
    "operator": frozenset({
        "ui:view",
        "status:read",
        "archive:view",
        "compliance:read",
        "scan:run",
        "evidence:view",
        "archive:label",
        "report:generate",
    }),
    "exporter": frozenset({
        "ui:view",
        "status:read",
        "archive:view",
        "compliance:read",
        "export:data",
    }),
    "admin": frozenset({
        "ui:view",
        "status:read",
        "archive:view",
        "compliance:read",
        "scan:run",
        "evidence:view",
        "archive:label",
        "report:generate",
        "export:data",
        "audit:view",
        "user:manage",
    }),
}

AUTH_DDL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    encrypted_profile TEXT NOT NULL DEFAULT '',
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    source_ip TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked);
"""


@dataclass(frozen=True)
class AuthPrincipal:
    username: str
    role: str
    permissions: FrozenSet[str]
    csrf_token: str
    auth_method: str
    session_id_hash: str = ""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    return (dt or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _open_auth_db(db_path: Optional[Path | str] = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(str(target), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def validate_username(username: str) -> str:
    """Validate and normalize an operator username (3-64 alphanumeric/._- chars)."""
    clean = (username or "").strip()
    if not USERNAME_RE.fullmatch(clean):
        raise ValueError(
            "Username must be 3-64 characters, start with a letter or digit, "
            "and contain only letters, digits, '.', '_', or '-'."
        )
    return clean


def validate_password_strength(password: str, username: str = "") -> None:
    """Enforce enterprise credential complexity policy (12+ chars, 4 classes)."""
    if not isinstance(password, str) or "\x00" in password:
        raise ValueError("Password must be a valid string without null bytes.")
    if len(password) < PASSWORD_MIN_LENGTH or len(password) > PASSWORD_MAX_LENGTH:
        raise ValueError(
            f"Password must be between {PASSWORD_MIN_LENGTH} and {PASSWORD_MAX_LENGTH} characters."
        )
    has_upper = any("A" <= ch <= "Z" for ch in password)
    has_lower = any("a" <= ch <= "z" for ch in password)
    has_digit = any("0" <= ch <= "9" for ch in password)
    has_special = any(not ch.isalnum() and not ch.isspace() for ch in password)
    if not (has_upper and has_lower and has_digit and has_special):
        raise ValueError(
            "Password must include at least one uppercase letter, lowercase letter, digit, and special symbol."
        )
    clean_user = (username or "").strip().lower()
    if clean_user and password.strip().lower() == clean_user:
        raise ValueError("Password cannot match the username.")
    if password.strip().lower() in _WEAK_PASSWORDS:
        raise ValueError("Password matches a prohibited common credential.")


def _verifier_aad(username: str) -> bytes:
    return f"BLACKROUTE-USER-VERIFIER-V1:{username.strip().lower()}".encode("utf-8")


def _profile_aad(username: str) -> bytes:
    return f"BLACKROUTE-USER-PROFILE-V1:{username.strip().lower()}".encode("utf-8")


def hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 (600,000 iterations)."""
    if not password or not isinstance(password, str):
        raise ValueError("Password must be a non-empty string.")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a password against a PBKDF2-HMAC-SHA256 hash using constant-time comparison."""
    if not password or not encoded:
        return False
    try:
        scheme, iters_str, salt_hex, dk_hex = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        if iters < 100_000:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except (ValueError, TypeError):
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(candidate, expected)


def seal_password_verifier(username: str, password: str) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 and seal verifier inside username-bound AES-256-GCM."""
    pbkdf2_hash = hash_password(password)
    return encrypt_sensitive_field(pbkdf2_hash, aad=_verifier_aad(username))


def verify_sealed_password(username: str, password: str, stored_verifier: str) -> bool:
    """Verify password against an AES-256-GCM-sealed or legacy PBKDF2 verifier; fail closed."""
    if not password or not stored_verifier:
        return False
    raw_hash = stored_verifier
    if stored_verifier.startswith("ENC:AES256GCM:"):
        try:
            raw_hash = decrypt_sensitive_field(stored_verifier, aad=_verifier_aad(username))
        except Exception:
            return False
    return verify_password(password, raw_hash)


def seal_user_profile(username: str, profile: Dict[str, Any]) -> str:
    """Encrypt operator metadata JSON using username-bound AES-256-GCM."""
    payload = json.dumps(profile, sort_keys=True, separators=(",", ":"))
    return encrypt_sensitive_field(payload, aad=_profile_aad(username))


def unseal_user_profile(username: str, blob: Optional[str]) -> Dict[str, Any]:
    """Decrypt operator metadata JSON; return empty dict if absent or unreadable."""
    if not blob:
        return {}
    try:
        raw = decrypt_sensitive_field(blob, aad=_profile_aad(username))
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _dummy_pbkdf2_delay(password: str) -> None:
    """Mitigate CWE-208 timing side-channels when user is missing, inactive, or locked."""
    hashlib.pbkdf2_hmac(
        "sha256",
        (password or "").encode("utf-8", errors="ignore"),
        b"BLACKROUTE_TIMING_PAD_V1",
        PBKDF2_ITERATIONS,
    )


def _ensure_auth_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(AUTH_DDL)
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "encrypted_profile" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN encrypted_profile TEXT NOT NULL DEFAULT ''")
    if "last_login_at" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")


def _purge_legacy_plaintext_bootstrap() -> None:
    """Overwrite and delete any legacy plaintext bootstrap_admin.txt file from the enclave cache."""
    try:
        boot_file = _get_enclave_cache_dir() / "bootstrap_admin.txt"
    except Exception:
        return
    if boot_file.is_symlink():
        try:
            boot_file.unlink()
        except OSError:
            pass
        return
    if boot_file.is_file():
        try:
            size = max(boot_file.stat().st_size, 1)
            with open(boot_file, "r+b") as f:
                f.write(b"\x00" * size)
                f.flush()
                os.fsync(f.fileno())
            boot_file.unlink()
        except OSError:
            pass


def init_auth_store(db_path: Optional[Path | str] = None) -> None:
    """Initialize users/sessions tables; support optional headless env bootstrap with zero plaintext files."""
    _purge_legacy_plaintext_bootstrap()
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    conn = _open_auth_db(target)
    bootstrapped_admin: Optional[str] = None
    try:
        _ensure_auth_schema(conn)
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        env_pass = os.environ.get("BLACKROUTE_ADMIN_PASSWORD", "").strip()
        if int(row["cnt"] or 0) == 0 and env_pass:
            admin_user = validate_username(os.environ.get("BLACKROUTE_ADMIN_USER", "admin") or "admin")
            validate_password_strength(env_pass, admin_user)
            now_s = _utc_iso()
            sealed_pw = seal_password_verifier(admin_user, env_pass)
            sealed_prof = seal_user_profile(
                admin_user,
                {
                    "display_name": "Primary Administrator",
                    "organization": "CyberNest Security Operations",
                    "provisioning_source": "env_bootstrap",
                    "created_by": "environment",
                    "password_rotated_at": now_s,
                },
            )
            conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, is_active, failed_attempts,
                    encrypted_profile, created_at, updated_at
                )
                VALUES (?, ?, 'admin', 1, 0, ?, ?, ?)
                """,
                (admin_user, sealed_pw, sealed_prof, now_s, now_s),
            )
            bootstrapped_admin = admin_user
        conn.commit()
    finally:
        conn.close()
    harden_sqlite_file_permissions(target)
    if bootstrapped_admin:
        record_audit_event(
            actor=bootstrapped_admin,
            role="admin",
            action="AUTH_ENV_BOOTSTRAP",
            resource="users",
            source_ip="local",
            outcome="ALLOW",
            details={"provisioning_source": "env_bootstrap"},
            db_path=target,
        )


def needs_initial_setup(db_path: Optional[Path | str] = None) -> bool:
    """Return True when no operator accounts have been provisioned yet."""
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    conn = _open_auth_db(target)
    try:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return int(row["cnt"] or 0) == 0
    finally:
        conn.close()


def initialize_first_admin(
    username: str,
    password: str,
    display_name: str = "",
    organization: str = "",
    source_ip: str = "local",
    provisioning_source: str = "web_initial_setup",
    db_path: Optional[Path | str] = None,
) -> Dict[str, str]:
    """Atomically provision the initial administrator account when the user store is empty."""
    clean_user = validate_username(username)
    validate_password_strength(password, clean_user)
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)

    now_s = _utc_iso()
    sealed_pw = seal_password_verifier(clean_user, password)
    sealed_prof = seal_user_profile(
        clean_user,
        {
            "display_name": (display_name or "").strip()[:80] or "Lead Security Auditor",
            "organization": (organization or "").strip()[:80] or "Enterprise Security Operations",
            "provisioning_source": provisioning_source,
            "created_by": "initial_setup",
            "password_rotated_at": now_s,
        },
    )

    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(str(target), timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    uid = 0
    try:
        _ensure_auth_schema(conn)
        conn.execute("BEGIN IMMEDIATE")
        cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        if int(cnt_row["cnt"] or 0) > 0:
            conn.execute("ROLLBACK")
            raise PermissionError("Initial administrator setup has already been completed.")
        cur = conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role, is_active, failed_attempts,
                encrypted_profile, created_at, updated_at
            )
            VALUES (?, ?, 'admin', 1, 0, ?, ?, ?)
            """,
            (clean_user, sealed_pw, sealed_prof, now_s, now_s),
        )
        uid = int(cur.lastrowid)
        conn.execute("COMMIT")
    except Exception:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()

    harden_sqlite_file_permissions(target)
    record_audit_event(
        actor=clean_user,
        role="admin",
        action="AUTH_INITIAL_SETUP",
        resource="/setup",
        source_ip=source_ip,
        outcome="ALLOW",
        details={"provisioning_source": provisioning_source},
        db_path=target,
    )
    return {"id": str(uid), "username": clean_user, "role": "admin"}


def create_user(
    username: str,
    password: str,
    role: str = "viewer",
    db_path: Optional[Path | str] = None,
    display_name: str = "",
    organization: str = "",
    created_by: str = "system",
    provisioning_source: str = "admin_or_api",
) -> int:
    clean_user = validate_username(username)
    validate_password_strength(password, clean_user)
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unsupported role '{role}'.")
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    now_s = _utc_iso()
    sealed_pw = seal_password_verifier(clean_user, password)
    sealed_prof = seal_user_profile(
        clean_user,
        {
            "display_name": (display_name or "").strip()[:80] or clean_user,
            "organization": (organization or "").strip()[:80] or "CyberNest Security Operations",
            "provisioning_source": provisioning_source,
            "created_by": (created_by or "system").strip()[:64],
            "password_rotated_at": now_s,
        },
    )
    conn = _open_auth_db(target)
    try:
        _ensure_auth_schema(conn)
        cur = conn.execute(
            """
            INSERT INTO users (
                username, password_hash, role, is_active, failed_attempts,
                encrypted_profile, created_at, updated_at
            )
            VALUES (?, ?, ?, 1, 0, ?, ?, ?)
            """,
            (clean_user, sealed_pw, role, sealed_prof, now_s, now_s),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def authenticate_user(
    username: str,
    password: str,
    source_ip: str = "unknown",
    db_path: Optional[Path | str] = None,
) -> Optional[Dict[str, str]]:
    """Verify encrypted credentials with timing mitigation, lockout, and durable audit logging."""
    clean_user = (username or "").strip()
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    conn = _open_auth_db(target)
    audit_payload: Optional[Dict[str, Any]] = None
    result: Optional[Dict[str, str]] = None
    try:
        _ensure_auth_schema(conn)
        row = conn.execute("SELECT * FROM users WHERE username = ?", (clean_user,)).fetchone()
        if not row or not row["is_active"]:
            _dummy_pbkdf2_delay(password)
            audit_payload = {
                "actor": clean_user or "unknown",
                "role": "none",
                "outcome": "DENY",
                "details": {"reason": "invalid_user_or_inactive"},
            }
            return None

        locked_until = row["locked_until"]
        if locked_until:
            try:
                if _utc_now() < _parse_iso(locked_until):
                    _dummy_pbkdf2_delay(password)
                    audit_payload = {
                        "actor": clean_user,
                        "role": row["role"],
                        "outcome": "DENY",
                        "details": {"reason": "account_locked"},
                    }
                    return None
            except ValueError:
                pass

        stored_hash = row["password_hash"]
        if not verify_sealed_password(clean_user, password, stored_hash):
            attempts = int(row["failed_attempts"] or 0) + 1
            new_lock = (
                _utc_iso(_utc_now() + timedelta(minutes=LOCKOUT_MINUTES))
                if attempts >= MAX_FAILED_ATTEMPTS
                else None
            )
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                (attempts, new_lock, _utc_iso(), row["id"]),
            )
            conn.commit()
            audit_payload = {
                "actor": clean_user,
                "role": row["role"],
                "outcome": "DENY",
                "details": {"reason": "bad_credentials", "failed_attempts": attempts},
            }
            return None

        now_s = _utc_iso()
        upgraded_hash = (
            stored_hash
            if stored_hash.startswith("ENC:AES256GCM:")
            else seal_password_verifier(clean_user, password)
        )
        conn.execute(
            """
            UPDATE users
            SET failed_attempts = 0, locked_until = NULL, password_hash = ?,
                last_login_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (upgraded_hash, now_s, now_s, row["id"]),
        )
        conn.commit()
        audit_payload = {
            "actor": clean_user,
            "role": row["role"],
            "outcome": "ALLOW",
            "details": None,
        }
        result = {"id": str(row["id"]), "username": row["username"], "role": row["role"]}
    finally:
        conn.close()
        if audit_payload is not None:
            record_audit_event(
                actor=audit_payload["actor"],
                role=audit_payload["role"],
                action="AUTH_LOGIN",
                resource="/login",
                source_ip=source_ip,
                outcome=audit_payload["outcome"],
                details=audit_payload["details"],
                db_path=target,
            )
    return result


def change_user_password(
    username: str,
    current_password: str,
    new_password: str,
    keep_session_hash: str = "",
    source_ip: str = "unknown",
    db_path: Optional[Path | str] = None,
) -> None:
    """Verify current password, enforce complexity, rotate AES-256-GCM verifier, and revoke other sessions."""
    clean_user = validate_username(username)
    validate_password_strength(new_password, clean_user)
    if hmac.compare_digest(current_password or "", new_password):
        raise ValueError("New password must differ from your current password.")

    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    conn = _open_auth_db(target)
    role = "viewer"
    try:
        _ensure_auth_schema(conn)
        row = conn.execute("SELECT * FROM users WHERE username = ? AND is_active = 1", (clean_user,)).fetchone()
        if not row or not verify_sealed_password(clean_user, current_password, row["password_hash"]):
            raise ValueError("Current password verification failed.")
        role = row["role"]
        now_s = _utc_iso()
        profile = unseal_user_profile(clean_user, row["encrypted_profile"])
        profile["password_rotated_at"] = now_s
        sealed_pw = seal_password_verifier(clean_user, new_password)
        sealed_prof = seal_user_profile(clean_user, profile)
        conn.execute(
            """
            UPDATE users
            SET password_hash = ?, encrypted_profile = ?, failed_attempts = 0,
                locked_until = NULL, updated_at = ?
            WHERE id = ?
            """,
            (sealed_pw, sealed_prof, now_s, row["id"]),
        )
        if keep_session_hash:
            conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND session_id_hash != ?",
                (row["id"], keep_session_hash),
            )
        else:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["id"],))
        conn.commit()
    finally:
        conn.close()

    harden_sqlite_file_permissions(target)
    record_audit_event(
        actor=clean_user,
        role=role,
        action="AUTH_PASSWORD_CHANGED",
        resource="/account/password",
        source_ip=source_ip,
        outcome="ALLOW",
        db_path=target,
    )


def provision_or_reset_cli_admin(
    username: str,
    password: str,
    db_path: Optional[Path | str] = None,
) -> str:
    """Create or reset a local administrator account via interactive CLI without plaintext files."""
    clean_user = validate_username(username)
    validate_password_strength(password, clean_user)
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    now_s = _utc_iso()
    sealed_pw = seal_password_verifier(clean_user, password)
    conn = _open_auth_db(target)
    status = "created"
    try:
        _ensure_auth_schema(conn)
        existing = conn.execute("SELECT * FROM users WHERE username = ?", (clean_user,)).fetchone()
        if existing:
            profile = unseal_user_profile(clean_user, existing["encrypted_profile"])
            profile["provisioning_source"] = "cli_init_admin"
            profile["password_rotated_at"] = now_s
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?, role = 'admin', is_active = 1,
                    failed_attempts = 0, locked_until = NULL,
                    encrypted_profile = ?, updated_at = ?
                WHERE id = ?
                """,
                (sealed_pw, seal_user_profile(clean_user, profile), now_s, existing["id"]),
            )
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (existing["id"],))
            status = "updated"
        else:
            sealed_prof = seal_user_profile(
                clean_user,
                {
                    "display_name": "CLI Administrator",
                    "organization": "CyberNest Security Operations",
                    "provisioning_source": "cli_init_admin",
                    "created_by": "cli",
                    "password_rotated_at": now_s,
                },
            )
            conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, is_active, failed_attempts,
                    encrypted_profile, created_at, updated_at
                )
                VALUES (?, ?, 'admin', 1, 0, ?, ?, ?)
                """,
                (clean_user, sealed_pw, sealed_prof, now_s, now_s),
            )
        conn.commit()
    finally:
        conn.close()

    harden_sqlite_file_permissions(target)
    record_audit_event(
        actor=clean_user,
        role="admin",
        action="AUTH_CLI_ADMIN_PROVISIONED",
        resource="cli://init-admin",
        source_ip="local",
        outcome="ALLOW",
        details={"mode": status},
        db_path=target,
    )
    return status


def list_users_for_admin(db_path: Optional[Path | str] = None) -> List[Dict[str, Any]]:
    """Return operator account summaries with decrypted profile metadata (never credential hashes)."""
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    conn = _open_auth_db(target)
    try:
        _ensure_auth_schema(conn)
        rows = conn.execute(
            """
            SELECT id, username, role, is_active, failed_attempts, locked_until,
                   encrypted_profile, last_login_at, created_at
            FROM users
            ORDER BY id ASC
            """
        ).fetchall()
    finally:
        conn.close()

    now_dt = _utc_now()
    users: List[Dict[str, Any]] = []
    for row in rows:
        profile = unseal_user_profile(row["username"], row["encrypted_profile"])
        locked_until = row["locked_until"]
        is_locked = False
        if locked_until:
            try:
                is_locked = now_dt < _parse_iso(locked_until)
            except ValueError:
                is_locked = False
        users.append({
            "id": int(row["id"]),
            "username": row["username"],
            "role": row["role"],
            "is_active": bool(row["is_active"]),
            "failed_attempts": int(row["failed_attempts"] or 0),
            "locked_until": locked_until or "",
            "is_locked": is_locked,
            "last_login_at": row["last_login_at"] or "Never",
            "created_at": row["created_at"],
            "display_name": str(profile.get("display_name") or row["username"]),
            "organization": str(profile.get("organization") or "CyberNest Security Operations"),
            "provisioning_source": str(profile.get("provisioning_source") or "legacy"),
        })
    return users


def manage_user_account(
    actor: str,
    target_user_id: int,
    action: str,
    source_ip: str = "unknown",
    db_path: Optional[Path | str] = None,
) -> str:
    """Unlock, deactivate, or activate a user account while protecting the last active admin."""
    if action not in ("unlock", "deactivate", "activate"):
        raise ValueError(f"Unsupported user management action '{action}'.")
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    init_auth_store(target)
    conn = _open_auth_db(target)
    target_username = ""
    target_role = ""
    try:
        _ensure_auth_schema(conn)
        row = conn.execute("SELECT * FROM users WHERE id = ?", (int(target_user_id),)).fetchone()
        if not row:
            raise ValueError("Target operator account not found.")
        target_username = row["username"]
        target_role = row["role"]
        now_s = _utc_iso()

        if action == "deactivate":
            if target_username == actor:
                raise ValueError("Administrators cannot deactivate their own active session account.")
            if target_role == "admin" and row["is_active"]:
                cnt_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1"
                ).fetchone()
                if int(cnt_row["cnt"] or 0) <= 1:
                    raise ValueError("Cannot deactivate the last active administrator account.")
            conn.execute("UPDATE users SET is_active = 0, updated_at = ? WHERE id = ?", (now_s, row["id"]))
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["id"],))
        elif action == "activate":
            conn.execute(
                "UPDATE users SET is_active = 1, failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
                (now_s, row["id"]),
            )
        else:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
                (now_s, row["id"]),
            )
        conn.commit()
    finally:
        conn.close()

    harden_sqlite_file_permissions(target)
    record_audit_event(
        actor=actor,
        role="admin",
        action="USER_ACCOUNT_MODIFIED",
        resource=f"/account/users/{target_user_id}/action",
        source_ip=source_ip,
        outcome="ALLOW",
        details={"target_user": target_username, "target_role": target_role, "action": action},
        db_path=target,
    )
    return target_username


def create_session(
    user_id: int,
    username: str,
    role: str,
    source_ip: str = "unknown",
    db_path: Optional[Path | str] = None,
) -> Tuple[str, str]:
    """Create a persistent server-side session and return (raw_session_token, csrf_token)."""
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unsupported role '{role}'.")
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    ttl = int(os.environ.get("BLACKROUTE_SESSION_TTL_SECONDS", "28800"))
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
    csrf_token = secrets.token_urlsafe(32)
    sealed_csrf = encrypt_sensitive_field(csrf_token, aad=_SESSION_CSRF_AAD)
    now_s = _utc_iso()
    exp_s = _utc_iso(_utc_now() + timedelta(seconds=ttl))

    conn = _open_auth_db(target)
    try:
        _ensure_auth_schema(conn)
        conn.execute(
            """
            INSERT INTO sessions (
                session_id_hash, user_id, username, role, csrf_token,
                created_at, expires_at, last_seen_at, source_ip, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (token_hash, int(user_id), username, role, sealed_csrf, now_s, exp_s, now_s, source_ip),
        )
        conn.commit()
    finally:
        conn.close()
    return raw_token, csrf_token


def revoke_session(raw_token: str, db_path: Optional[Path | str] = None) -> None:
    if not raw_token:
        return
    token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    if not target.exists():
        return
    conn = _open_auth_db(target)
    try:
        conn.executescript(AUTH_DDL)
        conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id_hash = ?", (token_hash,))
        conn.commit()
    finally:
        conn.close()


def get_session_from_token(raw_token: str, db_path: Optional[Path | str] = None) -> Optional[AuthPrincipal]:
    if not raw_token or not isinstance(raw_token, str):
        return None
    token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
    target = Path(db_path) if db_path is not None else Path(settings.DB_PATH)
    if not target.exists():
        return None
    conn = _open_auth_db(target)
    try:
        conn.executescript(AUTH_DDL)
        row = conn.execute(
            """
            SELECT s.*, u.is_active, u.role AS user_role
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_id_hash = ? AND s.revoked = 0
            """,
            (token_hash,),
        ).fetchone()
        if not row or not row["is_active"]:
            return None
        if _utc_now() >= _parse_iso(row["expires_at"]):
            conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id_hash = ?", (token_hash,))
            conn.commit()
            return None
        role = row["user_role"]
        if role not in ROLE_PERMISSIONS:
            return None
        conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE session_id_hash = ?",
            (_utc_iso(), token_hash),
        )
        conn.commit()
        csrf_val = decrypt_sensitive_field(row["csrf_token"], aad=_SESSION_CSRF_AAD)
        return AuthPrincipal(
            username=row["username"],
            role=role,
            permissions=ROLE_PERMISSIONS[role],
            csrf_token=csrf_val,
            auth_method="session_cookie",
            session_id_hash=token_hash,
        )
    finally:
        conn.close()


def issue_login_csrf_token() -> Tuple[str, str]:
    """Return (form_token, signed_cookie_value) for pre-login CSRF protection."""
    nonce = secrets.token_urlsafe(24)
    key = _get_master_key()
    sig = hmac.new(key, b"LOGIN-CSRF:" + nonce.encode("ascii"), hashlib.sha256).hexdigest()
    return nonce, f"{nonce}.{sig}"


def verify_login_csrf_token(form_token: Optional[str], cookie_value: Optional[str]) -> bool:
    if not form_token or not cookie_value or "." not in cookie_value:
        return False
    nonce, sig = cookie_value.split(".", 1)
    if not hmac.compare_digest(form_token, nonce):
        return False
    key = _get_master_key()
    expected = hmac.new(key, b"LOGIN-CSRF:" + nonce.encode("ascii"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def cookie_secure_flag() -> bool:
    return os.environ.get("BLACKROUTE_COOKIE_SECURE", "false").lower() == "true"


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


def _is_trusted_proxy_ip(ip_str: str) -> bool:
    raw = os.environ.get("BLACKROUTE_TRUSTED_PROXIES", "127.0.0.1,::1")
    try:
        client_ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        try:
            if "/" in item:
                if client_ip in ipaddress.ip_network(item, strict=False):
                    return True
            elif client_ip == ipaddress.ip_address(item):
                return True
        except ValueError:
            continue
    return False


def _authenticate_trusted_proxy(request: Request) -> Optional[AuthPrincipal]:
    if os.environ.get("BLACKROUTE_TRUST_PROXY_AUTH", "false").lower() != "true":
        return None
    shared_secret = os.environ.get("BLACKROUTE_PROXY_SHARED_SECRET", "")
    if not shared_secret:
        return None
    client_ip = get_client_ip(request)
    if not _is_trusted_proxy_ip(client_ip):
        return None
    hdr_secret = request.headers.get("x-blackroute-proxy-secret", "")
    if not hdr_secret or not hmac.compare_digest(hdr_secret, shared_secret):
        return None
    fwd_user = (request.headers.get("x-forwarded-user") or "").strip()
    fwd_role = (request.headers.get("x-forwarded-role") or "").strip().lower()
    if not fwd_user or fwd_role not in ROLE_PERMISSIONS:
        return None
    csrf_tok = hmac.new(
        _get_master_key(),
        f"PROXY-CSRF:{fwd_user}:{fwd_role}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return AuthPrincipal(
        username=fwd_user,
        role=fwd_role,
        permissions=ROLE_PERMISSIONS[fwd_role],
        csrf_token=csrf_tok,
        auth_method="trusted_proxy",
    )


def _should_redirect_to_login(request: Request) -> bool:
    if request.method.upper() != "GET":
        return False
    if request.url.path.startswith("/api/"):
        return False
    if request.headers.get("hx-request", "").lower() == "true":
        return False
    accept = request.headers.get("accept", "").lower()
    return "text/html" in accept or "*/*" in accept or not accept


async def get_current_principal(request: Request) -> AuthPrincipal:
    """Authenticate current request via session cookie or configured trusted proxy; fail closed."""
    init_auth_store()
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    principal = get_session_from_token(raw_cookie) if raw_cookie else None
    if principal is None:
        principal = _authenticate_trusted_proxy(request)

    if principal is None:
        record_audit_event(
            actor="anonymous",
            role="none",
            action="ACCESS_DENIED",
            resource=request.url.path,
            source_ip=get_client_ip(request),
            outcome="DENY",
            details={"method": request.method, "reason": "unauthenticated"},
        )
        if _should_redirect_to_login(request):
            raise HTTPException(status_code=303, detail="Authentication required", headers={"Location": "/login"})
        raise HTTPException(status_code=401, detail="Authentication required")

    request.state.principal = principal
    return principal


def require_permission(permission: str):
    """FastAPI dependency enforcing role-based permission (default-deny)."""
    async def _dependency(request: Request, principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
        if permission not in principal.permissions:
            record_audit_event(
                actor=principal.username,
                role=principal.role,
                action="ACCESS_DENIED",
                resource=request.url.path,
                source_ip=get_client_ip(request),
                outcome="DENY",
                details={"method": request.method, "required_permission": permission},
            )
            raise HTTPException(status_code=403, detail="Forbidden: insufficient role permission")
        return principal

    return _dependency


async def verify_csrf(
    request: Request,
    principal: AuthPrincipal = Depends(get_current_principal),
) -> AuthPrincipal:
    """Validate session-bound CSRF token on all state-changing requests."""
    if request.method.upper() in ("GET", "HEAD", "OPTIONS"):
        return principal

    submitted = (request.headers.get("x-csrf-token") or "").strip()
    if not submitted:
        ctype = (request.headers.get("content-type") or "").lower()
        if "application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype:
            form = await request.form()
            val = form.get("csrf_token")
            if isinstance(val, str):
                submitted = val.strip()

    if not submitted or not hmac.compare_digest(submitted, principal.csrf_token):
        record_audit_event(
            actor=principal.username,
            role=principal.role,
            action="CSRF_VALIDATION_FAILED",
            resource=request.url.path,
            source_ip=get_client_ip(request),
            outcome="DENY",
            details={"method": request.method},
        )
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    return principal
