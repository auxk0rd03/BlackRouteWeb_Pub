#!/usr/bin/env python3
"""
Safe, apostrophe-proof SQLite hot backup and ECDSA-P256 manifest signing helper.
Eliminates SQL path interpolation and symlink races (CWE-377).
"""

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.core.security import atomic_write_private_file, sign_payload_ecdsa_p256


def _validate_no_symlink_path(p: Path) -> None:
    if "\x00" in str(p):
        raise ValueError("Null byte rejected in path.")
    if p.is_symlink():
        raise ValueError(f"Security Violation (CWE-377): Symlink rejected at '{p}'.")


def backup_and_sign_database(db_path: Path, backup_dir: Path) -> dict:
    _validate_no_symlink_path(db_path)
    _validate_no_symlink_path(backup_dir)

    if not db_path.exists() or not db_path.is_file():
        raise FileNotFoundError(f"Source database '{db_path}' does not exist.")

    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    if backup_dir.is_symlink():
        raise ValueError(f"Security Violation (CWE-377): Backup directory '{backup_dir}' is a symlink.")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    snap_name = f"blackroute_snapshot_{stamp}.db"
    out_file = backup_dir / snap_name
    _validate_no_symlink_path(out_file)

    fd, tmp_name = tempfile.mkstemp(prefix=".snap_", suffix=".db", dir=str(backup_dir))
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        os.chmod(tmp_path, 0o600)
        src_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
        dst_conn = sqlite3.connect(str(tmp_path), timeout=30.0)
        try:
            src_conn.backup(dst_conn)
            dst_conn.commit()
        finally:
            dst_conn.close()
            src_conn.close()
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out_file)
        os.chmod(out_file, 0o600)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise

    sha256_full = hashlib.sha256(out_file.read_bytes()).hexdigest()
    manifest_core = {
        "snapshot_file": snap_name,
        "source_db_name": db_path.name,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "size_bytes": out_file.stat().st_size,
        "sha256": sha256_full,
    }
    signature = sign_payload_ecdsa_p256(
        json.dumps(manifest_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    manifest = {**manifest_core, "signature": signature}
    manifest_path = backup_dir / f"{snap_name}.manifest.json"
    atomic_write_private_file(
        manifest_path,
        json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
        mode=0o600,
    )

    return {
        "snapshot_path": str(out_file),
        "manifest_path": str(manifest_path),
        "stamp": stamp,
        "sha256": sha256_full,
        "key_id": signature["key_id"],
        "signature_hex": signature["signature_hex"],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Safe SQLite hot backup and ECDSA-P256 manifest signer.")
    parser.add_argument("db_path", nargs="?", default="data/blackroute_archive.db")
    parser.add_argument("backup_dir", nargs="?", default="data/backups")
    parser.add_argument("--json", action="store_true", help="Emit JSON result instead of HTMX OOB badge.")
    args = parser.parse_args(argv)

    result = backup_and_sign_database(Path(args.db_path), Path(args.backup_dir))
    if args.json:
        print(json.dumps(result))
    else:
        short_hash = result["sha256"][:12].upper()
        print(
            f'<span id="audit-lock-badge" hx-swap-oob="true" class="val-pos">'
            f'[AUDIT_LOCK: {result["stamp"]} // SHA256:{short_hash} // SIGNED:{result["key_id"]}]</span>'
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
