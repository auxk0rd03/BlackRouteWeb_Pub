# Operational & Security Runbooks

## 1. TLS Deployment Runbook
### Option A: Reverse Proxy TLS Termination (Recommended for Container Deployments)
1. Provision a valid server certificate and private key at `deploy/certs/server.crt` and `deploy/certs/server.key` (`0600` on key).
2. Configure `BLACKROUTE_ALLOWED_HOSTS` if serving on a hostname other than `127.0.0.1` / `localhost`, and set `BLACKROUTE_ALLOWED_ORIGINS` to the exact `https://host:port` origin.
3. Launch with the hardened TLS profile:
   ```sh
   docker compose --profile tls up -d --build
   ```
   `deploy/nginx-tls.conf` enforces TLS 1.2/1.3, AEAD ciphers, HSTS, and `127.0.0.1:8443` binding.

### Option B: Native Uvicorn TLS
Set `BLACKROUTE_TLS_CERTFILE` and `BLACKROUTE_TLS_KEYFILE` (plus `BLACKROUTE_COOKIE_SECURE=true`) before launching `blackroute_web.py` or running `scripts/docker_entrypoint.sh`.

### Outbound Target CA Trust
Set `BLACKROUTE_CA_BUNDLE=/path/to/enterprise-ca.pem` (non-symlink regular file) to trust internal PKI target servers without disabling TLS verification.

---

## 2. Key Management & Rotation Runbook
- **Production Key Provisioning**: Provide a 32-byte key via `BLACKROUTE_MASTER_KEY_FILE` (mounted `0400`/`0600` secret file) or `BLACKROUTE_MASTER_KEY_HEX` from a secrets manager. If omitted, BlackRoute-Web atomically creates `master.key` (`0600`, `O_NOFOLLOW`) inside `BLACKROUTE_CACHE_DIR`.
- **Initial Administrator Account Provisioning**: BlackRoute-Web stores **zero plaintext credential files** on disk and ships with no default passwords. On an uninitialized database, provision the primary `admin` account via:
  1. The interactive Web Onboarding Wizard (`GET /setup` / `POST /setup` on first launch),
  2. Terminal interactive provisioning (`./launcher.sh init-admin` or `dev.bat init-admin` using hidden `getpass` input), or
  3. Headless environment variables (`BLACKROUTE_ADMIN_USER` and `BLACKROUTE_ADMIN_PASSWORD`, 12+ char 4-class complexity) before first boot.
- **Rotation**: Back up the databases first, rotate keys during a maintenance window by re-encrypting stored `findings` / `findings_evidence_cold` / `users` / `sessions` rows and `signing_identity.enc`, and verify with `scripts/generate_sbom.py --verify` and `verify_audit_chain()`.

---

## 3. Backup, Restore & Audit Chain Verification Runbook
- **Create Signed Hot Backup**:
  ```sh
  sh scripts/backup_and_sign.sh data/blackroute_archive.db data/backups
  ```
  Produces a `0600` `.db` snapshot and `.manifest.json` containing the full SHA-256 digest and ECDSA P-256 signature.
- **Verify Audit Chain Integrity**:
  - Via API (admin session): `GET /api/audit-events/verify`
  - Via Python CLI:
    ```sh
    .venv/bin/python -c "from app.core.audit_log import verify_audit_chain; print(verify_audit_chain())"
    ```
  - Expect `{"valid": true, "total_events": N, "errors": []}`. Any non-empty `errors` indicates chain tampering or an unexpected signing identity and must trigger Incident Response.

---

## 4. Incident Response & Vulnerability Patching Runbook
1. **Detection & Containment**: On suspected compromise or failed audit chain verification, stop the service (`docker compose down`), preserve `data/`, `data/audit/audit_log.jsonl`, and `enclave/` as read-only forensic artifacts, and revoke all active sessions (`UPDATE sessions SET revoked = 1`).
2. **Credential & Key Revocation**: Rotate `BLACKROUTE_MASTER_KEY_FILE`, `BLACKROUTE_PROXY_SHARED_SECRET`, all user passwords, and any target engagement credentials that may have been exposed.
3. **Patch & Supply-Chain Verification**:
   - Update `requirements.txt` / `requirements.lock` (with `--hash=sha256:`), `Cargo.lock`, or `go.mod`.
   - Re-run `python scripts/generate_sbom.py` and `python scripts/generate_sbom.py --verify`.
   - Confirm all `.github/workflows/security-ci.yml` gates pass prior to redeployment.
