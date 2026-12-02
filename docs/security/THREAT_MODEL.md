# Threat Model — BlackRoute-Web

## 1. Scope & Assets
This threat model covers the BlackRoute-Web FastAPI application (`blackroute_web.py`, `app/`, `routes/`, `services/`), compiled Rust/Go analysis engines (`engines/web_spider/`, `engines/surface_graph/`), SQLite persistence (`blackroute_web.db`, `blackroute_archive.db`), and container deployment (`Dockerfile`, `docker-compose.yml`, `deploy/nginx-tls.conf`).

### Primary Assets
1. **Operator Credentials & Sessions**: PBKDF2-HMAC-SHA256 user hashes, session tokens, CSRF tokens, and optional reverse-proxy shared secrets.
2. **Scan Evidence & Reports**: Findings, cURL PoCs, HTML PoCs, compressed HTTP request/response captures (`findings_evidence_cold`), VIDS PDF reports, and SQLite snapshots.
3. **Cryptographic Keys**: Local 256-bit master key (`master.key` / `BLACKROUTE_MASTER_KEY_HEX` / `BLACKROUTE_MASTER_KEY_FILE`) and ECDSA P-256 signing key (`signing_identity.enc`).
4. **Audit Trail**: Hash-chained and ECDSA-P256-signed `audit_events` table and `audit_log.jsonl`.
5. **Target Credentials**: Operator-supplied `Authorization` headers, cookies, and authentication macros used during authorized scans.

## 2. Trust Boundaries
- **TB-1 (Client Browser / API Caller <-> TLS Proxy / App)**: Untrusted network boundary. Enforces TLS 1.2/1.3 (`deploy/nginx-tls.conf`), Host/Origin/Referer checks (`verify_host_and_origin`), session authentication (`app/core/auth.py`), RBAC (`require_permission`), and per-session CSRF (`verify_csrf`).
- **TB-2 (App <-> Target Web Applications)**: Outbound scanning boundary. Enforces mandatory TLS certificate verification (`build_strict_ssl_context`), manual redirect validation (`safe_request`), and IP-pinned TCP connections (`SSRFProtectedBackend`).
- **TB-3 (Python App <-> Native Engines & Shell Helpers)**: Process execution boundary. Enforces scrubbed environment (`_get_sandbox_env`), canonical path sandboxing (`resolve_sandboxed_path`), list-based subprocess arguments, and apostrophe-safe `sqlite3.Connection.backup()` (`scripts/backup_and_sign.py`).
- **TB-4 (App <-> Local Filesystem / SQLite)**: Storage boundary. Enforces `0o700` directories, `0o600` DB/WAL/SHM/report/key files, `O_NOFOLLOW` atomic creation, and AES-256-GCM encryption on sensitive finding/cold-evidence fields.

## 3. STRIDE Threat Analysis & Controls

| STRIDE | Threat | Mitigation & Code Reference | Verification |
| :--- | :--- | :--- | :--- |
| **S**poofing | Unauthenticated scan/export access or Host/Origin spoofing | Session auth + PBKDF2 (`app/core/auth.py`), strict `urlsplit` Host/Origin/Referer validation (`verify_host_and_origin` in `app/core/security.py`), optional proxy secret verification (`_authenticate_trusted_proxy`). | `tests/test_security_remediation.py` |
| **T**ampering | CSRF on state-changing routes; SQLite/audit tampering; SQL path injection in backup | Per-session `verify_csrf` (`app/core/auth.py`, `app/static/js/htmx.min.js`), hash-chained ECDSA-P256 `audit_events` (`app/core/audit_log.py`), `sqlite3.Connection.backup()` (`scripts/backup_and_sign.py`). | `tests/test_security_remediation.py` |
| **R**epudiation | Missing or forgeable operator action trail | Durable structured `audit_events` + JSONL log with actor, role, action, resource, IP, outcome, prev_hash, entry_hash, and ECDSA-P256 signature; `verify_audit_chain()`. | `tests/test_security_remediation.py` |
| **I**nformation Disclosure | Unauthenticated evidence/report downloads; credential leaks in logs/DB; plaintext TLS; XSS | RBAC `export:data` & `evidence:view`; PDFs stored in `REPORTS_DIR` (`/api/reports/{filename}`, not `/static/`); `redact_secrets` / `redact_url_secrets`; `encrypt_sensitive_field` / `encrypt_sensitive_blob`; mandatory outbound TLS; strict CSP + DOM `textContent` JSON SSE (`app/static/js/dashboard.js`). | `tests/test_security_remediation.py` |
| **D**enial of Service | Oversized request payloads; unbounded crawls/redirects | `cwe_hardening_middleware` body caps (`64KB`/`2MB`/`50MB`), bounded BFS crawl limits (`app/core/scanner.py`), `max_redirects=5` (`app/core/http_client.py`). | `tests/test_audit.py` |
| **E**levation of Privilege | Over-privileged viewer/operator roles; SSRF to cloud metadata/internal services; container breakout | Default-deny `ROLE_PERMISSIONS` matrix; `SSRFProtectedBackend` IP pinning + redirect validation; Docker non-root user, `read_only: true`, `cap_drop: ALL`, `no-new-privileges`. | `tests/test_security_remediation.py` |

## 4. Residual Risks & Operational Dependencies
- **Cryptographic Module Validation**: Python `cryptography` (OpenSSL) and Go/Rust standard builds are **not** claimed as CMVP FIPS 140-3 validated in this repository.
- **Local Key Storage**: When `BLACKROUTE_MASTER_KEY_HEX` / `BLACKROUTE_MASTER_KEY_FILE` is not backed by an external KMS/HSM, `master.key` resides on local disk (`0o600`) and depends on host/volume access controls.
- **Reverse Proxy / Network Egress**: Production deployments must enforce network-layer egress firewalls and TLS termination at `deploy/nginx-tls.conf` or an equivalent ingress gateway.
