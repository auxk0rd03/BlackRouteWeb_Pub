# Architecture Decision Records (Security)

## ADR-001: Built-In Session Authentication, RBAC, and Per-Session CSRF (with Optional Trusted Proxy Mode)
- **Status**: Accepted
- **Context**: All scan, evidence, labeling, compliance, and export endpoints were previously unauthenticated (`Finding 1`, `Finding 6`, `Finding 9`).
- **Decision**: Implement default-deny RBAC (`viewer`, `operator`, `exporter`, `admin`) backed by PBKDF2-HMAC-SHA256 user records (`app/core/auth.py`), server-side sessions (`HttpOnly`, `SameSite=Strict`), and per-session CSRF tokens validated on all `POST`/`PUT`/`PATCH`/`DELETE` routes. Support an opt-in trusted proxy mode (`BLACKROUTE_TRUST_PROXY_AUTH=true`) gated by both a trusted proxy IP/CIDR allowlist and a constant-time shared secret (`X-BlackRoute-Proxy-Secret`).
- **Consequences**: Every route requires explicit authentication and permission checks except `/api/health`, `/login`, and static assets.

## ADR-002: Fail-Closed AES-256-GCM and ECDSA P-256/SHA-256 Cryptography
- **Status**: Accepted
- **Context**: `app/core/security.py` previously fell back to a custom SHA-256 XOR/HMAC scheme (`AESGCM0:`) and mislabeled SHA-256/HMAC-SHA-512 as Ed25519 (`Finding 3`), while `/api/compliance/cmmc` reported hard-coded `PASS` and `110/110` (`Finding 2`).
- **Decision**: Require Python `cryptography` (`AESGCM` and `SECP256R1` ECDSA with SHA-256), delete `AESGCM0:` and fake Ed25519 functions, fail closed if `cryptography` is unavailable, and replace hard-coded compliance passes with `get_security_posture_report()` reporting measured configuration facts (`sprs_score: None`, `fips_140_3: "NOT_VALIDATED"`).
- **Consequences**: Legacy `AESGCM0:` tokens are rejected; FIPS validation is not claimed until a CMVP-validated module configuration is independently verified.

## ADR-003: Mandatory Outbound TLS >= 1.2 Verification and IP-Pinned SSRF Transport
- **Status**: Accepted
- **Context**: `httpx.AsyncClient` previously used `verify=False, follow_redirects=True` (`Finding 4`, `Finding 8`).
- **Decision**: Implement `app/core/http_client.py` with `build_strict_ssl_context()` (TLS >= 1.2, `CERT_REQUIRED`, `check_hostname=True`, optional `BLACKROUTE_CA_BUNDLE`), `SSRFProtectedBackend` pinning TCP connections to validated IPs immediately before connecting, and `safe_request()` manually validating every redirect hop and stripping credentials cross-origin.
- **Consequences**: Self-signed or mismatched target certificates are rejected unless explicitly added to a configured CA bundle; DNS rebinding and redirect SSRF bypasses are blocked.

## ADR-004: Structured JSON SSE and Strict CSP Without `unsafe-inline`
- **Status**: Accepted
- **Context**: SSE streamed HTML/script blobs inserted via `insertAdjacentHTML` under `'unsafe-inline'` CSP (`Finding 11`, `Finding 12`).
- **Decision**: Emit structured JSON events (`log`, `scan_results`, `batch_results`) over SSE (`app/core/scanner.py`), render DOM elements with `textContent` in `app/static/js/dashboard.js`, move all inline styles/scripts to static files, and enforce `default-src 'none'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`.
- **Consequences**: Eliminates HTML/script injection through scan logs or dashboard updates.

## ADR-005: Hash-Chained ECDSA-Signed Audit Trail and `sqlite3.Connection.backup()`
- **Status**: Accepted
- **Context**: Logs were ephemeral/unstructured and `scripts/backup_and_sign.sh` interpolated filesystem paths into SQL (`Finding 20`, `Finding 22`).
- **Decision**: Persist structured audit events in `audit_events` + `audit_log.jsonl` with SHA-256 hash chaining and ECDSA P-256 signatures (`app/core/audit_log.py`), and replace SQL string interpolation with `sqlite3.Connection.backup()` in `scripts/backup_and_sign.py` + `routes/archive_api.py`.
- **Consequences**: Any DB audit tampering or apostrophe path issue is detected/prevented; backup failures explicitly report `BACKUP_FAILED` rather than fabricating a lock digest.
