# CUI Data Flow & System Boundary

> [!IMPORTANT]
> **Authorization Status**: BlackRoute-Web is **NOT authorized** to process Controlled Unclassified Information (CUI) or operate as a FedRAMP / CMMC Level 2 accredited system based on repository controls alone. CUI processing requires an accredited hosting environment, external KMS/HSM key management, FIPS-validated cryptographic modules in validated mode, and an independent assessment.

## 1. System Boundary & Data-Flow Diagram

```mermaid
flowchart LR
    Op["Operator Browser / API Client"] -->|"TLS 1.2/1.3 + Session Cookie + CSRF"| GW["TLS Reverse Proxy (deploy/nginx-tls.conf)"]
    GW -->|"Loopback / Internal HTTP + Host/Origin Check"| App["BlackRoute-Web FastAPI App"]
    App -->|"Read-Only Assets"| Static["app/static (:ro)"]
    App -->|"Auth, Audit Chain, Encrypted Findings (0600)"| DB["SQLite WAL + AES-256-GCM Fields"]
    App -->|"Auth-Gated PDF Reports (0600)"| Reports["data/reports/"]
    App -->|"Temp Harvest (0700, deleted after scan)"| Tmp["/tmp/br_web_*"]
    App -->|"Scrubbed Env Subprocess"| Engines["bin/web_spider (Rust) & bin/surface_graph (Go)"]
    App -->|"Strict TLS >= 1.2 + IP-Pinned SSRF Client"| Targets["Authorized Scan Targets"]
```

## 2. Data Classification & Handling Inventory

| Data Category | Storage Location | Protection at Rest | Exposure Controls |
| :--- | :--- | :--- | :--- |
| **User Credentials & Sessions** | `blackroute_web.db` (`users`, `sessions`) | PBKDF2-HMAC-SHA256 (`600,000` iterations) sealed in username-bound `AES-256-GCM`; `AES-256-GCM` encrypted profile & session CSRF tokens; SHA-256 hashed session IDs; `0600` DB/WAL/SHM | Zero plaintext credential files; `HttpOnly; SameSite=Strict` cookies; lockout after 5 failures |
| **Target Scan Credentials** (`auth_header`, `auth_macros`) | Transient in-memory only | Not persisted to SQLite; scrubbed from logs/errors/reports via `redact_secrets()` | Masked input (`type="password"`); cross-origin redirects strip `Authorization` & `Cookie` |
| **Findings & Cold HTTP Evidence** | `findings`, `findings_evidence_cold` | Secrets redacted prior to persistence; sensitive text & Zstd blobs encrypted via `AES-256-GCM` | Gated by `evidence:view` / `export:data` RBAC + audited on every access |
| **VIDS PDF Reports & Batch ZIPs** | `data/reports/`, `Output/Targ00N/` | `0700` dir / `0600` file permissions (never placed in `/static/`) | Served only via `/api/reports/{filename}` or export endpoints (`export:data`) |
| **Tamper-Evident Audit Log** | `audit_events` + `data/audit/audit_log.jsonl` | `0600` files; SHA-256 hash chain + ECDSA P-256 signature per event | Read/verify gated by `audit:view` (`admin` role) |

## 3. Prerequisites Before Any Regulated / CUI Deployment
1. **External KMS / Secrets Manager**: Supply `BLACKROUTE_MASTER_KEY_FILE` (or KMS envelope integration) from an access-controlled secret store rather than local enclave key generation.
2. **FIPS 140-3 Validated Boundary**: Deploy on a FIPS-validated OS/OpenSSL runtime and replace unvalidated Go/Rust crypto claims only when built against CMVP-validated modules.
3. **Egress Filtering & Boundary Enforcement**: Enforce OS/VPC egress firewall rules preventing access to internal/metadata networks in addition to application-level `SSRFProtectedBackend`.
4. **Centralized SIEM Forwarding**: Ship `data/audit/audit_log.jsonl` to an append-only, access-controlled external log archive with synchronized NTP/chrony UTC time.
5. **Retention & Sanitization**: Configure automated purge schedules for `data/reports/`, `data/backups/`, and SQLite scan records per organizational retention policy.
