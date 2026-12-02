# BlackRoute-Web

[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey.svg)](https://kernel.org)
[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Engine](https://img.shields.io/badge/polyglot-Rust%20%7C%20Go%20%7C%20Python-orange.svg)](https://cybernest.labs)

**BlackRoute-Web** is an automated dynamic application security testing (DAST), web attack surface mapping, and security posture auditing engine designed for web applications, REST/GraphQL APIs, and distributed cloud services.

As the sister application to **BlackRoute** (which audits source code repositories, AST data flows, and compiled binary P-Code), BlackRoute-Web targets live web application environments, evaluating transport security, HTTP security header hygiene, cookie protections, credential/secret leaks in client-side bundles, exposed administrative/debug surfaces, client-side DOM XSS sinks, and full attack surface topology.

---

## Legal and Ethical Disclaimer

This software tool is provided strictly for educational purposes and authorized security auditing only. Any unauthorized testing, scanning, or target reconnaissance without explicit, prior written permission from the asset owner is strictly prohibited and illegal. CyberNest Labs and the maintainers assume no liability for misuse or damage. Users are solely responsible for ensuring compliance with all local, national, and international cyber laws.

---

## Codebase Architecture

```
BlackRouteWeb_Pub/
├── app/
│   ├── core/
│   │   ├── audit_log.py          # Hash-chained, ECDSA-P256-signed SQLite & JSONL audit trail
│   │   ├── auditor_api_routes.py # Probes for OpenAPI/Swagger, actuators, debug, and Git metadata
│   │   ├── auditor_ast_context.py# Contextual AST reflection analyzer
│   │   ├── auditor_dom.py        # Client-side DOM XSS sink and postMessage origin analyzer
│   │   ├── auditor_headers.py    # CSP, HSTS, CORS, Clickjacking, and Cookie hygiene analyzer
│   │   ├── auditor_secrets.py    # High-confidence regex engine for tokens/secrets in assets
│   │   ├── auth.py               # Zero-plaintext onboarding, RBAC, PBKDF2 + AES-256-GCM credential vault
│   │   ├── config.py             # Global application settings, enclave fallback, and path confinement
│   │   ├── database.py           # Dual-path SQLite WAL lakehouse & encrypted findings persistence
│   │   ├── engine_bridge.py      # Secure IPC adapter for Rust and Go compiled engines
│   │   ├── http_client.py        # Mandatory TLS >= 1.2 & IP-pinned SSRF-protected transport
│   │   ├── scanner.py            # Master orchestrator: crawling, audits, scoring, and VIDS trigger
│   │   └── security.py           # SSRF protection, AES-256-GCM, ECDSA P-256, and posture reporting
│   ├── routes/
│   │   ├── api.py                # Async REST endpoints: scanning, SSE logs, STIX/TAXII/SARIF export
│   │   ├── auth_routes.py        # First-run setup (/setup), login/logout, and /ui/account console
│   │   └── home.py               # Main Controls, archive, and triage view router
│   ├── static/                   # Strict-CSP stylesheets, CyberNest logo, vendored HTMX & auth.js
│   └── templates/                # Strict-CSP Jinja2 templates (login/setup, account, dashboard, archive)
├── engines/
│   ├── web_spider/               # [Rust] High-performance crawler & route regex extractor
│   │   ├── Cargo.toml
│   │   └── src/main.rs
│   └── surface_graph/            # [Go] Concurrent attack surface topology & tech fingerprinter
│       ├── go.mod
│       └── main.go
├── bin/                          # Compiled engine binaries (web_spider, surface_graph)
├── docs/security/                # Threat model, CUI boundary, ADRs, SSP mapping, and runbooks
├── Sources/
│   └── Utilities/
│       └── vids_pdf_gen.py       # CyberNest VIDS Web Security Audit PDF & Markdown generator
├── tests/                        # Automated unit, E2E, lakehouse, and security remediation tests
├── blackroute_web.py             # Server entrypoint, CLI diagnostic, --init-admin & simulation engine
├── dev.sh                        # Dual-Native Linux orchestrator (CN-DIR-2026-004)
├── dev.bat                       # Dual-Native Windows 10/11 orchestrator (CN-DIR-2026-004)
├── launcher.sh                   # Unified Linux launcher, venv manager, engine compiler
├── launcher.bat                  # Unified Windows CLI launcher
├── requirements.lock             # SHA-256 hash-pinned Python dependencies
├── requirements.txt              # Python library dependencies
└── SECURITY.md                   # Responsible disclosure & compliance boundary notice
```

---

## Dual-Native Orchestration (`CN-DIR-2026-004` Bi-Launcher Compliance)

BlackRoute-Web complies with **CyberNest Labs Architecture Specification // Standard 004 (`CN-DIR-2026-004`)**, providing full command parity across Linux (`dev.sh` / `launcher.sh`) and Windows 10/11 (`dev.bat` / `launcher.bat`), including native `.exe` compilation (`bin\web_spider.exe`, `bin\surface_graph.exe`), `GOFIPS=1` FIPS 140-3 enforcement, `CWE-377` symlink/ACL protection (`~/.cache/blackroute_web/session.log` / `%LOCALAPPDATA%\blackroute_web\session.log`), and `CWE-114` explicit PID tracking.

### Universal Command Parity Contract

| Subcommand | Linux (`./dev.sh <cmd>`) | Windows (`dev.bat <cmd>`) | Operational Function |
| :--- | :--- | :--- | :--- |
| **`setup`** | `./dev.sh setup` | `dev.bat setup` | Verifies `go`, `cargo`, `python3`, initializes `.venv`, and installs `requirements.txt`. |
| **`build`** | `./dev.sh build` | `dev.bat build` | Compiles `bin/web_spider[.exe]` (Rust) and `bin/surface_graph[.exe]` (Go `GOFIPS=1`) + regenerates SBOMs. |
| **`run` / `serve`** | `./dev.sh run` | `dev.bat run` | Launches the FastAPI/HTMX Main Controls server on `127.0.0.1` (`8090`, fallback `8000–8100`). |
| **`init-admin`** | `./dev.sh init-admin` | `dev.bat init-admin` | Interactively provisions or resets a local `admin` account with hidden password input. |
| **`cli`** | `./dev.sh cli` | `dev.bat cli` | Executes a deterministic single-sweep CLI diagnostic, engine health, and security posture audit. |
| **`simulate`** | `./dev.sh simulate` | `dev.bat simulate` | Runs fault-injection / degraded enterprise attack-surface simulation and writes `Output/simulated_fault_audit.json`. |
| **`test`** | `./dev.sh test` | `dev.bat test` | Executes Go (`go test`), Rust (`cargo test`), and Python (`unittest`) verification suites. |
| **`fmt`** | `./dev.sh fmt` | `dev.bat fmt` | Formats Go (`go fmt ./...`) and Rust (`cargo fmt`) polyglot engines. |

---

## Features and Capabilities

* **Polyglot Compiled Performance (Rust & Go)**: Critical asset parsing and route extraction routines are executed via a compiled Rust engine using linear-time Thompson NFA regexes. Surface topology graph construction and tech fingerprinting run in Go goroutines. Both feature seamless Python fallbacks.
* **Bounded Recursive Spidering (BFS Queue)**: Queue-based breadth-first crawling with configurable crawl depth (`depth=2`, max 3). Restricts ingestion strictly to target host and legitimate subdomains, enforcing per-domain asset caps (max 25 HTML / 50 JS files) to guarantee execution under 45 seconds.
* **Webpack, Vite & Rollup Dynamic Chunk Resolver**: Automatically resolves Webpack 4/5 dynamic chunk maps (`__webpack_require__.u`, `jsonpScriptSrc`), Vite dynamic imports (`import()`), and Rollup preloads (`__vitePreload`), uncovering hidden administrative client routes and internal API contracts in split bundles.
* **Active postMessage PoC Synthesizer**: Offline HTML reproduction harness synthesis for unvalidated `postMessage` listeners, featuring iframe target embedding, message contract matching, and 1-click clipboard copy directly from the dashboard.
* **Targeted Akamai Bypass for Permitted Scans**: Injects Akamai edge cache bypass headers (`Pragma`, `Cache-Control: no-cache, no-store, max-age=0`) and staging tokens (`X-Akamai-Staging`, `X-Akamai-Edge-Token`) when an engagement ID is provided, allowing true origin posture verification.
* **Surface Risk Score Normalization**: Calibrated threat scoring formula that segregates vendor telemetry from first-party sensitive routes and caps third-party vendor and `INFO` items at a maximum of +2 points, preventing artificial 95–100 score saturation.
* **SOC-Friendly Stealth Protocol & Evasion**: Uses realistic modern Chrome 124 browser personas with full L7 Client Hints (`Sec-Ch-Ua`, `Sec-Fetch-*`), benign dynamic CORS origin reflection tests (no `evil` tags), Semaphore concurrency limits, and randomized request jitter (250ms–750ms).
* **Dual Scan Profiles (Stealth vs. Active)**: Defaults to low-noise Stealth Mode (suppressing noisy `/.env` and `/.git` probes) during passive posture audits, with an explicit toggle for Active Verification when intrusive probing is authorized.
* **WAF & Rate-Limit Circuit Breaker**: Detects HTTP 429 rate-limiting and WAF block signatures (Cloudflare, AWS WAF, Akamai), automatically halting active probes and backing off to avoid escalating SOC incident severity.
* **Deep Transport & Header Posture Auditing**: Evaluates Content Security Policy (CSP), Strict-Transport-Security (HSTS), CORS origin reflection, X-Frame-Options (Clickjacking), X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
* **Session & Cookie Hygiene**: Audits all `Set-Cookie` directives for `Secure`, `HttpOnly`, and `SameSite` compliance, recognizing enterprise vendor cookies to eliminate noise.
* **Client-Side Secret & Token Leakage**: Inspects HTML markup and linked JavaScript bundles with **Shannon Entropy** filtering ($H(X) = -\sum p \log_2 p$) to eliminate false positives on dummy credentials while capturing authentic API keys and secrets.
* **API Surface & Debug Exposure Detection**: Probes for exposed OpenAPI/Swagger documentation, active GraphQL introspection verification, Spring Boot actuators, environment files (`.env`), and Git metadata (`.git/HEAD`).
* **DOM Security Analysis**: Analyzes client JavaScript for DOM XSS sinks (`innerHTML`, `eval`, `document.write`) paired with unvalidated sources, as well as unvalidated `postMessage` event listeners.
* **SSRF Protection & Local Staging Mode**: Hardened against Server-Side Request Forgery with strict RFC 1918 / loopback / cloud metadata IP filtering, with a configurable Local Staging toggle for authorized dev environments.
* **Deterministic SARIF Unique Rule IDs**: Granular rule IDs (`BR-CSP-INLINE`, `BR-COOKIE-SECURE`, `BR-API-GRAPHQL-INTROSPECTION`, `BR-SECRET-ENTROPY`, etc.) preventing SAST/CI/CD deduplication collisions.
* **CyberNest VIDS PDF Audit Reports**: Generates downloadable, styled PDF audit reports bifurcating actionable first-party vulnerabilities from third-party vendor observations, complete with reproducible cURL commands.
* **Threat Intelligence & Markdown Triage Export**: Supports exporting scan findings directly into authentic **STIX 2.1** JSON bundles, **TAXII 2.1** collections, and 1-click Markdown triage summaries.

---

## Installation & Setup

### Prerequisites
* Linux (Pop!_OS, Ubuntu, Debian, Fedora, Arch) or Windows 10/11.
* Python 3.9 or higher.
* Rust toolchain (`cargo`) and Go 1.21+ (optional, for compiling binary engines).

### Quickstart

1. Navigate to the project directory:
   ```bash
   cd BlackRouteWeb_Pub
   ```

2. Compile the Rust and Go high-performance engines:
   ```bash
   ./launcher.sh build_engines
   ```

3. Launch the application:
   ```bash
   ./launcher.sh launch
   ```
   > **Note:** Run `./launcher.sh` as your normal user (not `sudo`). If an earlier `sudo` run created root-owned database files, BlackRoute-Web automatically falls back to `~/.cache/blackroute_web/` or you can reclaim ownership with `sudo chown -R $(whoami) data blackroute_web.db`.

---

## Initial Account Setup & Encrypted Credential Security

BlackRoute-Web enforces **default-deny RBAC authentication** on every operational route and ships with **zero hardcoded passwords and zero plaintext credential files on disk**. When the application starts with an empty operator store, you can initialize the primary Administrator account through any of three supported methods:

### Option A: Interactive Web Onboarding Wizard (Default on `./launcher.sh`)
1. Run `./launcher.sh` (or `./launcher.sh launch`).
2. Your browser opens to `http://127.0.0.1:8090` and redirects automatically to the Authentication Gateway (`/login` / `/setup`).
3. On first boot, the gateway displays **Step 01 // Initial System Provisioning — Create Primary Administrator Account**:
   - Enter an **Administrator Username** (3–64 chars, e.g., `admin`).
   - Optionally provide your **Auditor Display Name** and **Audit Unit / Organization** (stored AES-256-GCM encrypted).
   - Set a **Master Password** meeting the enterprise complexity policy (minimum 12 characters, including uppercase, lowercase, digit, and special symbol) and confirm it.
4. Click **Create Administrator & Sign In**. BlackRoute-Web atomically creates the `admin` account, starts an authenticated `HttpOnly; SameSite=Strict` session, and routes you directly into Main Controls. Once completed, `/setup` locks permanently (`303 -> /login`).

### Option B: Interactive Terminal Provisioning & Recovery (`init-admin`)
If you prefer terminal provisioning, or if an existing administrator account is locked out or needs a password reset:
```bash
./launcher.sh init-admin
# Windows: launcher.bat init-admin
```
Prompts for the administrator username and reads the password with terminal echo disabled (`getpass`), storing only the salted, encrypted verifier.

### Option C: Headless / Container Environment Bootstrap
For automated CI, Docker, or headless deployments, export the initial credentials before first boot:
```bash
export BLACKROUTE_ADMIN_USER="secadmin"
export BLACKROUTE_ADMIN_PASSWORD="YourStrong!Password123"
./launcher.sh launch
```
`BLACKROUTE_ADMIN_PASSWORD` must satisfy the 12-character 4-class complexity policy and is only consumed when the `users` table is empty.

### Password Policy, RBAC Roles & In-App Account Management (`/ui/account`)
- **Password Policy**: 12–256 characters, at least 1 uppercase letter, 1 lowercase letter, 1 digit, 1 special symbol, cannot equal the username, and blocks common weak passwords.
- **Brute-Force Lockout**: 5 consecutive failed sign-in attempts lock the account for 15 minutes; every attempt is logged to the tamper-evident audit chain.
- **In-App Account Console (`/ui/account`)**: Signed-in operators can rotate their own password (automatically revoking all other active sessions), while `admin` users can provision additional `admin`, `operator`, `exporter`, and `viewer` accounts, unlock locked accounts, or disable/enable access.

### Cryptographic Credential Storage Architecture
- **Two-Layer Verifier Sealing**: Passwords are stretched using `PBKDF2-HMAC-SHA256` (`600,000` iterations, 16-byte CSPRNG salt) and then sealed at rest inside a **username-bound `AES-256-GCM`** authenticated envelope (`aad=BLACKROUTE-USER-VERIFIER-V1:<username>`), preventing row-swap tampering or raw hash extraction from database backups.
- **Encrypted Profile & Session Metadata**: Operator display names/units and server-side session CSRF tokens are sealed with `AES-256-GCM`; session cookie tokens are stored strictly as SHA-256 digests (`0600` SQLite WAL files, `0700` enclave directory, `O_NOFOLLOW` symlink defense).
- **Constant-Time & Timing-Safe Verification**: Password and HMAC comparisons use `hmac.compare_digest()`, missing/locked accounts execute a constant-work PBKDF2 pad (CWE-208 mitigation), and all authentication lifecycle events are signed into the `ECDSA P-256` hash-chained audit trail (`/api/audit-events/verify`).

---

## Usage

### Interactive Dashboard Execution

```bash
./launcher.sh launch
```

Expected Terminal Output (First Run):
```text
[INFO] Verifying virtual environment...
[INFO] Checking dependencies...
[INFO] Dependencies verified.

==================================================
  BLACKROUTE-WEB v1.0 (CyberNest Labs) BOOTING...
==================================================
[INIT] SQLite Threat Database Initialized.
[ONBOARDING] Initial Administrator account setup required (zero plaintext defaults).
[ONBOARDING] Open the browser gateway (/setup) or run './launcher.sh init-admin'.
[RECON] Resource allocated. Dashboard: http://127.0.0.1:8090
--------------------------------------------------
[SETUP REQUIRED] No operator accounts provisioned yet.
  1. Web Onboarding Wizard : http://127.0.0.1:8090/setup
  2. Terminal Provisioning : ./launcher.sh init-admin
  3. Headless Env Bootstrap: BLACKROUTE_ADMIN_USER / BLACKROUTE_ADMIN_PASSWORD
--------------------------------------------------
INFO:     Started server process [12345]
INFO:     Waiting for application startup.
INFO:     Application startup complete.
INFO:     Uvicorn running on http://127.0.0.1:8090
```

### Standalone Release Compilation

To package BlackRoute-Web as a single-file executable using PyInstaller:
```bash
./launcher.sh build_release
```
Artifact output will be generated at `dist/BlackRoute_Web_v1.0`.

---
Refer to [Handoff.md](./Handoff.md) for full architecture, database lakehouse, and developer extension details.
