# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **BlackRoute-Web**, please report it responsibly rather than opening a public issue.

- **Contact**: Security Engineering (`security@cybernest.internal`)
- **Required Information**: Affected component/route, reproduction steps or proof-of-concept, impact assessment, and affected commit or release tag.
- **Triage & Remediation Targets**:
  - Initial acknowledgment: within 2 business days
  - Severity assessment & mitigation plan: within 5 business days
  - Critical / High fix release target: within 14 days

## Supported Versions

Only the latest release on the `main` branch with verified `SBOM.manifest.json` and passing `.github/workflows/security-ci.yml` gates is supported for security fixes.

## Compliance & Authorization Notice

BlackRoute-Web is an application-layer attack surface analysis tool. Repository source controls alone do **not** confer FedRAMP authorization, CMMC Level 2 certification, FIPS 140-3 CMVP validation, or authorization to store or process Controlled Unclassified Information (CUI). Any regulated deployment requires a validated cryptographic boundary, hosting-level controls, and independent third-party assessment.
