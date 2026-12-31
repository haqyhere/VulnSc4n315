<p align="center">
  <img src="./assets/banner.svg" alt="VulnSc4nn315 — Safe-by-Design Hybrid Web Security & Local SAST/SCA Workbench" width="100%" />
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" /></a>
  <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/FastAPI-Local%20Workbench-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="License: MIT" /></a>
  <a href="https://owasp.org/www-project-top-ten/"><img src="https://img.shields.io/badge/OWASP-Top%2010%20%7C%20ASVS%204.0.3-2563EB?style=flat-square" alt="OWASP Standards" /></a>
  <a href="https://sarifweb.azurewebsites.net/"><img src="https://img.shields.io/badge/SARIF-2.1.0-7C3AED?style=flat-square" alt="OASIS SARIF 2.1.0" /></a>
  <a href="https://cyclonedx.org/"><img src="https://img.shields.io/badge/CycloneDX-1.5%20SBOM-059669?style=flat-square" alt="CycloneDX 1.5 SBOM" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Mode-Safe--by--Design%20%7C%20Zero--Exploit-F59E0B?style=flat-square" alt="Safe-by-Design" /></a>
</p>

**VulnSc4nn315** is a **local-first, safe-by-design hybrid web security assessment platform** that combines a **non-destructive URL Security Auditor** (9 domains, 57 rules, plus a dedicated Bug Bounty / VDP Passive-Only mode) with a **zero-execution Local SAST & SCA engine** — all inside a hardened `127.0.0.1` enterprise workbench mapped to **OWASP Top 10:2021**, **OWASP ASVS 4.0.3**, **OWASP WSTG v4.2**, **MITRE CWE**, **CVSS v3.1 / v4.0**, **ISO/IEC 27001:2022**, **NIST CSF 2.0**, **OASIS SARIF 2.1.0**, and **CycloneDX 1.5 SBOM**.

---

## Why VulnSc4nn315?

Traditional automated web scanners often blast destructive exploit payloads across targets, risking service disruption, WAF bans, log flooding, and unauthorized-access violations. **VulnSc4nn315** enforces **Compliance-in-Code** and **Hybrid Defense-in-Depth**:

- **Zero-Exploitation & Non-Destructive by Design:** Strictly read-only HTTP (`GET` / `HEAD` / `OPTIONS`), RFC 3986 validation, anti-SSRF & DNS pinning, token-bucket rate limiting, streaming response caps, and automatic circuit breakers on `429` / `503` / CAPTCHA / WAF signals.
- **3-Tier Authorization Gate + Bug Bounty / VDP Mode:**
  - **Owned / Local Target:** Full 9-domain audit (57 rules) for `localhost` / lab environments or cryptographically verified public domains (`DNS TXT`, `/.well-known/vulnsc4nn315-verify.txt`, or HTML `<meta>`).
  - **Bug Bounty / VDP Passive-Only Mode:** Audits authorized public VDP/Bug Bounty targets without ownership verification by hard-locking active probing (Domain 9) **OFF**, capping throughput (`<= 1 req/s`, max 5 pages), honoring `robots.txt`, and auto-discovering `/.well-known/security.txt` (RFC 9116).
- **Deep Code & Supply-Chain Detection Safely Offline:** Detects SQLi, XSS, Command Injection, unsafe deserialization, hardcoded secrets, Dockerfile misconfigurations, and vulnerable lockfile dependencies locally via **AST & static analysis** inside a **Workspace Path Jail** (zero code execution, anti-symlink escape).
- **Cryptographic Non-Repudiation & Privacy:** Mandatory PII/secret redaction before storage or export, plus an append-only **SHA-256 hash-chained SQLite audit log** with built-in tamper verification.

---

## Enterprise Workbench Preview

<p align="center">
  <img src="./assets/workbench-preview.svg" alt="VulnSc4nn315 Finding and Fix Studio Workbench Preview" width="100%" />
</p>

- **Zero-XSS & Strict CSP UI:** Local FastAPI server bound strictly to `127.0.0.1:8315` with anti-DNS-rebinding Host Header Guard, per-boot CSRF token (`X-VS315-CSRF`), strict `Content-Security-Policy` (`default-src 'self'; style-src 'self'; script-src 'self'`), **0 `innerHTML`**, and **0 inline styles**.
- **WCAG 2.1 AA Dark & Light Themes:** Pure-SVG Posture Ring Gauge, Severity Distribution Bar, CVSS v3.1 score meter, clickable OWASP Top 10:2021 filters, keyboard navigation (`↑` / `↓`), and multi-stack **Remediation Studio** (`Nginx`, `Apache`, `Cloudflare`, `Express`, `Laravel`, `Django`, `Next.js`).

---

## Architecture

<p align="center">
  <img src="./assets/architecture.svg" alt="VulnSc4nn315 Hybrid Defense-in-Depth Architecture" width="100%" />
</p>

---

## Quickstart

### Prerequisites
- **Python 3.11+**

### 1. Clone & Install

```bash
git clone https://github.com/haqyhere/VulnSc4n315.git
cd VulnSc4n315
python3 -m venv .venv
source .venv/bin/activate
pip install -e "./backend[dev]"
```

### 2. Launch the Local Workbench

```bash
./run.sh
```

Open **`http://127.0.0.1:8315`** in your browser. Click **Quick Self-Audit** in the top bar to run an immediate non-destructive audit on the local loopback server.

### 3. Run the Automated Test Suite

```bash
PYTHONPATH=backend/src VULNSC4NN315_ROOT=. pytest -v tests/
```

---

## Detection Coverage

### Engine #1 — URL Safe Auditor (9 Domains · 57 Rules)

| # | Domain | Focus & Key Checks | Mode |
| :-: | :--- | :--- | :---: |
| 1 | `TLS_CRYPTO` | Cleartext HTTP, TLS protocol downgrade, weak ciphers, certificate expiry & chain hygiene, HSTS / preload | Passive / Protocol |
| 2 | `HTTP_SECURITY_HEADERS` | CSP AST analysis (`unsafe-inline`, `unsafe-eval`, wildcards), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP / COEP / CORP | Passive |
| 3 | `COOKIE_SESSION` | Missing `Secure`, `HttpOnly`, `SameSite`, overly broad `Domain` / `Path`, `__Host-` / `__Secure-` prefix hygiene (all cookie values redacted) | Passive |
| 4 | `CORS_POLICY` | Wildcard origin + credentials, reflected untrusted `Origin`, `null` origin trust, sensitive header exposure | Non-Intrusive |
| 5 | `DNS_EMAIL_SECURITY` | SPF policy strength, DMARC enforcement, CAA records, DNSSEC presence | Passive DNS |
| 6 | `PASSIVE_HTML_SURFACE` | Mixed content, missing Subresource Integrity (SRI), insecure forms, reverse tabnabbing, leaked inline comments / endpoints | Passive |
| 7 | `TECH_CVE_ADVISORY` | Server / framework banner exposure, passive version fingerprinting & advisory correlation | Passive |
| 8 | `COMPLIANCE_METADATA` | RFC 9116 `/.well-known/security.txt`, privacy & legal metadata posture | Passive |
| 9 | `SAFE_ACTIVE_HYGIENE` | Accidental exposure (`/.git/HEAD`, `/.env`, debug/Swagger/GraphQL endpoints), HTTP method hygiene, verbose errors *(**Hard-Locked OFF** in Bug Bounty / VDP mode)* | Owned / Verified Only |

### Engine #2 — Local SAST & SCA (Zero-Execution Static Analysis)

| Pillar | Capabilities |
| :--- | :--- |
| **Python AST SAST** | SQL Injection sinks, `mark_safe`, `shell=True` / Command Injection, `pickle` / `yaml.load` / `eval`, weak hashes (`md5`/`sha1`), `verify=False`, `DEBUG=True`, JWT `verify_signature=False` |
| **Multi-Language SAST** | Linear-time static rules for JavaScript / TypeScript, PHP, and Go |
| **Secret Hygiene** | Private keys, cloud & API tokens, database URI credentials with entropy checks & mandatory redaction (*zero raw secret storage*) |
| **IaC & Container Hygiene** | `Dockerfile` and `docker-compose.yml` hardening checks |
| **SCA & CycloneDX 1.5** | Dependency parsing (`package.json`, `package-lock.json`, `requirements.txt`, `composer.lock`, `go.mod`) + CVE/KEV matching + **CycloneDX 1.5 SBOM** export |

---

## Multi-Format Reporting & Standards Export

| Format | Endpoint / View | Use Case |
| :--- | :--- | :--- |
| **Self-Contained HTML / PDF** | `GET /api/v1/scans/{id}/export?format=html` | Offline audit reports & print-to-PDF executive briefs |
| **GitHub-Flavored Markdown** | `format=md` (URL & Code Scans) | Pull requests, Jira/GitHub issues, internal documentation |
| **OASIS SARIF 2.1.0** | `format=sarif` (URL, Code, & **Unified**) | GitHub Code Scanning, GitLab Security, VS Code SARIF Viewer |
| **CycloneDX 1.5 SBOM** | `GET /api/v1/code-scans/{id}/export?format=sbom` | Software supply-chain inventory & compliance |
| **Structured JSON & Scan Diff** | `format=json` & `/api/v1/scans/diff` | Automation pipelines & regression tracking (`Fixed` / `New` / `Persisting`) |

---

## Engineering Blueprint Documentation

Full architecture and standards specifications (ISO/IEC/IEEE 29148 & 42010) are maintained in [`docs/`](docs/):

| # | Document | Standard Alignment |
| :-: | :--- | :--- |
| 01 | [Background & Objectives](docs/01-BACKGROUND-AND-OBJECTIVES.md) | Problem-Driven Engineering & KPIs |
| 02 | [Legal Compliance & Safe-by-Design](docs/02-LEGAL-COMPLIANCE-AND-SAFETY.md) | NIST SP 800-115 · ISO/IEC 27001 · GDPR · UU ITE / UU PDP |
| 03 | [International Standards Framework](docs/03-INTERNATIONAL-STANDARDS-FRAMEWORK.md) | OWASP Top 10 · ASVS 4.0.3 · WSTG v4.2 · CWE · CVSS v3.1/v4.0 |
| 04 | [Software Requirements Specification](docs/04-SRS-REQUIREMENTS.md) | ISO/IEC/IEEE 29148 (FR / NFR / Internal Security) |
| 05 | [System Architecture](docs/05-SYSTEM-ARCHITECTURE.md) | ISO/IEC/IEEE 42010 & C4 Model |
| 06 | [Detection & Remediation Catalog](docs/06-DETECTION-AND-REMEDIATION-CATALOG.md) | 9 Domains · 57 URL Rules & Multi-Stack Fixes |
| 07 | [UI/UX & Reporting Specification](docs/07-UI-UX-AND-REPORTING-SPEC.md) | WCAG 2.1 AA · SARIF 2.1.0 · CycloneDX |
| 08 | [Implementation Roadmap & QA](docs/08-IMPLEMENTATION-ROADMAP-AND-QA.md) | STRIDE Threat Model & Safe Lab Benchmarks |
| 09 | [Local SAST & SCA Specification](docs/09-LOCAL-SAST-AND-SCA-SPEC.md) | OWASP SAMM · CWE Top 25 · Workspace Path Jail |

---

## Responsible & Authorized Use

**VulnSc4nn315** is strictly a defensive security auditing tool intended solely for:
- Applications and infrastructure you own or manage.
- Targets with explicit written authorization or an official **Bug Bounty / Vulnerability Disclosure Program (VDP)** within documented scope.
- Isolated local development, staging, or educational labs.

See [SECURITY.md](SECURITY.md) for vulnerability disclosure and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute rules, fixes, or improvements.

---

## License

Released under the [MIT License](LICENSE). Copyright &copy; 2026–2027 [haqyhere](https://github.com/haqyhere).
