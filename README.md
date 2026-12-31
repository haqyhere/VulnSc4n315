<p align="center">
  <img src="./assets/banner.svg" alt="VulnSc4nn315 — Safe-by-Design Hybrid Web Security & Local SAST/SCA Workbench" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/haqyhere/VulnSc4n315/actions/workflows/ci.yml"><img src="https://github.com/haqyhere/VulnSc4n315/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/haqyhere/VulnSc4n315/releases"><img src="https://img.shields.io/github/v/tag/haqyhere/VulnSc4n315?label=version&color=2563EB&style=flat-square" alt="Version" /></a>
  <a href="https://github.com/haqyhere/VulnSc4n315/stargazers"><img src="https://img.shields.io/github/stars/haqyhere/VulnSc4n315?style=flat-square&color=F59E0B" alt="GitHub Stars" /></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="License: MIT" /></a>
  <a href="https://sarifweb.azurewebsites.net/"><img src="https://img.shields.io/badge/SARIF-2.1.0-7C3AED?style=flat-square" alt="OASIS SARIF 2.1.0" /></a>
  <a href="https://cyclonedx.org/"><img src="https://img.shields.io/badge/CycloneDX-1.5%20SBOM-059669?style=flat-square" alt="CycloneDX 1.5 SBOM" /></a>
</p>

<p align="center">
  <strong>Audit any authorized web app &amp; local codebase in seconds — with zero exploit payloads, zero WAF bans, and zero data leaving your machine.</strong>
</p>

<p align="center">
  <a href="#live-workbench-screenshots">Screenshots</a> ·
  <a href="#how-it-compares">Why VulnSc4nn315</a> ·
  <a href="#30-second-quickstart">Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#detection-coverage">57 Rules + SAST/SCA</a> ·
  <a href="#multi-format-exports">SARIF &amp; SBOM</a> ·
  <a href="#engineering-blueprint-documentation">Docs</a>
</p>

---

## Live Workbench Screenshots

**VulnSc4nn315** ships with a zero-`innerHTML`, strict-CSP (`style-src 'self'`), WCAG 2.1 AA local enterprise workbench (`http://127.0.0.1:8315`) featuring automatic **Dark Obsidian** and **Crisp Light** themes.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshot-studio-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/screenshot-studio-light.png" />
    <img src="./assets/screenshot-studio-dark.png" alt="VulnSc4nn315 Finding and Fix Studio — Real Scan Showing CVE-2021-41773 (CISA KEV), Exposed .env, CORS Misconfigurations, OWASP Top 10 Chips, and CVSS 9.8 Meter" width="100%" />
  </picture>
</p>

<details>
  <summary><strong>View more real workbench views (URL Audit Dashboard, Light Mode, &amp; Remediation Studio)</strong></summary>
  <br />
  <p align="center">
    <img src="./assets/screenshot-dashboard.png" alt="VulnSc4nn315 URL Security Audit Dashboard" width="100%" />
  </p>
  <p align="center">
    <img src="./assets/screenshot-studio-light.png" alt="VulnSc4nn315 Finding and Fix Studio Light Theme" width="100%" />
  </p>
  <p align="center">
    <img src="./assets/workbench-preview.svg" alt="VulnSc4nn315 Multi-Stack Remediation Studio" width="100%" />
  </p>
</details>

---

## How It Compares

Most web scanners force an ugly trade-off: **blast destructive payloads** (risking downtime, WAF blocks, and legal trouble) or **pay thousands/year for cloud SaaS**. VulnSc4nn315 enforces **Compliance-in-Code** and **Hybrid Defense-in-Depth** 100% locally:

| Capability | **VulnSc4nn315** | Aggressive DAST Scanners | Cloud Enterprise SaaS | Basic Header Checkers |
| :--- | :---: | :---: | :---: | :---: |
| **Safe-by-Design (Zero Exploit Payloads)** | Yes (Hard-enforced) | No | Partial | Yes |
| **Bug Bounty / VDP Passive-Only Lock** | Yes (`security.txt` + <=1 rps) | No (often banned) | Rare | Partial |
| **9-Domain Runtime Audit (57 Rules + CISA KEV)** | Yes | Yes | Yes | Headers only |
| **Local SAST + Secret + IaC + SCA (Zero Exec)** | Yes (Path Jail) | No | Paid add-on | No |
| **Unified SARIF 2.1.0 & CycloneDX 1.5 SBOM** | Yes (Built-in) | Rare | Enterprise tier | No |
| **Multi-Stack Copy-Ready Remediation Code** | Yes (7 stacks) | Generic text | Yes | Minimal |
| **SHA-256 Hash-Chained Audit Log** | Yes (Tamper check) | No | Enterprise tier | No |
| **100% Local-First, Open Source & Free** | **MIT License** | Varies | Paid / Cloud | Yes |

---

## 30-Second Quickstart

### Option A — Run Locally (Python 3.11+)

```bash
git clone https://github.com/haqyhere/VulnSc4n315.git
cd VulnSc4n315
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
./run.sh
```

Open **`http://127.0.0.1:8315`** and click **Quick Self-Audit** in the top bar for an instant demo.

### Option B — Run with Docker (Hardened Non-Root Container)

```bash
docker build -t vulnsc4nn315 .
docker run --rm -p 127.0.0.1:8315:8315 vulnsc4nn315
```

### Run the Automated Security & Compliance Test Suite

```bash
PYTHONPATH=backend/src VULNSC4NN315_ROOT=. pytest -v tests/
```

---

## Key Highlights

- **3-Tier Authorization Gate + Bug Bounty / VDP Mode:**
  - **Owned / Local Target:** Full 9-domain audit (57 rules) for `localhost` / lab targets or verified public domains (`DNS TXT`, `/.well-known/vulnsc4nn315-verify.txt`, or HTML `<meta>`).
  - **Bug Bounty / VDP Passive-Only Mode:** Audit authorized Bug Bounty/VDP targets without domain ownership proof — automatically hard-locks active probes (Domain 9) **OFF**, throttles to `<= 1 req/s` (max 5 pages), honors `robots.txt`, and auto-discovers `/.well-known/security.txt` (RFC 9116).
- **Hardened Transport & Internal Security:** Read-only HTTP (`GET` / `HEAD` / `OPTIONS`), RFC 3986 validation, anti-SSRF & DNS pinning (blocks cloud metadata `169.254.169.254`, link-local, `file://`, `gopher://`), streaming byte caps, and automatic circuit breakers on `429` / `503` / CAPTCHA / WAF responses.
- **Zero-Execution Local SAST & SCA:** Static Python AST + JS/TS/PHP/Go SAST, entropy-verified secret detection with automatic redaction, `Dockerfile` / `docker-compose.yml` IaC hygiene, and lockfile SCA + **CycloneDX 1.5 SBOM** inside an anti-symlink **Workspace Path Jail**.
- **Cryptographic Non-Repudiation:** Mandatory PII/secret redaction across all persisted evidence and exports, plus an append-only **SHA-256 hash-chained SQLite audit log** with tamper verification.

---

## Architecture

<p align="center">
  <img src="./assets/architecture.svg" alt="VulnSc4nn315 Hybrid Defense-in-Depth Architecture" width="100%" />
</p>

---

## Detection Coverage

### Engine #1 — URL Safe Auditor (9 Domains · 57 Rules)

| # | Domain | Key Checks | Mode |
| :-: | :--- | :--- | :---: |
| 1 | `TLS_CRYPTO` | Cleartext HTTP, TLS downgrade, weak ciphers, certificate expiry & chain hygiene, HSTS / preload | Passive / Protocol |
| 2 | `HTTP_SECURITY_HEADERS` | CSP AST (`unsafe-inline`, `unsafe-eval`, wildcards), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP / COEP / CORP | Passive |
| 3 | `COOKIE_SESSION` | Missing `Secure`, `HttpOnly`, `SameSite`, broad `Domain`/`Path`, `__Host-`/`__Secure-` hygiene (cookie values always redacted) | Passive |
| 4 | `CORS_POLICY` | Arbitrary origin reflection + credentials, `null` origin trust, wildcard misconfigurations | Non-Intrusive |
| 5 | `DNS_EMAIL_SECURITY` | SPF policy strength, DMARC enforcement, CAA records, DNSSEC presence | Passive DNS |
| 6 | `PASSIVE_HTML_SURFACE` | Mixed content, missing Subresource Integrity (SRI), insecure password forms, reverse tabnabbing, leaked debug comments | Passive |
| 7 | `TECH_CVE_ADVISORY` | Server/framework banner disclosure & passive CVE / **CISA KEV** correlation (e.g., `CVE-2021-41773`) | Passive |
| 8 | `COMPLIANCE_METADATA` | RFC 9116 `/.well-known/security.txt`, security disclosure & legal metadata posture | Passive |
| 9 | `SAFE_ACTIVE_HYGIENE` | Accidental exposure (`/.git/HEAD`, `/.env`, Swagger/GraphQL/debug paths), HTTP method hygiene, verbose errors *(**Hard-Locked OFF** in Bug Bounty / VDP mode)* | Owned / Verified Only |

### Engine #2 — Local SAST & SCA (Zero-Execution Static Analysis)

| Pillar | Capabilities |
| :--- | :--- |
| **Python AST SAST** | SQL Injection sinks, `mark_safe`, `shell=True` / CMDi, `pickle`/`yaml.load`/`eval`, weak hashes (`md5`/`sha1`), `verify=False`, `DEBUG=True`, JWT `verify_signature=False` |
| **Multi-Language SAST** | Linear-time static rules for JavaScript / TypeScript, PHP, and Go |
| **Secret Hygiene** | Private keys, cloud/API tokens, DB URI passwords with entropy validation & mandatory redaction (*zero raw secret storage*) |
| **IaC Hygiene** | `Dockerfile` & `docker-compose.yml` security hardening |
| **SCA & CycloneDX 1.5** | Lockfile/manifest parsing (`package.json`, `package-lock.json`, `requirements.txt`, `composer.lock`, `go.mod`) + CVE/KEV matching + **CycloneDX 1.5 SBOM** |

---

## Multi-Format Exports

| Format | Endpoint | Use Case |
| :--- | :--- | :--- |
| **Self-Contained HTML / PDF** | `GET /api/v1/scans/{id}/export?format=html` | Offline executive & technical audit reports (print-to-PDF ready) |
| **GitHub-Flavored Markdown** | `format=md` (URL & Code Scans) | PR reviews, Jira/GitHub tickets, security runbooks |
| **OASIS SARIF 2.1.0** | `format=sarif` (URL, Code, & **Unified**) | GitHub Code Scanning, GitLab Security, VS Code SARIF Viewer |
| **CycloneDX 1.5 SBOM** | `GET /api/v1/code-scans/{id}/export?format=sbom` | Software supply-chain inventory & audit compliance |
| **Structured JSON & Diff** | `format=json` & `/api/v1/scans/diff` | CI/CD pipelines & regression tracking (`Fixed` / `New` / `Persisting`) |

---

## Engineering Blueprint Documentation

<details>
  <summary><strong>Explore all 9 ISO/IEC/IEEE 29148 &amp; 42010 Engineering Specifications in <code>docs/</code></strong></summary>
  <br />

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

</details>

---

## Responsible & Authorized Use

**VulnSc4nn315** is strictly a defensive security auditing platform intended exclusively for owned environments, explicitly authorized assessments, in-scope Bug Bounty / VDP targets, and isolated security labs. See [SECURITY.md](SECURITY.md) for disclosure policy and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute rules, stack snippets, or improvements.

---

<p align="center">
  If <strong>VulnSc4nn315</strong> helps secure your web apps or workflow, consider giving it a <strong>Star</strong> on GitHub.<br />
  Released under the <a href="LICENSE">MIT License</a> · Built by <a href="https://github.com/haqyhere">haqyhere</a>
</p>
