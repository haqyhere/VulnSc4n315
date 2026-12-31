<p align="center">
  <img src="./assets/banner.svg" alt="VulnSc4nn315 — Safe-by-Design Hybrid Web Security & Local SAST/SCA Workbench" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/haqyhere/VulnSc4n315/actions/workflows/ci.yml"><img src="https://github.com/haqyhere/VulnSc4n315/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/haqyhere/VulnSc4n315/releases"><img src="https://img.shields.io/github/v/tag/haqyhere/VulnSc4n315?label=version&color=18181b&labelColor=09090b&style=flat-square" alt="Version" /></a>
  <a href="https://github.com/haqyhere/VulnSc4n315/stargazers"><img src="https://img.shields.io/github/stars/haqyhere/VulnSc4n315?color=27272a&labelColor=09090b&style=flat-square" alt="GitHub Stars" /></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.11%2B-18181b?style=flat-square&labelColor=09090b" alt="Python 3.11+" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square&labelColor=09090b" alt="License: MIT" /></a>
  <a href="https://sarifweb.azurewebsites.net/"><img src="https://img.shields.io/badge/SARIF-2.1.0-18181b?style=flat-square&labelColor=09090b" alt="OASIS SARIF 2.1.0" /></a>
  <a href="https://cyclonedx.org/"><img src="https://img.shields.io/badge/CycloneDX-1.5%20SBOM-18181b?style=flat-square&labelColor=09090b" alt="CycloneDX 1.5 SBOM" /></a>
</p>

<p align="center">
  <strong>Audit any authorized web app &amp; local codebase in seconds — with zero exploit payloads, polite rate-limited circuit breakers to minimize WAF disruption, and local-first storage on your machine.</strong>
</p>

<p align="center">
  <a href="#program-flow">Program Flow</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#live-workbench-screenshots">Screenshots</a> ·
  <a href="#how-it-compares">Comparison</a> ·
  <a href="#30-second-quickstart">Quickstart</a> ·
  <a href="#detection-coverage">57 Rules + SAST/SCA</a>
</p>

---

## Program Flow

Every audit in **VulnSc4nn315** executes through a deterministic **6-stage Collect-Once-Analyze-Many pipeline** designed to enforce legal authorization, non-destructive collection, mandatory secret redaction, and cryptographic auditability from start to finish:

<p align="center">
  <img src="./assets/program-flow.svg" alt="VulnSc4nn315 End-to-End 6-Stage Program Flow" width="100%" />
</p>

1. **Input & Mode Routing:** Choose **Owned / Local URL** (Full 9 Domains / 57 Rules), **Bug Bounty / VDP Mode** (Passive-Only Lock), or **Local SAST & SCA** (static local repository audit).
2. **Compliance & Guard Gate:** Enforces the **3-Tier Authorization Gate** (`Local` / `LAN` / `Public` cryptographic proof), **Anti-SSRF + DNS Pinning** (blocking cloud metadata `169.254.169.254`, NAT64/6to4/Teredo embedded non-global ranges, `192.0.0.0/24`, `198.18.0.0/15`, `file://`, `gopher://`), and **Workspace Path Jail** (rejecting symlink escapes and scanning all files by default unless you explicitly pass `--ignore-file` or `--respect-gitignore`).
3. **Non-Destructive Collection:** Uses strictly read-only HTTP (`GET` / `HEAD` / `OPTIONS`) with a token-bucket rate limiter, per-request timeouts, response byte caps, and automatic circuit breakers on `429` / `503` / CAPTCHA / WAF signals — streaming live telemetry via SSE to `127.0.0.1:8315`.
4. **Dual-Engine Analysis:** Runs 9 modular URL audit plugins (57 rules) with incremental partial-result retention and per-module coverage reporting (`COMPLETED` / `PARTIAL` / `FAILED` / `SKIPPED`), and/or static Python AST, JS/TS/PHP/Go, Secret, IaC, and Lockfile SCA scanners backed by a local OSV/CVE cache.
5. **Redaction & Standards Scoring:** Masks sensitive headers (`Authorization`, `Cookie`, `Set-Cookie` values), known secret/credential patterns (JWTs, private keys, API keys, DB URIs, CLI password flags), and quoted string literals in SAST/IaC code excerpts before persistence; computes deterministic **Posture Scores (`0–100`, Grade `A+–F`, or `N/A` when a target is unreachable)**, **CVSS v3.1 / v4.0**, **OWASP Top 10 / ASVS / WSTG**, **CWE**, **ISO/IEC 27001**, and attaches multi-stack code fixes.
6. **Immutable Audit Log & Deliverables:** Appends every action to a **SHA-256 hash-chained SQLite ledger** and exports offline **HTML/PDF**, **Markdown**, **JSON**, **OASIS SARIF 2.1.0**, **CycloneDX 1.5 SBOM**, **Scan Diff**, and **Unified Defense-in-Depth Reports**.

---

## How It Works

Traditional scanners try to detect severe vulnerabilities by firing destructive attack payloads at remote URLs — risking downtime and violating Bug Bounty rules. **VulnSc4nn315** solves this with **strict trust boundaries** and **two complementary engines**:

<p align="center">
  <img src="./assets/how-it-works.svg" alt="How VulnSc4nn315 Works — Trust Boundaries and Decision Logic" width="100%" />
</p>

- **Loopback-Hardened Local Trust Boundary (`127.0.0.1:8315`):** Protected against DNS rebinding (`Host` header guard), CSRF (`X-VS315-CSRF` per-boot token), and DOM XSS (strict `style-src 'self'; script-src 'self'` CSP, **0 `innerHTML`**, **0 inline styles**).
- **Path A — External URL Safe Auditor:**
  - *Owned / Local Mode:* Unlocks all 9 domains (57 rules), including Domain 9 Safe Active Hygiene (`/.env`, `/.git/HEAD`, Swagger/GraphQL exposure) after cryptographic domain verification (`DNS TXT`, `/.well-known/vulnsc4nn315-verify.txt`, or HTML `<meta>`).
  - *Bug Bounty / VDP Mode:* Requires no domain ownership proof; instead records official VDP URL + In-Scope attestation, auto-discovers `/.well-known/security.txt` (RFC 9116), and **hard-locks Domain 9 OFF** (`<= 1 req/s`, max 5 pages, `robots.txt` respected).
- **Path B — Local SAST & SCA (Zero Execution):** Catches deep application flaws (SQLi, XSS, CMDi, insecure deserialization, hardcoded secrets, Dockerfile risks, vulnerable lockfiles) statically inside your local folder — **never executing target code and never firing payloads over the network**.

---

## Architecture

<p align="center">
  <img src="./assets/architecture.svg" alt="VulnSc4nn315 Hybrid Defense-in-Depth Architecture" width="100%" />
</p>

---

## Live Workbench Screenshots

**VulnSc4nn315** includes a local WCAG 2.1 AA enterprise workbench (`http://127.0.0.1:8315`) with automatic **Dark Obsidian** and **Crisp Light** themes:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/screenshot-studio-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/screenshot-studio-light.png" />
    <img src="./assets/screenshot-studio-dark.png" alt="VulnSc4nn315 Finding and Fix Studio — Real Scan Detecting CVE-2021-41773 (CISA KEV), Exposed .env, CORS Misconfigurations, OWASP Top 10 Chips, and CVSS 9.8 Meter" width="100%" />
  </picture>
</p>

<details>
  <summary><strong>View more workbench views (Dashboard, Light Theme, &amp; Monochrome Remediation Studio)</strong></summary>
  <br />
  <p align="center">
    <img src="./assets/screenshot-dashboard.png" alt="VulnSc4nn315 URL Security Audit Dashboard" width="100%" />
  </p>
  <p align="center">
    <img src="./assets/screenshot-studio-light.png" alt="VulnSc4nn315 Finding and Fix Studio Light Theme" width="100%" />
  </p>
  <p align="center">
    <img src="./assets/workbench-preview.svg" alt="VulnSc4nn315 Monochrome Remediation Studio Preview" width="100%" />
  </p>
</details>

---

## How It Compares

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
pip install -r requirements.lock && pip install --no-deps -e .
./run.sh
```

Open **`http://127.0.0.1:8315`** and click **Quick Self-Audit** in the top bar for an instant demo.

### Option B — CLI & CI/CD Mode

```bash
# Local SAST/SCA scan with CI exit code (exits 2 if HIGH or CRITICAL found)
vulnsc4nn315 scan-code ./my-project --fail-on high

# Export SARIF 2.1.0 with an explicit user-selected ignore file (.vs315ignore)
vulnsc4nn315 scan-code ./my-project --ignore-file .vs315ignore --format sarif -o results.sarif.json

# Authorized safe URL audit from CLI
vulnsc4nn315 scan-url http://127.0.0.1:8080 --profile standard --roe-accept --fail-on high

# Sync or import offline OSV/CVE vulnerability cache into SQLite
vulnsc4nn315 cve-sync
vulnsc4nn315 cve-sync --from-file ./osv-bundle.json
vulnsc4nn315 cve-sync --status
```

> **Note on `.gitignore` & ignore files:** `scan-code` scans all files in the workspace by default (excluding standard VCS/vendor dirs like `.git` and `node_modules`) so target `.gitignore` rules cannot accidentally or maliciously hide vulnerable code. Use `--ignore-file <path>` (e.g., your own `.vs315ignore`) or `--respect-gitignore` to opt in explicitly.

### Option C — Run with Docker (Hardened Non-Root Container)

```bash
docker build -t vulnsc4nn315 .
docker run --rm -p 127.0.0.1:8315:8315 vulnsc4nn315
```

Inside the container, `VULNSC4NN315_CONTAINER_BIND_ALL=1` binds uvicorn to `0.0.0.0:8315` so Docker port forwarding works while the host port remains published exclusively on `127.0.0.1:8315` (and the Host-header DNS-rebinding guard stays active).

### Run the Automated Security, Accuracy, & Compliance Test Suite

```bash
PYTHONPATH=backend/src VULNSC4NN315_ROOT=. pytest -v tests/
```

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
| **Secret Hygiene** | Private keys, cloud/API tokens, DB URI passwords with entropy validation; SAST/IaC code excerpts mask quoted string literals and known credential/CLI password patterns before storage |
| **IaC Hygiene** | `Dockerfile` & `docker-compose.yml` security hardening |
| **SCA & CycloneDX 1.5** | Lockfile/manifest parsing (`package.json`, `package-lock.json`, `requirements.txt`, `composer.lock`, `go.mod`) + curated baseline & offline **OSV.dev** SQLite cache (`vulnsc4nn315 cve-sync`) + **CycloneDX 1.5 SBOM** |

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
