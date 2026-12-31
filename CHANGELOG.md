# Changelog

All notable changes to **VulnSc4nn315** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-31

### Added
- **International Enterprise AppSec Workbench UI (`static/`):**
  - Sticky application shell, top breadcrumb header bar, custom 16px SVG iconography, live sidebar scan counters, and responsive mobile drawer.
  - **WCAG 2.1 AA Dark Obsidian & Crisp Light theme toggle** with `localStorage` persistence and theme-adaptive SVG charts.
  - **Finding & Fix Studio enhancements:** clickable severity quick-filter pills with live counts, clickable OWASP Top 10:2021 filter chips, keyboard navigation (`↑` / `↓`), visual CVSS v3.1 score meter, GitHub/Snyk-style code frames with integrated Copy actions, **How to Verify Fix** checklists, and standards references.
  - **Local SAST & SCA Master-Detail Inspector:** line-numbered redacted code viewer, remediation guidance pane, and dedicated searchable **Dependencies & SBOM** tab.
  - **Domain Verification 3-Step Visual Wizard** with interactive proof cards and per-method copy buttons.
  - **Visual Regression Diff & Unified Defense-in-Depth Dashboard** with Combined Posture SVG Gauge and structured `Fixed` / `New` / `Persisting` columns.
  - **Global UX primitives:** accessible Toast notification stack, Confirmation Modal for destructive actions, hash deep-linking (`#report=`, `#view=`, `#theme=`), and Audit Log action filtering.
- **Repository & OSS Standards:**
  - Bespoke vector SVG assets (`assets/banner.svg`, `assets/architecture.svg`, `assets/workbench-preview.svg`).
  - GitHub Actions CI workflow (Python 3.11–3.13 matrix + JS syntax & CSP guards), Issue/PR templates, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and MIT `LICENSE`.

### Fixed
- **Strict CSP (`style-src 'self'`) Compliance:** Replaced dynamic inline `style="..."` attributes on distribution and progress bars with pure SVG geometric elements so all visualizations render under strict CSP with zero violations.
- Dynamic `host:port` binding indicator in the sidebar telemetry footer.

## [1.1.1] - 2026-12-31

### Added
- **Bug Bounty / VDP Passive-Only Mode (`ScanMode.BUG_BOUNTY_VDP`):**
  - Enables passive-only auditing of authorized Bug Bounty / VDP targets without DNS/file ownership verification, requiring official VDP program URL and explicit In-Scope attestation logged to the SHA-256 audit chain.
  - Enforces automatic **Hard Passive Lock** (Domain 9 active hygiene locked OFF, `<= 1.0 req/s`, max 5 pages, `robots.txt` honored).
  - Passive RFC 9116 `/.well-known/security.txt` auto-discovery endpoint (`GET /api/v1/targets/vdp-check`).

### Fixed
- Fixed `STATIC_DIR` resolution in `api/app.py` and added UI static asset regression tests.

## [1.1.0] - 2026-12-31

### Added
- **Engine #2 — Local SAST & SCA Auditor:**
  - Zero-execution **Workspace Path Jail** (anti-symlink escape, `.gitignore`-aware, binary & 1 MB cap).
  - Python AST SAST scanner, multi-language (JS/TS/PHP/Go) SAST scanner, Secret scanner with automatic redaction, IaC (`Dockerfile` / `docker-compose.yml`) hygiene scanner, and SCA lockfile parser with **CycloneDX 1.5 SBOM** export.
  - **Unified Defense-in-Depth Report** (`/api/v1/reports/unified`) combining Engine #1 and Engine #2 into a single OASIS SARIF 2.1.0 / JSON report.

## [1.0.0] - 2026-12-31

### Added
- **Engine #1 — URL Safe Auditor:**
  - 9 safe audit domains (57 rules) covering TLS, HTTP Security Headers & CSP AST, Cookies, CORS, DNS/Email, Passive HTML Surface, Tech/CVE Advisory, Compliance Metadata, and Safe Active Hygiene.
  - Anti-SSRF with DNS pinning, read-only HTTP transport, token-bucket rate limiter, circuit breaker, 3-Tier Authorization Gate, mandatory PII redaction, and SHA-256 hash-chained SQLite audit log.
  - Multi-format reporting (`HTML`, `Markdown`, `JSON`, `OASIS SARIF 2.1.0`, and `Scan Diff`).
  - Complete 9-document ISO/IEC/IEEE 29148 & 42010 engineering blueprint in `docs/`.
