# Contributing to VulnSc4nn315

Thank you for your interest in contributing to **VulnSc4nn315**! Bug reports, false-positive refinements, new safe detection rules, remediation snippets, and UI accessibility improvements are all welcome.

## Core Engineering Principles

All contributions must preserve the platform's **Safe-by-Design** and **Compliance-in-Code** guarantees:

1. **Zero Exploitation:** Never add destructive payloads, brute-force routines, credential stuffing, or mutative HTTP methods (`POST`/`PUT`/`DELETE`/`PATCH`) to URL audit plugins.
2. **Respect Bug Bounty Passive Lock:** Any active hygiene probe belongs strictly in Domain 9 (`SAFE_ACTIVE_HYGIENE`) and must remain locked OFF under `ScanMode.BUG_BOUNTY_VDP`.
3. **Zero Raw Secret Leakage:** All evidence snippets and code excerpts must pass through the redaction layer (`scoring/redactor.py`) before storage or export.
4. **Zero-XSS & Strict CSP Frontend:**
   - Never use `.innerHTML`, `.outerHTML`, or `insertAdjacentHTML` in `static/app.js`.
   - Never add inline `style="..."` attributes or inline `<script>` blocks (the app enforces `style-src 'self'; script-src 'self'`).
   - Maintain WCAG 2.1 AA contrast across both Dark and Light themes.
5. **Zero-Execution SAST/SCA:** Engine #2 scanners must only parse files statically inside `workspace_jail.py` — never `import`, `eval`, or execute scanned repository code.

## Local Development Setup

```bash
git clone https://github.com/haqyhere/VulnSc4n315.git
cd VulnSc4n315
python3 -m venv .venv
source .venv/bin/activate
pip install -e "./backend[dev]"
```

Run the full test suite and JavaScript syntax check:

```bash
PYTHONPATH=backend/src VULNSC4NN315_ROOT=. pytest -v tests/
node --check backend/src/vulnsc4nn315/static/app.js
```

## Adding or Refining a Detection Rule

1. Implement the rule in the appropriate plugin under `backend/src/vulnsc4nn315/plugins/` (Engine #1) or `backend/src/vulnsc4nn315/sast_engine/` (Engine #2).
2. Map complete international metadata (`OWASP Top 10:2021`, `ASVS`, `WSTG`, `CWE`, `CVSS v3.1`, `ISO/IEC 27001`).
3. Add or link actionable multi-stack remediation guidance in `knowledge_base/remediations.yaml`.
4. Add both **positive** (vulnerable fixture) and **negative** (hardened fixture / zero false positive) tests under `tests/`.
5. Update `CHANGELOG.md` and relevant documentation in `docs/`.

## Pull Request Process

- Keep pull requests focused, well-tested, and clearly scoped.
- Ensure CI checks pass across all supported Python versions (`3.11`, `3.12`, `3.13`).
- Follow clear commit messages (e.g., `feat:`, `fix:`, `docs:`, `test:`, `refactor:`).
