# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.2.x` | Yes |
| `1.1.x` | Security fixes backported on best effort |
| `< 1.1.0` | No |

## Reporting a Vulnerability in VulnSc4nn315

If you discover a security vulnerability in **VulnSc4nn315** itself — such as an SSRF bypass, DNS rebinding bypass, CSRF/CSP weakness, secret-redaction leak, workspace symlink jail escape, or audit hash-chain flaw — please report it responsibly:

1. Use **GitHub Private Vulnerability Reporting** under the **Security** tab of this repository if enabled, or open a minimal issue without disclosing an active exploit payload.
2. Include the affected version, clear reproduction steps (using a local/safe test case), and expected vs. observed behavior.
3. Please allow reasonable time for triage, remediation, and coordinated disclosure before publishing details publicly.

## Safe-by-Design Guarantees

VulnSc4nn315 enforces strict defensive boundaries in code:

- **Loopback-Only UI:** Binds strictly to `127.0.0.1` with Host Header Guard, per-boot CSRF protection (`X-VS315-CSRF`), strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self'`), and zero `innerHTML` DOM rendering.
- **Non-Destructive Transport:** Strictly read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`), RFC 3986 validation, private/link-local/cloud-metadata SSRF blocking, DNS pinning, rate limiting, and circuit breakers.
- **Zero-Execution Local SAST/SCA:** Local repository scans never execute target code and enforce a canonical Workspace Path Jail rejecting symlink escapes.
- **No Raw Secret Storage:** Sensitive cookies, bearer tokens, API keys, and embedded credentials are redacted prior to persistence or export.

## Legal & Authorized Use

This tool is designed exclusively for authorized defensive security testing, owned environments, isolated labs, and in-scope Bug Bounty / Vulnerability Disclosure Programs (VDP). Unauthorized scanning of third-party systems is strictly against the design intent of this software.
