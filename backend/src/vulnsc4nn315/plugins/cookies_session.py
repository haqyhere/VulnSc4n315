"""Domain 3: Cookie & Session Hygiene Auditor (VS315-CKI-001 .. VS315-CKI-006)."""

from __future__ import annotations

from vulnsc4nn315.crawler.safe_crawler import CollectedArtifacts
from vulnsc4nn315.models import (
    AuditDomain,
    CVSSInfo,
    Confidence,
    FindingEvidence,
    RawFinding,
    Severity,
    StandardsMapping,
)
from vulnsc4nn315.scoring.redactor import redact_set_cookie

_SESSION_COOKIE_HINTS = (
    "session", "sess", "sid", "token", "auth", "jwt", "access", "refresh",
    "phpsessid", "jsessionid", "aspsessionid", "connect.sid", "laravel_session",
    "csrftoken", "xsrf",
)


def _parse_cookie_attrs(raw: str) -> tuple[str, dict[str, str | bool]]:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts:
        return "", {}
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str | bool] = {}
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[attr.lower()] = True
    return name, attrs


async def run_cookie_session_audit(artifacts: CollectedArtifacts) -> list[RawFinding]:
    findings: list[RawFinding] = []
    is_https = artifacts.target.scheme == "https"

    for page in artifacts.pages:
        resp = page.response
        set_cookies = [v for k, v in resp.multi_headers if k.lower() == "set-cookie"]
        has_password_form = 'type="password"' in resp.text.lower() or "type='password'" in resp.text.lower()

        for raw_ck in set_cookies:
            name, attrs = _parse_cookie_attrs(raw_ck)
            if not name:
                continue
            redacted_ck = redact_set_cookie(raw_ck)
            name_l = name.lower()
            is_sensitive = any(hint in name_l for hint in _SESSION_COOKIE_HINTS)

            # VS315-CKI-001: Missing Secure flag on HTTPS
            if is_https and "secure" not in attrs:
                findings.append(
                    RawFinding(
                        rule_id="VS315-CKI-001",
                        domain=AuditDomain.COOKIE_SESSION,
                        title=f"Cookie '{name}' Tidak Memiliki Atribut Secure",
                        severity=Severity.MEDIUM if is_sensitive else Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=5.3 if is_sensitive else 3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A02:2021-Cryptographic Failures"],
                            owasp_asvs=["V3.4.1"],
                            owasp_wstg=["WSTG-SESS-02"],
                            cwe=["CWE-614"],
                            iso_27001_2022=["A.8.24"],
                        ),
                        description=f"Cookie '{name}' dikirim melalui HTTPS tanpa flag Secure.",
                        business_impact="Cookie berisiko terkirim lewat koneksi HTTP tak terenkripsi jika terjadi downgrade.",
                        evidence=FindingEvidence(url=resp.final_url, observed=redacted_ck),
                        remediation_id="REM-CKI-SESSION",
                        affected_url=resp.final_url,
                    )
                )

            # VS315-CKI-002: Missing HttpOnly on session/auth cookie
            if "httponly" not in attrs and is_sensitive and "csrf" not in name_l and "xsrf" not in name_l:
                findings.append(
                    RawFinding(
                        rule_id="VS315-CKI-002",
                        domain=AuditDomain.COOKIE_SESSION,
                        title=f"Cookie Sesi '{name}' Tidak Memiliki Atribut HttpOnly",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=5.4, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A07:2021-Identification and Authentication Failures"],
                            owasp_asvs=["V3.4.2"],
                            owasp_wstg=["WSTG-SESS-02"],
                            cwe=["CWE-1004"],
                            iso_27001_2022=["A.8.26"],
                        ),
                        description=f"Cookie sensitif '{name}' dapat diakses oleh JavaScript (document.cookie) karena tidak memakai flag HttpOnly.",
                        business_impact="Apabila terjadi XSS, penyerang dapat langsung mencuri token sesi pengguna (Session Hijacking).",
                        evidence=FindingEvidence(url=resp.final_url, observed=redacted_ck),
                        remediation_id="REM-CKI-SESSION",
                        affected_url=resp.final_url,
                    )
                )

            # VS315-CKI-003: Missing SameSite or SameSite=None without Secure
            samesite = str(attrs.get("samesite", "")).lower()
            if not samesite or (samesite == "none" and "secure" not in attrs):
                findings.append(
                    RawFinding(
                        rule_id="VS315-CKI-003",
                        domain=AuditDomain.COOKIE_SESSION,
                        title=f"Cookie '{name}' Tanpa Atribut SameSite Valid",
                        severity=Severity.MEDIUM if is_sensitive else Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=4.3 if is_sensitive else 2.6, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A01:2021-Broken Access Control"],
                            owasp_asvs=["V3.4.3"],
                            owasp_wstg=["WSTG-SESS-02"],
                            cwe=["CWE-1275"],
                            iso_27001_2022=["A.8.26"],
                        ),
                        description=f"Cookie '{name}' tidak menetapkan SameSite=Lax/Strict (atau memakai SameSite=None tanpa Secure).",
                        business_impact="Meningkatkan risiko serangan Cross-Site Request Forgery (CSRF).",
                        evidence=FindingEvidence(url=resp.final_url, observed=redacted_ck),
                        remediation_id="REM-CKI-SESSION",
                        affected_url=resp.final_url,
                    )
                )

            # VS315-CKI-004: Overly broad Domain scope
            domain_attr = str(attrs.get("domain", ""))
            if is_sensitive and domain_attr.startswith("."):
                findings.append(
                    RawFinding(
                        rule_id="VS315-CKI-004",
                        domain=AuditDomain.COOKIE_SESSION,
                        title=f"Cakupan Domain Cookie '{name}' Terlalu Luas ({domain_attr})",
                        severity=Severity.LOW,
                        confidence=Confidence.FIRM,
                        cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A07:2021-Identification and Authentication Failures"],
                            owasp_asvs=["V3.4.5"],
                            cwe=["CWE-565"],
                        ),
                        description="Cookie sesi dibagikan ke seluruh subdomain melalui atribut Domain berawalan titik.",
                        business_impact="Kompromi pada satu subdomain lain dapat mengakses atau menimpa cookie aplikasi utama.",
                        evidence=FindingEvidence(url=resp.final_url, observed=redacted_ck),
                        remediation_id="REM-CKI-SESSION",
                        affected_url=resp.final_url,
                    )
                )

            # VS315-CKI-005: Missing __Host- / __Secure- prefix (best practice Info)
            if is_https and is_sensitive and not (name.startswith("__Host-") or name.startswith("__Secure-")):
                findings.append(
                    RawFinding(
                        rule_id="VS315-CKI-005",
                        domain=AuditDomain.COOKIE_SESSION,
                        title=f"Rekomendasi Prefiks Keamanan (__Host-) pada Cookie Sesi '{name}'",
                        severity=Severity.INFO,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                        standards=StandardsMapping(owasp_asvs=["V3.4.4"], cwe=["CWE-565"]),
                        description="Penggunaan prefiks __Host- mengunci cookie ke host tepat & Path=/ sesuai ASVS Level 2/3.",
                        business_impact="Mencegah serangan cookie tossing dari subdomain yang tidak tepercaya.",
                        evidence=FindingEvidence(url=resp.final_url, observed=redacted_ck),
                        remediation_id="REM-CKI-SESSION",
                        affected_url=resp.final_url,
                    )
                )

        # VS315-CKI-006: Sensitive response missing Cache-Control: no-store
        if set_cookies or has_password_form:
            cc = resp.headers.get("cache-control", "").lower()
            if "no-store" not in cc:
                findings.append(
                    RawFinding(
                        rule_id="VS315-CKI-006",
                        domain=AuditDomain.COOKIE_SESSION,
                        title="Halaman Sensitif / Ber-Cookie Tanpa Cache-Control: no-store",
                        severity=Severity.LOW,
                        confidence=Confidence.FIRM,
                        cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A04:2021-Insecure Design"],
                            owasp_asvs=["V8.2.1"],
                            cwe=["CWE-525"],
                            iso_27001_2022=["A.8.12"],
                        ),
                        description="Respons yang mengatur cookie sesi atau memuat form kata sandi tidak menetapkan 'Cache-Control: no-store'.",
                        business_impact="Data sesi atau halaman sensitif dapat tersimpan pada cache browser bersama atau proxy perantara.",
                        evidence=FindingEvidence(
                            url=resp.final_url,
                            observed=f"Cache-Control='{cc or '(tidak ada)'}'",
                        ),
                        remediation_id="REM-CKI-SESSION",
                        affected_url=resp.final_url,
                    )
                )

    return findings
