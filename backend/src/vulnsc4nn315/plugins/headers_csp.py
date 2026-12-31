"""Domain 2: HTTP Security Headers & Deep CSP AST Auditor (VS315-HDR-001 .. VS315-HDR-009)."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup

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

_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")


def parse_csp_ast(csp_raw: str) -> dict[str, list[str]]:
    """Parse Content-Security-Policy string into a normalized directive -> tokens AST map."""
    directives: dict[str, list[str]] = {}
    for segment in csp_raw.split(";"):
        tokens = segment.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:  # Per CSP3 spec, duplicate directives are ignored
            directives[name] = [t.strip() for t in tokens[1:]]
    return directives


def _extract_meta_csp(html: str) -> str:
    try:
        soup = BeautifulSoup(html, "html.parser")
        tag = soup.find("meta", attrs={"http-equiv": lambda v: v and v.lower() == "content-security-policy"})
        if tag and tag.get("content"):
            return str(tag["content"]).strip()
    except Exception:
        pass
    return ""


async def run_headers_csp_audit(artifacts: CollectedArtifacts) -> list[RawFinding]:
    findings: list[RawFinding] = []
    if not artifacts.pages:
        return findings

    # Analyze primary HTML page (or root response if API/non-HTML)
    primary = next((p for p in artifacts.pages if p.is_html), artifacts.pages[0])
    resp = primary.response
    headers = resp.headers
    url = resp.final_url

    # 1. CSP Analysis (only for HTML documents to avoid false positives on pure JSON/assets)
    if primary.is_html:
        csp_raw = headers.get("content-security-policy", "") or _extract_meta_csp(resp.text)
        if not csp_raw:
            findings.append(
                RawFinding(
                    rule_id="VS315-HDR-001",
                    domain=AuditDomain.HTTP_SECURITY_HEADERS,
                    title="Header Content-Security-Policy (CSP) Tidak Ditemukan",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(
                        score=5.4,
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                        v4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
                    ),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.4.3"],
                        owasp_wstg=["WSTG-CONF-12"],
                        cwe=["CWE-693", "CWE-79"],
                        iso_27001_2022=["A.8.9", "A.8.26"],
                        nist_csf_2_0=["PR.PS-01"],
                    ),
                    description="Dokumen HTML tidak menetapkan kebijakan Content-Security-Policy (baik via header HTTP maupun meta tag).",
                    business_impact="Memperbesar dampak serangan Cross-Site Scripting (XSS) dan injeksi skrip pihak ketiga.",
                    evidence=FindingEvidence(
                        url=url,
                        http_status=resp.status_code,
                        observed="Header 'Content-Security-Policy' tidak ditemukan.",
                        details={"redacted_headers": primary.redacted_headers},
                    ),
                    remediation_id="REM-HDR-CSP",
                    affected_url=url,
                )
            )
            csp_ast: dict[str, list[str]] = {}
        else:
            csp_ast = parse_csp_ast(csp_raw)
            script_tokens = csp_ast.get("script-src", csp_ast.get("default-src", []))
            script_l = [t.lower() for t in script_tokens]
            has_nonce_or_hash = any(
                t.startswith("'nonce-") or t.startswith("'sha256-") or t.startswith("'sha384-") or t.startswith("'sha512-")
                for t in script_l
            )
            has_strict_dynamic = "'strict-dynamic'" in script_l

            weaknesses: list[str] = []
            # Per CSP3: 'unsafe-inline' is ignored by modern browsers if a nonce/hash is present
            if "'unsafe-inline'" in script_l and not has_nonce_or_hash:
                weaknesses.append("'unsafe-inline' pada script-src tanpa nonce/hash")
            if "'unsafe-eval'" in script_l:
                weaknesses.append("'unsafe-eval' mengizinkan eksekusi string dinamis")
            if ("*" in script_l or "http:" in script_l or "data:" in script_l) and not has_strict_dynamic:
                weaknesses.append("sumber skrip terlalu permisif (* / http: / data:)")

            if weaknesses:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HDR-002",
                        domain=AuditDomain.HTTP_SECURITY_HEADERS,
                        title="Kebijakan Content-Security-Policy (CSP) Lemah",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.FIRM,
                        cvss=CVSSInfo(score=5.4, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A05:2021-Security Misconfiguration"],
                            owasp_asvs=["V14.4.3"],
                            owasp_wstg=["WSTG-CONF-12"],
                            cwe=["CWE-79", "CWE-693"],
                            iso_27001_2022=["A.8.26"],
                        ),
                        description=f"CSP ditemukan tetapi mengandung kelemahan: {'; '.join(weaknesses)}.",
                        business_impact="Penyerang dapat tetap mengeksekusi skrip inline/berbahaya meskipun CSP aktif.",
                        evidence=FindingEvidence(
                            url=url,
                            http_status=resp.status_code,
                            observed=f"CSP: {csp_raw[:500]}",
                            details={"weaknesses": weaknesses},
                        ),
                        remediation_id="REM-HDR-CSP",
                        affected_url=url,
                    )
                )
            else:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HDR-001",
                        domain=AuditDomain.HTTP_SECURITY_HEADERS,
                        title="Content-Security-Policy (CSP) Terkonfigurasi Kuat",
                        status="PASS",
                        severity=Severity.INFO,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                        standards=StandardsMapping(owasp_asvs=["V14.4.3"]),
                        description="Header CSP aktif tanpa direktif script-src berisiko tinggi.",
                        business_impact="Memberikan pertahanan berlapis terhadap XSS.",
                        evidence=FindingEvidence(url=url, observed=csp_raw[:300]),
                        remediation_id="REM-HDR-CSP",
                        affected_url=url,
                    )
                )

            # VS315-HDR-003: Missing object-src / base-uri
            missing_dirs = []
            if "object-src" not in csp_ast and "'none'" not in csp_ast.get("default-src", []):
                missing_dirs.append("object-src 'none'")
            if "base-uri" not in csp_ast:
                missing_dirs.append("base-uri 'self'")
            if missing_dirs:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HDR-003",
                        domain=AuditDomain.HTTP_SECURITY_HEADERS,
                        title=f"CSP Tidak Membatasi Direktif Penting ({', '.join(missing_dirs)})",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A05:2021-Security Misconfiguration"],
                            owasp_asvs=["V14.4.3"],
                            cwe=["CWE-693"],
                            iso_27001_2022=["A.8.26"],
                        ),
                        description=f"CSP belum menyertakan direktif {', '.join(missing_dirs)}.",
                        business_impact="Memungkinkan injeksi tag <base> atau plugin objek untuk membelokkan URL relatif.",
                        evidence=FindingEvidence(url=url, observed=f"Missing: {', '.join(missing_dirs)}"),
                        remediation_id="REM-HDR-CSP",
                        affected_url=url,
                    )
                )

        # VS315-HDR-004: Clickjacking protection
        xfo = headers.get("x-frame-options", "").upper()
        has_frame_ancestors = "frame-ancestors" in csp_ast
        if not has_frame_ancestors and xfo not in {"DENY", "SAMEORIGIN"}:
            findings.append(
                RawFinding(
                    rule_id="VS315-HDR-004",
                    domain=AuditDomain.HTTP_SECURITY_HEADERS,
                    title="Rentan Clickjacking (Tanpa CSP frame-ancestors & X-Frame-Options)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=4.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.4.7"],
                        owasp_wstg=["WSTG-CLNT-09"],
                        cwe=["CWE-1021"],
                        iso_27001_2022=["A.8.26"],
                    ),
                    description="Halaman HTML dapat disematkan di dalam iframe situs eksternal karena tidak ada frame-ancestors maupun X-Frame-Options.",
                    business_impact="Penyerang dapat mengelabui pengguna untuk mengeklik tombol sensitif secara tidak sadar (UI Redressing).",
                    evidence=FindingEvidence(
                        url=url,
                        http_status=resp.status_code,
                        observed=f"X-Frame-Options='{xfo or '(tidak ada)'}', CSP frame-ancestors=tidak ada",
                    ),
                    remediation_id="REM-HDR-CLICKJACK",
                    affected_url=url,
                )
            )

    # VS315-HDR-005: X-Content-Type-Options
    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            RawFinding(
                rule_id="VS315-HDR-005",
                domain=AuditDomain.HTTP_SECURITY_HEADERS,
                title="Header X-Content-Type-Options: nosniff Tidak Ditemukan",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A05:2021-Security Misconfiguration"],
                    owasp_asvs=["V14.4.4"],
                    cwe=["CWE-16"],
                    iso_27001_2022=["A.8.9"],
                ),
                description="Header 'X-Content-Type-Options: nosniff' belum diterapkan.",
                business_impact="Browser dapat menebak tipe MIME (MIME sniffing) dan mengeksekusi berkas non-skrip sebagai skrip.",
                evidence=FindingEvidence(
                    url=url,
                    observed=f"X-Content-Type-Options='{headers.get('x-content-type-options', '(tidak ada)')}'",
                ),
                remediation_id="REM-HDR-HARDEN",
                affected_url=url,
            )
        )

    # VS315-HDR-006: Referrer-Policy
    ref_pol = headers.get("referrer-policy", "").strip().lower()
    weak_refs = {"", "unsafe-url", "no-referrer-when-downgrade"}
    if ref_pol in weak_refs:
        findings.append(
            RawFinding(
                rule_id="VS315-HDR-006",
                domain=AuditDomain.HTTP_SECURITY_HEADERS,
                title="Referrer-Policy Tidak Ditemukan atau Kurang Ketat",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A05:2021-Security Misconfiguration"],
                    owasp_asvs=["V14.4.6"],
                    cwe=["CWE-200"],
                    iso_27001_2022=["A.8.9"],
                ),
                description="Header Referrer-Policy tidak diatur atau terlalu permisif.",
                business_impact="Parameter URL sensitif (seperti token reset atau ID internal) berpotensi bocor ke situs eksternal via header Referer.",
                evidence=FindingEvidence(url=url, observed=f"Referrer-Policy='{ref_pol or '(tidak ada)'}'"),
                remediation_id="REM-HDR-HARDEN",
                affected_url=url,
            )
        )

    # VS315-HDR-007: Permissions-Policy
    if "permissions-policy" not in headers and "feature-policy" not in headers:
        findings.append(
            RawFinding(
                rule_id="VS315-HDR-007",
                domain=AuditDomain.HTTP_SECURITY_HEADERS,
                title="Header Permissions-Policy Tidak Dikonfigurasi",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=2.6, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A05:2021-Security Misconfiguration"],
                    owasp_asvs=["V14.4"],
                    cwe=["CWE-693"],
                    iso_27001_2022=["A.8.9"],
                ),
                description="Header Permissions-Policy belum ditetapkan untuk membatasi API browser berisiko (kamera, mikrofon, geolokasi).",
                business_impact="Skrip pihak ketiga atau iframe tertanam dapat meminta akses fitur perangkat tanpa pembatasan kebijakan situs.",
                evidence=FindingEvidence(url=url, observed="Header 'Permissions-Policy' tidak ditemukan."),
                remediation_id="REM-HDR-HARDEN",
                affected_url=url,
            )
        )

    # VS315-HDR-008: Cross-Origin Isolation (COOP / CORP)
    missing_iso = [h for h in ("cross-origin-opener-policy", "cross-origin-resource-policy") if h not in headers]
    if missing_iso:
        findings.append(
            RawFinding(
                rule_id="VS315-HDR-008",
                domain=AuditDomain.HTTP_SECURITY_HEADERS,
                title="Header Isolasi Cross-Origin Modern (COOP/CORP) Belum Dikonfigurasi",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A05:2021-Security Misconfiguration"],
                    owasp_asvs=["V14.4"],
                    cwe=["CWE-693"],
                ),
                description=f"Header isolasi modern belum disetel: {', '.join(missing_iso)}.",
                business_impact="Disarankan sebagai pertahanan tambahan terhadap XS-Leaks dan serangan side-channel lintas origin.",
                evidence=FindingEvidence(url=url, observed=f"Missing: {', '.join(missing_iso)}"),
                remediation_id="REM-HDR-HARDEN",
                affected_url=url,
            )
        )

    # VS315-HDR-009: Server / X-Powered-By version disclosure
    disclosed: dict[str, str] = {}
    for h_name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        val = headers.get(h_name, "").strip()
        if val and (h_name != "server" or _VERSION_RE.search(val)):
            disclosed[h_name] = val
    if disclosed:
        findings.append(
            RawFinding(
                rule_id="VS315-HDR-009",
                domain=AuditDomain.HTTP_SECURITY_HEADERS,
                title="Kebocoran Informasi Versi Server / Framework pada HTTP Header",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=3.7, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A05:2021-Security Misconfiguration"],
                    owasp_asvs=["V14.3.3"],
                    owasp_wstg=["WSTG-INFO-02"],
                    cwe=["CWE-200"],
                    iso_27001_2022=["A.8.9"],
                ),
                description="Header respons mengungkapkan nama dan/atau versi perangkat lunak server secara eksplisit.",
                business_impact="Mempermudah pelaku ancaman memetakan kerentanan spesifik terhadap versi perangkat lunak target.",
                evidence=FindingEvidence(
                    url=url,
                    observed=", ".join(f"{k}: {v}" for k, v in disclosed.items()),
                    details={"disclosed_headers": disclosed},
                ),
                remediation_id="REM-HDR-HARDEN",
                affected_url=url,
            )
        )

    return findings
