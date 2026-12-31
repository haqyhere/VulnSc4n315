"""Domain 4: CORS & Cross-Origin Policy Auditor (VS315-COR-001 .. VS315-COR-004)."""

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
from vulnsc4nn315.transport.safe_http import CircuitBreakerTrippedError, SafeHTTPTransport

# RFC 2606 non-routable test origin (100% safe, benign header check)
_PROBE_ORIGIN = "https://cors-check.invalid"


async def run_cors_audit(
    artifacts: CollectedArtifacts,
    transport: SafeHTTPTransport,
    sink: list[RawFinding] | None = None,
) -> list[RawFinding]:
    findings: list[RawFinding] = sink if sink is not None else []
    url = artifacts.target.canonical_url
    probe_timeout = min(transport.policy.request_timeout_seconds, 5.0)

    # 1. Safe read-only check with arbitrary RFC 2606 non-routable Origin
    try:
        resp = await transport.request(
            "GET",
            url,
            extra_headers={"Origin": _PROBE_ORIGIN},
            follow_redirects=True,
            max_bytes=65536,
            timeout=probe_timeout,
        )
        acao = resp.headers.get("access-control-allow-origin", "").strip()
        acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()
        vary = resp.headers.get("vary", "").lower()

        if acao == _PROBE_ORIGIN and acac == "true":
            findings.append(
                RawFinding(
                    rule_id="VS315-COR-001",
                    domain=AuditDomain.CORS_POLICY,
                    title="CORS Memantulkan Origin Sembarangan Bersama Allow-Credentials: true",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=9.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A01:2021-Broken Access Control"],
                        owasp_asvs=["V14.5.3"],
                        owasp_wstg=["WSTG-CLNT-07"],
                        cwe=["CWE-942"],
                        iso_27001_2022=["A.8.26"],
                    ),
                    description="Server memantulkan Origin asing (https://cors-check.invalid) ke Access-Control-Allow-Origin sekaligus mengaktifkan Access-Control-Allow-Credentials: true.",
                    business_impact="Situs berbahaya pihak ketiga dapat membaca data sensitif pengguna yang sedang login lintas domain.",
                    evidence=FindingEvidence(
                        url=resp.final_url,
                        http_status=resp.status_code,
                        observed=f"ACAO={acao}, ACAC={acac}",
                    ),
                    remediation_id="REM-COR-POLICY",
                    affected_url=resp.final_url,
                )
            )
        elif acao == _PROBE_ORIGIN:
            findings.append(
                RawFinding(
                    rule_id="VS315-COR-003",
                    domain=AuditDomain.CORS_POLICY,
                    title="CORS Memantulkan Origin Asing Tanpa Validasi Allowlist",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.FIRM,
                    cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.5.3"],
                        owasp_wstg=["WSTG-CLNT-07"],
                        cwe=["CWE-942"],
                    ),
                    description="Server memantulkan header Origin tak dikenal (tanpa Allow-Credentials).",
                    business_impact="Berisiko apabila endpoint diakses dalam jaringan internal atau menyajikan konten semi-publik.",
                    evidence=FindingEvidence(url=resp.final_url, observed=f"ACAO={acao}, ACAC={acac or 'false'}"),
                    remediation_id="REM-COR-POLICY",
                    affected_url=resp.final_url,
                )
            )
        elif acao == "*":
            findings.append(
                RawFinding(
                    rule_id="VS315-COR-003",
                    domain=AuditDomain.CORS_POLICY,
                    title="Kebijakan CORS Wildcard (Access-Control-Allow-Origin: *)",
                    severity=Severity.LOW,
                    confidence=Confidence.FIRM,
                    cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.5.3"],
                        cwe=["CWE-942"],
                    ),
                    description="Endpoint mengizinkan akses baca lintas-origin dari domain mana pun (*). Pastikan ini memang API/aset publik.",
                    business_impact="Jika diterapkan pada endpoint non-publik/internal, data dapat dibaca dari situs eksternal.",
                    evidence=FindingEvidence(url=resp.final_url, observed="Access-Control-Allow-Origin: *"),
                    remediation_id="REM-COR-POLICY",
                    affected_url=resp.final_url,
                )
            )

        # VS315-COR-004: Missing Vary: Origin on dynamic ACAO
        if acao and acao != "*" and "origin" not in vary:
            findings.append(
                RawFinding(
                    rule_id="VS315-COR-004",
                    domain=AuditDomain.CORS_POLICY,
                    title="Dynamic CORS Tanpa Header Vary: Origin",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.5"],
                        cwe=["CWE-444"],
                    ),
                    description="Server mengirim Access-Control-Allow-Origin dinamis tanpa header 'Vary: Origin'.",
                    business_impact="CDN atau proxy cache dapat menyajikan header ACAO milik satu origin ke klien origin lain.",
                    evidence=FindingEvidence(url=resp.final_url, observed=f"ACAO={acao}, Vary='{vary or '(kosong)'}'"),
                    remediation_id="REM-COR-POLICY",
                    affected_url=resp.final_url,
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # 2. Safe read-only check with Origin: null (VS315-COR-002)
    try:
        resp_null = await transport.request(
            "GET",
            url,
            extra_headers={"Origin": "null"},
            follow_redirects=True,
            max_bytes=65536,
            timeout=probe_timeout,
        )
        acao_n = resp_null.headers.get("access-control-allow-origin", "").strip().lower()
        acac_n = resp_null.headers.get("access-control-allow-credentials", "").strip().lower()
        if acao_n == "null" and acac_n == "true":
            findings.append(
                RawFinding(
                    rule_id="VS315-COR-002",
                    domain=AuditDomain.CORS_POLICY,
                    title="CORS Memercayai Origin 'null' dengan Allow-Credentials: true",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=8.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A01:2021-Broken Access Control"],
                        owasp_asvs=["V14.5.3"],
                        owasp_wstg=["WSTG-CLNT-07"],
                        cwe=["CWE-942"],
                        iso_27001_2022=["A.8.26"],
                    ),
                    description="Server mengembalikan Access-Control-Allow-Origin: null bersama Allow-Credentials: true.",
                    business_impact="Penyerang dapat mengirim permintaan terautentikasi dari sandboxed iframe (yang selalu mengirim Origin: null).",
                    evidence=FindingEvidence(
                        url=resp_null.final_url,
                        http_status=resp_null.status_code,
                        observed="ACAO=null, ACAC=true",
                    ),
                    remediation_id="REM-COR-POLICY",
                    affected_url=resp_null.final_url,
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    return findings
