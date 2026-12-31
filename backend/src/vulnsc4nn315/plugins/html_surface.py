"""Domain 6: Passive HTML/DOM & Attack Surface Hygiene Auditor (VS315-HTM-001 .. VS315-HTM-006)."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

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

_STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\):"),
    re.compile(r"Fatal error:.*on line \d+"),
    re.compile(r"at [a-zA-Z0-9_$.]+\([a-zA-Z0-9_.-]+\.(?:java|js|ts|cs):\d+"),
    re.compile(r"SQLSTATE\[[0-9A-Z]+\]"),
    re.compile(r"Django Version:.*Exception Type:", re.DOTALL),
]


async def run_html_surface_audit(artifacts: CollectedArtifacts) -> list[RawFinding]:
    findings: list[RawFinding] = []
    target_host = artifacts.target.host
    is_https = artifacts.target.scheme == "https"

    for page in artifacts.pages:
        resp = page.response
        url = resp.final_url
        text = resp.text

        # VS315-HTM-006 (header check + inline sourcemap/stacktrace)
        if resp.headers.get("sourcemap") or resp.headers.get("x-sourcemap") or "//# sourceMappingURL=" in text:
            findings.append(
                RawFinding(
                    rule_id="VS315-HTM-006",
                    domain=AuditDomain.PASSIVE_HTML_SURFACE,
                    title="Referensi Source Map (.js.map) Terdeteksi di Respons Publik",
                    severity=Severity.LOW,
                    confidence=Confidence.FIRM,
                    cvss=CVSSInfo(score=3.7, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.3.2"],
                        cwe=["CWE-209"],
                    ),
                    description="Respons mencantumkan header SourceMap atau direktif sourceMappingURL.",
                    business_impact="Memungkinkan kode sumber frontend asli (termasuk komentar & logika internal) direkonstruksi dengan mudah.",
                    evidence=FindingEvidence(url=url, observed="Ditemukan referensi SourceMap pada respons."),
                    remediation_id="REM-HTM-SURFACE",
                    affected_url=url,
                )
            )

        for pat in _STACK_TRACE_PATTERNS:
            m = pat.search(text[:200000])
            if m:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HTM-006",
                        domain=AuditDomain.PASSIVE_HTML_SURFACE,
                        title="Kebocoran Stack Trace / Pesan Kesalahan Internal pada Respons",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A05:2021-Security Misconfiguration"],
                            owasp_asvs=["V14.3.2"],
                            cwe=["CWE-209"],
                            iso_27001_2022=["A.8.9"],
                        ),
                        description="Halaman menampilkan stack trace atau pesan kesalahan teknis internal secara publik.",
                        business_impact="Membocorkan struktur direktori server, nama fungsi, pustaka, atau detail kueri basis data.",
                        evidence=FindingEvidence(url=url, observed=f"Pola cocok: {m.group(0)[:140]}"),
                        remediation_id="REM-HTM-SURFACE",
                        affected_url=url,
                    )
                )
                break

        if not page.is_html:
            continue

        try:
            soup = BeautifulSoup(text, "html.parser")
        except Exception:
            continue

        # VS315-HTM-005: Open Directory Listing on crawled page
        title_txt = soup.title.string.strip() if (soup.title and soup.title.string) else ""
        if title_txt.startswith("Index of /") and ("Parent Directory" in text or "<pre>" in text.lower()):
            findings.append(
                RawFinding(
                    rule_id="VS315-HTM-005",
                    domain=AuditDomain.PASSIVE_HTML_SURFACE,
                    title="Open Directory Listing Aktif pada Halaman Publik",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_wstg=["WSTG-CONF-04"],
                        cwe=["CWE-548"],
                        iso_27001_2022=["A.8.9"],
                    ),
                    description="Web server menampilkan daftar isi direktori secara otomatis (autoindex aktif).",
                    business_impact="Pengunjung dapat menelusuri berkas konfigurasi, cadangan, atau aset internal yang tidak seharusnya terdaftar.",
                    evidence=FindingEvidence(url=url, observed=f"<title>{title_txt}</title>"),
                    remediation_id="REM-HTM-SURFACE",
                    affected_url=url,
                )
            )

        # VS315-HTM-001: Insecure form action (HTTP submission on HTTPS or password form)
        for form in soup.find_all("form"):
            action = str(form.get("action", "")).strip()
            has_pw = bool(form.find("input", attrs={"type": lambda t: t and t.lower() == "password"}))
            resolved_action = urljoin(url, action) if action else url
            if resolved_action.lower().startswith("http://") and (is_https or has_pw):
                findings.append(
                    RawFinding(
                        rule_id="VS315-HTM-001",
                        domain=AuditDomain.PASSIVE_HTML_SURFACE,
                        title="Formulir Mengirim Data ke Endpoint HTTP Tanpa Enkripsi",
                        severity=Severity.HIGH if has_pw else Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(
                            score=7.4 if has_pw else 5.3,
                            vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
                        ),
                        standards=StandardsMapping(
                            owasp_top_10=["A02:2021-Cryptographic Failures"],
                            owasp_asvs=["V9.1.1"],
                            cwe=["CWE-319"],
                            iso_27001_2022=["A.8.24"],
                        ),
                        description=f"Tag <form> mengirimkan data ke '{resolved_action}' melalui HTTP polos.",
                        business_impact="Kredensial atau data pengguna yang diisi ke formulir dapat disadap dalam bentuk teks biasa.",
                        evidence=FindingEvidence(
                            url=url,
                            observed=f"action='{resolved_action}', contains_password={has_pw}",
                        ),
                        remediation_id="REM-HTM-SURFACE",
                        affected_url=url,
                    )
                )
                break

        # VS315-HTM-002: Active Mixed Content (http:// script, stylesheet, iframe on https:// page)
        if is_https:
            mixed_urls: list[str] = []
            for tag, attr in (("script", "src"), ("iframe", "src"), ("link", "href")):
                for el in soup.find_all(tag):
                    if tag == "link" and "stylesheet" not in " ".join(el.get("rel", [])).lower():
                        continue
                    val = str(el.get(attr, "")).strip()
                    if val.lower().startswith("http://"):
                        mixed_urls.append(val)
            if mixed_urls:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HTM-002",
                        domain=AuditDomain.PASSIVE_HTML_SURFACE,
                        title="Active Mixed Content (Skrip/Stylesheet/Iframe HTTP di Halaman HTTPS)",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=6.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:H/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A02:2021-Cryptographic Failures"],
                            owasp_asvs=["V14.4.1"],
                            cwe=["CWE-311"],
                            iso_27001_2022=["A.8.24"],
                        ),
                        description=f"Ditemukan {len(mixed_urls)} aset aktif dimuat melalui http:// pada halaman HTTPS.",
                        business_impact="Aset dapat dimanipulasi di jaringan (MITM) untuk menyuntikkan skrip berbahaya ke halaman HTTPS.",
                        evidence=FindingEvidence(url=url, observed=", ".join(mixed_urls[:5])),
                        remediation_id="REM-HTM-SURFACE",
                        affected_url=url,
                    )
                )

        # VS315-HTM-003: Missing Subresource Integrity (SRI) on 3rd-party scripts/stylesheets
        missing_sri: list[str] = []
        for tag, attr in (("script", "src"), ("link", "href")):
            for el in soup.find_all(tag):
                if tag == "link" and "stylesheet" not in " ".join(el.get("rel", [])).lower():
                    continue
                val = str(el.get(attr, "")).strip()
                if not val:
                    continue
                full = urljoin(url, val)
                host = (urlsplit(full).hostname or "").lower()
                if host and host != target_host and not el.get("integrity"):
                    missing_sri.append(full)
        if missing_sri:
            findings.append(
                RawFinding(
                    rule_id="VS315-HTM-003",
                    domain=AuditDomain.PASSIVE_HTML_SURFACE,
                    title=f"Aset Eksternal (CDN/Pihak Ketiga) Tanpa Subresource Integrity (SRI) ({len(missing_sri)} aset)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=5.4, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A08:2021-Software and Data Integrity Failures"],
                        owasp_asvs=["V14.2.3"],
                        cwe=["CWE-353"],
                        iso_27001_2022=["A.8.26"],
                    ),
                    description="Skrip atau stylesheet dari host pihak ketiga dimuat tanpa atribut hash kriptografis 'integrity'.",
                    business_impact="Jika CDN pihak ketiga dikompromikan (supply-chain attack), skrip jahat otomatis dijalankan di browser pengguna.",
                    evidence=FindingEvidence(
                        url=url,
                        observed=", ".join(missing_sri[:5]),
                        details={"total_missing_sri": len(missing_sri)},
                    ),
                    remediation_id="REM-HTM-SURFACE",
                    affected_url=url,
                )
            )

        # VS315-HTM-004: target="_blank" without rel="noopener"
        unsafe_blank = 0
        for a in soup.find_all("a", href=True):
            if str(a.get("target", "")).lower() == "_blank":
                href = str(a.get("href", "")).strip()
                full = urljoin(url, href)
                host = (urlsplit(full).hostname or "").lower()
                rel_tokens = {r.lower() for r in (a.get("rel") or [])}
                if host and host != target_host and "noopener" not in rel_tokens:
                    unsafe_blank += 1
        if unsafe_blank > 0:
            findings.append(
                RawFinding(
                    rule_id="VS315-HTM-004",
                    domain=AuditDomain.PASSIVE_HTML_SURFACE,
                    title=f"Tautan Eksternal target='_blank' Tanpa rel='noopener noreferrer' ({unsafe_blank} tautan)",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        cwe=["CWE-1022"],
                    ),
                    description=f"Ditemukan {unsafe_blank} tautan eksternal dengan target='_blank' tanpa atribut rel='noopener'.",
                    business_impact="Pada browser lama dapat memicu Reverse Tabnabbing dan membocorkan objek window.opener.",
                    evidence=FindingEvidence(url=url, observed=f"{unsafe_blank} tautan eksternal tanpa rel='noopener'."),
                    remediation_id="REM-HTM-SURFACE",
                    affected_url=url,
                )
            )

    return findings
