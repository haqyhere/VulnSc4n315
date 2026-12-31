"""Domain 7: Passive Technology Fingerprinting & Curated CVE / CISA KEV / EOL Advisory (VS315-CVE-001..003)."""

from __future__ import annotations

import re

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


def _ver_tuple(ver_str: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver_str)]
    return tuple(nums[:3]) if nums else (0,)


# Curated high-signal offline advisory catalog (augmented by local OSV/KEV cache when synced)
# Format: (product_key, max_vulnerable_exclusive, cve_id, cvss, is_kev, is_eol, summary)
_CURATED_ADVISORIES: list[tuple[str, tuple[int, ...], str, float, bool, bool, str]] = [
    ("apache", (2, 4, 51), "CVE-2021-41773", 9.8, True, False, "Apache HTTP Server 2.4.49/2.4.50 Path Traversal & RCE (CISA KEV)."),
    ("nginx", (1, 20, 1), "CVE-2021-23017", 7.7, False, False, "Nginx DNS resolver off-by-one heap write vulnerability."),
    ("php", (8, 1, 0), "EOL-PHP-7/8.0", 7.5, False, True, "Versi PHP terdeteksi telah berstatus End-of-Life tanpa patch keamanan resmi."),
    ("jquery", (3, 5, 0), "CVE-2020-11022", 6.1, False, True, "jQuery < 3.5.0 rentan DOM XSS pada manipulasi HTML (htmlPrefilter)."),
    ("bootstrap", (3, 4, 1), "CVE-2019-8331", 6.1, False, True, "Bootstrap < 3.4.1 / 3.x EOL rentan XSS pada atribut tooltip/popover."),
    ("lodash", (4, 17, 21), "CVE-2021-23337", 7.2, False, False, "Lodash < 4.17.21 rentan Prototype Pollution / Command Injection."),
    ("angular", (2, 0, 0), "EOL-ANGULARJS-1X", 6.5, False, True, "AngularJS 1.x resmi End-of-Life sejak Desember 2021."),
    ("wordpress", (6, 0, 0), "EOL-WP-LEGACY", 7.0, False, True, "WordPress versi lama terdeteksi; pastikan pembaruan inti & plugin diterapkan."),
]

_TECH_PATTERNS: list[tuple[str, str, re.Pattern[str], Confidence]] = [
    ("apache", "header", re.compile(r"Apache/(\d+\.\d+(?:\.\d+)?)", re.I), Confidence.TENTATIVE),
    ("nginx", "header", re.compile(r"nginx/(\d+\.\d+(?:\.\d+)?)", re.I), Confidence.TENTATIVE),
    ("php", "header", re.compile(r"PHP/(\d+\.\d+(?:\.\d+)?)", re.I), Confidence.TENTATIVE),
    ("jquery", "html", re.compile(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), Confidence.FIRM),
    ("bootstrap", "html", re.compile(r"bootstrap[-/@](\d+\.\d+\.\d+)", re.I), Confidence.FIRM),
    ("lodash", "html", re.compile(r"lodash[-.@](\d+\.\d+\.\d+)", re.I), Confidence.FIRM),
    ("angular", "html", re.compile(r"angular(?:\.min)?[-.@](\d+\.\d+\.\d+)", re.I), Confidence.FIRM),
    ("wordpress", "html", re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+WordPress\s+(\d+\.\d+(?:\.\d+)?)', re.I), Confidence.FIRM),
]


async def run_tech_cve_audit(artifacts: CollectedArtifacts) -> tuple[list[RawFinding], dict[str, str]]:
    findings: list[RawFinding] = []
    detected: dict[str, tuple[str, Confidence, str]] = {}  # product -> (version, confidence, url)

    for page in artifacts.pages:
        resp = page.response
        header_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
        html_blob = resp.text[:250000] if page.is_html else ""

        for product, source, pattern, conf in _TECH_PATTERNS:
            if product in detected:
                continue
            blob = header_blob if source == "header" else html_blob
            m = pattern.search(blob)
            if m:
                detected[product] = (m.group(1), conf, resp.final_url)

    for product, (ver_str, conf, url) in detected.items():
        vt = _ver_tuple(ver_str)
        for adv_prod, max_excl, cve_id, cvss_score, is_kev, is_eol, summary in _CURATED_ADVISORIES:
            if adv_prod != product:
                continue
            if vt < max_excl:
                if is_kev:
                    rule_id = "VS315-CVE-001"
                    sev = Severity.CRITICAL
                    title = f"Komponen {product.title()} {ver_str} Cocok dengan {cve_id} (CISA KEV)"
                elif cvss_score >= 7.0 and not is_eol:
                    rule_id = "VS315-CVE-002"
                    sev = Severity.HIGH
                    title = f"Komponen {product.title()} {ver_str} Cocok dengan Advisory {cve_id}"
                else:
                    rule_id = "VS315-CVE-003"
                    sev = Severity.MEDIUM
                    title = f"Komponen / Pustaka {product.title()} {ver_str} Usang / End-of-Life ({cve_id})"

                note = (
                    " (Catatan: deteksi berasal dari HTTP header; verifikasi apakah distro OS menerapkan security backport.)"
                    if conf == Confidence.TENTATIVE
                    else ""
                )
                findings.append(
                    RawFinding(
                        rule_id=rule_id,
                        domain=AuditDomain.TECH_CVE_ADVISORY,
                        title=title,
                        severity=sev,
                        confidence=conf,
                        cvss=CVSSInfo(score=cvss_score, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A06:2021-Vulnerable and Outdated Components"],
                            owasp_asvs=["V14.2.1"],
                            cwe=["CWE-1104"],
                            iso_27001_2022=["A.8.8"],
                        ),
                        description=f"{summary}{note}",
                        business_impact="Komponen usang dengan kerentanan publik berisiko tinggi dieksploitasi oleh pemindai otomatis di internet.",
                        evidence=FindingEvidence(
                            url=url,
                            observed=f"Detected {product} {ver_str} -> Advisory {cve_id} (KEV={is_kev})",
                            details={"product": product, "version": ver_str, "cve_id": cve_id, "is_kev": is_kev},
                        ),
                        remediation_id="REM-CVE-PATCH",
                        affected_url=url,
                    )
                )

    detected_simple = {k: v[0] for k, v in detected.items()}
    return findings, detected_simple
