"""Domain 5: DNS & Domain/Email Security Auditor (VS315-DNS-001 .. VS315-DNS-005)."""

from __future__ import annotations

import asyncio
import ipaddress

import dns.exception
import dns.resolver

from vulnsc4nn315.crawler.safe_crawler import CollectedArtifacts
from vulnsc4nn315.models import (
    AuditDomain,
    CVSSInfo,
    Confidence,
    FindingEvidence,
    RawFinding,
    Severity,
    StandardsMapping,
    TargetTier,
)


def _extract_root_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host
    # Handle common 2-level ccTLDs (co.id, ac.id, go.id, co.uk, com.au, etc.)
    if len(parts) >= 3 and parts[-2] in {"co", "ac", "go", "or", "net", "org", "com", "edu", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _dns_query_sync(host: str) -> dict:
    res: dict = {
        "dmarc": [],
        "spf": [],
        "caa": [],
        "dnssec": False,
        "cname_target": None,
        "cname_nxdomain": False,
    }
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    root = _extract_root_domain(host)

    # DMARC
    try:
        ans = resolver.resolve(f"_dmarc.{root}", "TXT")
        for r in ans:
            txt = "".join(p.decode("utf-8", "ignore") if isinstance(p, bytes) else str(p) for p in r.strings)
            if txt.lower().startswith("v=dmarc1"):
                res["dmarc"].append(txt)
    except Exception:
        pass

    # SPF
    try:
        ans = resolver.resolve(root, "TXT")
        for r in ans:
            txt = "".join(p.decode("utf-8", "ignore") if isinstance(p, bytes) else str(p) for p in r.strings)
            if txt.lower().startswith("v=spf1"):
                res["spf"].append(txt)
    except Exception:
        pass

    # CAA
    for dom in (host, root):
        try:
            ans = resolver.resolve(dom, "CAA")
            for r in ans:
                res["caa"].append(str(r))
            if res["caa"]:
                break
        except Exception:
            pass

    # DNSSEC (DS / DNSKEY)
    try:
        ans = resolver.resolve(root, "DNSKEY")
        if len(ans) > 0:
            res["dnssec"] = True
    except Exception:
        pass

    # Passive CNAME dangling indicator
    try:
        ans = resolver.resolve(host, "CNAME")
        if len(ans) > 0:
            cname_target = str(ans[0].target).rstrip(".")
            res["cname_target"] = cname_target
            try:
                resolver.resolve(cname_target, "A")
            except dns.resolver.NXDOMAIN:
                res["cname_nxdomain"] = True
            except Exception:
                pass
    except Exception:
        pass

    return res


async def run_dns_email_audit(artifacts: CollectedArtifacts) -> list[RawFinding]:
    findings: list[RawFinding] = []
    target = artifacts.target

    # Skip public DNS checks on localhost or raw IP literals
    if target.tier != TargetTier.TIER3_PUBLIC:
        return findings
    try:
        ipaddress.ip_address(target.host)
        return findings
    except ValueError:
        pass

    dns_data = await asyncio.to_thread(_dns_query_sync, target.host)
    root = _extract_root_domain(target.host)

    # VS315-DNS-001: DMARC
    dmarc_records = dns_data["dmarc"]
    if not dmarc_records:
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-001",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title=f"Record DNS DMARC Tidak Ditemukan (_dmarc.{root})",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A07:2021-Identification and Authentication Failures"],
                    cwe=["CWE-290"],
                    iso_27001_2022=["A.8.20"],
                ),
                description=f"Domain '{root}' tidak memiliki kebijakan DMARC untuk mencegah pemalsuan email atas nama domain.",
                business_impact="Pelaku phishing dapat mengirim email palsu mengatasnamakan domain organisasi ke pelanggan/karyawan.",
                evidence=FindingEvidence(url=target.canonical_origin, observed=f"_dmarc.{root} TXT tidak ditemukan."),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )
    elif any("p=none" in r.lower() for r in dmarc_records):
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-001",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title=f"Kebijakan DMARC Hanya Monitoring (p=none) pada {root}",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=3.7, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                standards=StandardsMapping(cwe=["CWE-290"], iso_27001_2022=["A.8.20"]),
                description="DMARC aktif namun masih menggunakan kebijakan p=none (tidak menolak/mengkarantina email palsu).",
                business_impact="Email spoofing tetap dapat masuk ke kotak masuk penerima.",
                evidence=FindingEvidence(url=target.canonical_origin, observed=dmarc_records[0]),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )

    # VS315-DNS-002: SPF
    spf_records = dns_data["spf"]
    if not spf_records:
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-002",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title=f"Record DNS SPF Tidak Ditemukan pada {root}",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=4.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                standards=StandardsMapping(cwe=["CWE-290"], iso_27001_2022=["A.8.20"]),
                description=f"Domain '{root}' tidak memiliki TXT record SPF (v=spf1).",
                business_impact="Server penerima tidak dapat memverifikasi server pengirim email resmi domain Anda.",
                evidence=FindingEvidence(url=target.canonical_origin, observed=f"SPF TXT pada {root} tidak ditemukan."),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )
    elif any("+all" in r.lower() for r in spf_records):
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-002",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title=f"Record SPF Terlalu Permisif (+all) pada {root}",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
                standards=StandardsMapping(cwe=["CWE-290"], iso_27001_2022=["A.8.20"]),
                description="Record SPF mengandung '+all' yang mengizinkan server mana pun di internet mengirim email atas nama domain.",
                business_impact="Memungkinkan email spoofing total.",
                evidence=FindingEvidence(url=target.canonical_origin, observed=spf_records[0]),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )

    # VS315-DNS-003: CAA
    if not dns_data["caa"]:
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-003",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title=f"Record DNS CAA (Certification Authority Authorization) Tidak Ditemukan",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=3.1, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A02:2021-Cryptographic Failures"],
                    cwe=["CWE-295"],
                    iso_27001_2022=["A.8.24"],
                ),
                description=f"Domain '{target.host}' belum membatasi Certificate Authority resmi melalui record CAA (RFC 8659).",
                business_impact="CA mana pun secara teori dapat menerbitkan sertifikat TLS untuk domain jika terjadi kompromi validasi.",
                evidence=FindingEvidence(url=target.canonical_origin, observed=f"Tidak ada CAA record pada {target.host} / {root}."),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )

    # VS315-DNS-004: DNSSEC
    if not dns_data["dnssec"]:
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-004",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title="DNSSEC Belum Aktif pada Domain",
                severity=Severity.INFO,
                confidence=Confidence.FIRM,
                cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                standards=StandardsMapping(cwe=["CWE-350"], iso_27001_2022=["A.8.20"]),
                description=f"Record DNSKEY untuk '{root}' tidak terdeteksi.",
                business_impact="Disarankan mengaktifkan DNSSEC untuk mencegah DNS cache poisoning / spoofing.",
                evidence=FindingEvidence(url=target.canonical_origin, observed=f"DNSKEY tidak ditemukan pada {root}."),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )

    # VS315-DNS-005: Passive Dangling CNAME Indicator
    if dns_data["cname_nxdomain"] and dns_data["cname_target"]:
        findings.append(
            RawFinding(
                rule_id="VS315-DNS-005",
                domain=AuditDomain.DNS_EMAIL_SECURITY,
                title=f"Indikasi Dangling CNAME ({target.host} -> {dns_data['cname_target']})",
                severity=Severity.HIGH,
                confidence=Confidence.FIRM,
                cvss=CVSSInfo(score=7.5, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"),
                standards=StandardsMapping(
                    owasp_top_10=["A05:2021-Security Misconfiguration"],
                    cwe=["CWE-350"],
                    iso_27001_2022=["A.8.9"],
                ),
                description=f"Record CNAME mengarah ke '{dns_data['cname_target']}' yang mengembalikan NXDOMAIN.",
                business_impact="Berisiko tinggi terhadap Subdomain Takeover apabila target merupakan layanan cloud pihak ketiga yang sudah tidak diklaim.",
                evidence=FindingEvidence(
                    url=target.canonical_origin,
                    observed=f"CNAME {target.host} -> {dns_data['cname_target']} (NXDOMAIN)",
                ),
                remediation_id="REM-DNS-SECURITY",
                affected_url=target.canonical_origin,
            )
        )

    return findings
