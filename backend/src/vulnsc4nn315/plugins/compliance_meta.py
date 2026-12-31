"""Domain 8: Security Governance & RFC Metadata Auditor (VS315-CMP-001 .. VS315-CMP-002)."""

from __future__ import annotations

from datetime import datetime, timezone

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

_SENSITIVE_ROBOTS_TOKENS = (
    "/admin", "/backup", "/config", "/db", "/private", "/secret",
    "/staging", "/internal", "/debug", "/phpinfo", "/.env", "/.git",
)


async def run_compliance_metadata_audit(artifacts: CollectedArtifacts) -> list[RawFinding]:
    findings: list[RawFinding] = []
    origin = artifacts.target.canonical_origin

    # VS315-CMP-001: RFC 9116 /.well-known/security.txt
    if not artifacts.security_txt:
        findings.append(
            RawFinding(
                rule_id="VS315-CMP-001",
                domain=AuditDomain.COMPLIANCE_METADATA,
                title="Berkas /.well-known/security.txt (RFC 9116) Tidak Ditemukan",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                standards=StandardsMapping(iso_27001_2022=["A.5.24"], nist_csf_2_0=["GV.OC-03"]),
                description="Situs belum memublikasikan /.well-known/security.txt untuk pengungkapan kerentanan secara bertanggung jawab (RFC 9116).",
                business_impact="Peneliti keamanan kesulitan menemukan kontak resmi untuk melaporkan celah keamanan secara etis.",
                evidence=FindingEvidence(
                    url=f"{origin}/.well-known/security.txt",
                    http_status=artifacts.security_txt_status,
                    observed="Berkas security.txt tidak tersedia.",
                ),
                remediation_id="REM-CMP-META",
                affected_url=f"{origin}/.well-known/security.txt",
            )
        )
    else:
        lines = [ln.strip() for ln in artifacts.security_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        has_contact = any(ln.lower().startswith("contact:") for ln in lines)
        expires_line = next((ln for ln in lines if ln.lower().startswith("expires:")), None)
        issues: list[str] = []
        if not has_contact:
            issues.append("tidak memiliki bidang wajib 'Contact:'")
        if not expires_line:
            issues.append("tidak memiliki bidang wajib 'Expires:' (RFC 9116)")
        else:
            raw_exp = expires_line.split(":", 1)[1].strip()
            try:
                exp_dt = datetime.fromisoformat(raw_exp.replace("Z", "+00:00"))
                if exp_dt < datetime.now(timezone.utc):
                    issues.append(f"tanggal Expires sudah kedaluwarsa ({raw_exp})")
            except ValueError:
                issues.append(f"format Expires tidak valid ({raw_exp})")

        if issues:
            findings.append(
                RawFinding(
                    rule_id="VS315-CMP-001",
                    domain=AuditDomain.COMPLIANCE_METADATA,
                    title="Berkas security.txt Tidak Sepenuhnya Valid Menurut RFC 9116",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                    standards=StandardsMapping(iso_27001_2022=["A.5.24"]),
                    description=f"security.txt ditemukan namun: {'; '.join(issues)}.",
                    business_impact="Informasi kontak keamanan mungkin usang atau tidak terbaca otomatis oleh alat CVD.",
                    evidence=FindingEvidence(
                        url=artifacts.security_txt_url or f"{origin}/.well-known/security.txt",
                        observed="; ".join(issues),
                    ),
                    remediation_id="REM-CMP-META",
                    affected_url=artifacts.security_txt_url or f"{origin}/.well-known/security.txt",
                )
            )
        else:
            findings.append(
                RawFinding(
                    rule_id="VS315-CMP-001",
                    domain=AuditDomain.COMPLIANCE_METADATA,
                    title="Berkas security.txt (RFC 9116) Valid & Aktif",
                    status="PASS",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                    standards=StandardsMapping(iso_27001_2022=["A.5.24"]),
                    description="security.txt tersedia dengan bidang Contact dan Expires yang valid.",
                    business_impact="Mendukung Coordinated Vulnerability Disclosure (ISO 29147).",
                    evidence=FindingEvidence(
                        url=artifacts.security_txt_url or f"{origin}/.well-known/security.txt",
                        observed="RFC 9116 Contact & Expires valid.",
                    ),
                    remediation_id="REM-CMP-META",
                    affected_url=artifacts.security_txt_url or f"{origin}/.well-known/security.txt",
                )
            )

    # VS315-CMP-002: robots.txt sensitive path awareness (passive only — NEVER visits disallowed paths)
    if artifacts.robots_txt:
        sensitive_entries: list[str] = []
        for line in artifacts.robots_txt.splitlines():
            s = line.strip()
            if s.lower().startswith("disallow:"):
                path_val = s.split(":", 1)[1].strip()
                if any(tok in path_val.lower() for tok in _SENSITIVE_ROBOTS_TOKENS):
                    sensitive_entries.append(path_val)
        if sensitive_entries:
            findings.append(
                RawFinding(
                    rule_id="VS315-CMP-002",
                    domain=AuditDomain.COMPLIANCE_METADATA,
                    title=f"robots.txt Mencantumkan Path Sensitif ({len(sensitive_entries)} entri)",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                    standards=StandardsMapping(owasp_wstg=["WSTG-INFO-03"], cwe=["CWE-200"]),
                    description="Entri Disallow di robots.txt bersifat publik. Pastikan seluruh jalur sensitif tersebut dilindungi autentikasi/otorisasi server (pemindai tidak mengunjungi jalur Disallow tersebut).",
                    business_impact="robots.txt bukan kontrol akses; jalur yang dicantumkan dapat terlihat oleh siapa saja.",
                    evidence=FindingEvidence(
                        url=f"{origin}/robots.txt",
                        observed=", ".join(sensitive_entries[:8]),
                    ),
                    remediation_id="REM-CMP-META",
                    affected_url=f"{origin}/robots.txt",
                )
            )

    return findings
