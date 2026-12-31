"""Deterministic Security Posture Scoring, Remediation Enrichment, and Standards Matrix."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import yaml

from vulnsc4nn315.config import resolve_project_root
from vulnsc4nn315.models import EnrichedFinding, RawFinding, Severity
from vulnsc4nn315.scoring.redactor import redact_nested, redact_text

_SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

_DOMAIN_CAPS: dict[str, int] = {
    "TLS_CRYPTO": 45,
    "HTTP_SECURITY_HEADERS": 30,
    "COOKIE_SESSION": 25,
    "CORS_POLICY": 35,
    "DNS_EMAIL_SECURITY": 20,
    "PASSIVE_HTML_SURFACE": 25,
    "TECH_CVE_ADVISORY": 40,
    "COMPLIANCE_METADATA": 5,
    "SAFE_ACTIVE_HYGIENE": 45,
}

_GRADE_ORDER = ["A+", "A", "B", "C", "D", "F"]


class RemediationKnowledgeBase:
    """Loads multi-stack defensive remediation guidance from knowledge_base/remediations.yaml."""

    def __init__(self, yaml_path: Path | None = None) -> None:
        path = yaml_path or (resolve_project_root() / "knowledge_base" / "remediations.yaml")
        self._data: dict[str, dict[str, Any]] = {}
        if path.exists():
            with path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh)
                if isinstance(loaded, dict):
                    self._data = loaded

    def get(self, remediation_id: str) -> dict[str, Any]:
        entry = self._data.get(remediation_id)
        if entry:
            return {"remediation_id": remediation_id, **entry}
        return {
            "remediation_id": remediation_id,
            "title": "Tinjau & Perbaiki Konfigurasi Keamanan Sesuai OWASP ASVS",
            "summary": "Terapkan pengerasan konfigurasi sesuai praktik terbaik OWASP.",
            "rollout_strategy": ["Uji perubahan pada staging terlebih dahulu sebelum produksi."],
            "stacks": {},
            "verification_steps": ["Jalankan pemindaian ulang di VulnSc4nn315."],
            "references": ["OWASP Application Security Verification Standard (ASVS)"],
        }

    def list_all(self) -> dict[str, dict[str, Any]]:
        return self._data


def enrich_and_deduplicate(
    raw_findings: list[RawFinding], kb: RemediationKnowledgeBase
) -> list[EnrichedFinding]:
    """Redact evidence, deduplicate repeated (rule_id, affected_url) pairs, and attach remediations."""
    seen: set[tuple[str, str, str]] = set()
    enriched: list[EnrichedFinding] = []

    for rf in raw_findings:
        key = (rf.rule_id, rf.status, rf.affected_url)
        if key in seen:
            continue
        seen.add(key)

        safe_evidence = rf.evidence.model_copy(
            update={
                "observed": redact_text(rf.evidence.observed),
                "details": redact_nested(rf.evidence.details),
            }
        )
        remediation = kb.get(rf.remediation_id)
        enriched.append(
            EnrichedFinding(
                finding_id=f"fnd_{uuid.uuid4().hex[:12]}",
                rule_id=rf.rule_id,
                domain=rf.domain,
                title=rf.title,
                status=rf.status,
                severity=rf.severity,
                confidence=rf.confidence,
                cvss=rf.cvss,
                standards=rf.standards,
                description=rf.description,
                business_impact=rf.business_impact,
                evidence=safe_evidence,
                remediation_id=rf.remediation_id,
                affected_url=rf.affected_url,
                remediation=remediation,
            )
        )

    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    enriched.sort(
        key=lambda f: (0 if f.status == "FAIL" else 1, sev_rank[f.severity], -f.cvss.score, f.rule_id)
    )
    return enriched


def compute_posture_summary(findings: list[EnrichedFinding]) -> dict[str, Any]:
    """Calculate deterministic Security Posture Score (0-100), Grade (A+-F), and OWASP/ASVS summary."""
    severity_counts = {s.value: 0 for s in Severity}
    passed_count = 0
    domain_deductions: dict[str, int] = {}
    counted_rules: set[str] = set()
    owasp_hits: dict[str, int] = {}
    asvs_hits: dict[str, int] = {}

    for f in findings:
        if f.status == "PASS":
            passed_count += 1
            continue

        severity_counts[f.severity.value] += 1
        for o in f.standards.owasp_top_10:
            owasp_hits[o] = owasp_hits.get(o, 0) + 1
        for a in f.standards.owasp_asvs:
            asvs_hits[a] = asvs_hits.get(a, 0) + 1

        # Deduplicate deduction weight per unique rule_id so 15 pages missing CSP don't multiply unfairly
        if f.rule_id not in counted_rules:
            counted_rules.add(f.rule_id)
            weight = _SEVERITY_WEIGHTS[f.severity]
            dom = f.domain.value
            cap = _DOMAIN_CAPS.get(dom, 30)
            domain_deductions[dom] = min(cap, domain_deductions.get(dom, 0) + weight)

    total_deduction = min(100, sum(domain_deductions.values()))
    score = max(0, 100 - total_deduction)

    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"

    # Severity Gate (docs/03): prevent score masking on Critical/High findings
    if severity_counts["CRITICAL"] > 0 and _GRADE_ORDER.index(grade) < _GRADE_ORDER.index("C"):
        grade = "C"
    elif severity_counts["HIGH"] > 0 and _GRADE_ORDER.index(grade) < _GRADE_ORDER.index("B"):
        grade = "B"

    return {
        "posture_score": score,
        "posture_grade": grade,
        "severity_counts": severity_counts,
        "passed_count": passed_count,
        "total_failed": sum(severity_counts.values()),
        "domain_deductions": domain_deductions,
        "owasp_top_10_breakdown": owasp_hits,
        "owasp_asvs_breakdown": asvs_hits,
    }
