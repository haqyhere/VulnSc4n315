"""Local SAST & SCA Orchestrator (Engine #2 — v1.1)."""

from __future__ import annotations

import uuid
from typing import Any

from vulnsc4nn315.sast_engine.iac_scanner import scan_iac_hygiene
from vulnsc4nn315.sast_engine.multi_lang_scanner import scan_multi_lang_sast
from vulnsc4nn315.sast_engine.python_ast_scanner import scan_python_ast
from vulnsc4nn315.sast_engine.secret_scanner import scan_secrets
from vulnsc4nn315.sast_engine.workspace_jail import walk_workspace_safely
from vulnsc4nn315.sca_engine.sca_scanner import extract_dependencies, match_sca_vulnerabilities
from vulnsc4nn315.scoring.engine import RemediationKnowledgeBase
from vulnsc4nn315.scoring.redactor import redact_code_excerpt

_SEV_WEIGHTS = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_GRADE_ORDER = ["A+", "A", "B", "C", "D", "F"]


def run_local_code_audit(
    workspace_path: str,
    kb: RemediationKnowledgeBase | None = None,
    *,
    respect_gitignore: bool = False,
    ignore_file: str | None = None,
    cached_advisories: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run 100% static, zero-execution SAST + Secret + SCA + IaC scan on a local directory."""
    kb = kb or RemediationKnowledgeBase()
    walk = walk_workspace_safely(
        workspace_path,
        respect_gitignore=respect_gitignore,
        ignore_file=ignore_file,
    )

    raw_findings: list[dict[str, Any]] = []
    for sf in walk.files:
        raw_findings.extend(scan_python_ast(sf))
        raw_findings.extend(scan_multi_lang_sast(sf))
        raw_findings.extend(scan_secrets(sf))
        raw_findings.extend(scan_iac_hygiene(sf))

    deps = extract_dependencies(walk.files)
    raw_findings.extend(match_sca_vulnerabilities(deps, cached_advisories=cached_advisories))

    # Deduplicate, redact ALL code excerpts before persistence, and attach remediation guidance
    seen: set[tuple[str, str, int]] = set()
    findings: list[dict[str, Any]] = []
    for rf in raw_findings:
        key = (rf["rule_id"], rf["file_path"], int(rf["line"]))
        if key in seen:
            continue
        seen.add(key)
        rf["finding_id"] = f"cfnd_{uuid.uuid4().hex[:12]}"
        rf["code_excerpt"] = redact_code_excerpt(str(rf.get("code_excerpt", "")))
        rf["remediation"] = kb.get(rf["remediation_id"])
        findings.append(rf)

    findings.sort(key=lambda x: (_SEV_RANK.get(x["severity"], 4), -float(x["cvss"]["score"]), x["file_path"], x["line"]))

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    deduction = 0
    seen_rules: set[str] = set()
    for f in findings:
        s = f["severity"]
        sev_counts[s] = sev_counts.get(s, 0) + 1
        if f["rule_id"] not in seen_rules:
            seen_rules.add(f["rule_id"])
            deduction += _SEV_WEIGHTS.get(s, 0)

    score = max(0, 100 - min(100, deduction))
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

    if sev_counts["CRITICAL"] > 0 and _GRADE_ORDER.index(grade) < _GRADE_ORDER.index("C"):
        grade = "C"
    elif sev_counts["HIGH"] > 0 and _GRADE_ORDER.index(grade) < _GRADE_ORDER.index("B"):
        grade = "B"

    return {
        "workspace_path": str(walk.root),
        "project_name": walk.root.name,
        "files_scanned": len(walk.files),
        "respect_gitignore": walk.respect_gitignore,
        "ignore_file_used": walk.ignore_file_used,
        "skipped_symlinks": walk.skipped_symlinks,
        "skipped_large_files": walk.skipped_large_files,
        "skipped_binary_files": walk.skipped_binary_files,
        "skipped_ignored_files": walk.skipped_ignored_files,
        "skipped_ignored_dirs": walk.skipped_ignored_dirs,
        "skipped_default_ignored_dirs": walk.skipped_default_ignored_dirs,
        "skipped_max_files": walk.skipped_max_files,
        "skipped_files_total": walk.skipped_files_total,
        "dependencies_count": len(deps),
        "dependencies": deps,
        "posture_score": score,
        "posture_grade": grade,
        "severity_counts": sev_counts,
        "findings": findings,
    }
