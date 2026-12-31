"""Multi-format Report Exporters (HTML, Markdown, JSON, OASIS SARIF 2.1.0) & Scan Diff Engine."""

from __future__ import annotations

import json
from typing import Any

from jinja2 import Environment, select_autoescape

from vulnsc4nn315 import __version__

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VulnSc4nn315 Audit Report — {{ scan.host }}</title>
<style>
  :root { --bg: #0f172a; --card: #1e293b; --text: #f1f5f9; --muted: #94a3b8; --border: #334155; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #f8fafc; color: #0f172a; line-height: 1.55; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 20px; }
  .banner { background: linear-gradient(135deg, #0f172a, #1e293b); color: #fff; border-radius: 14px; padding: 26px 28px; display: flex; justify-content: space-between; align-items: center; gap: 20px; flex-wrap: wrap; }
  .grade { font-size: 44px; font-weight: 800; width: 84px; height: 84px; border-radius: 16px; display: grid; place-items: center; background: #1d4ed8; }
  .meta { font-size: 13px; color: #cbd5e1; margin-top: 6px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 18px 0; }
  .kpi { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; }
  .kpi .lbl { font-size: 12px; color: #64748b; text-transform: uppercase; }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 18px 20px; margin-bottom: 14px; page-break-inside: avoid; }
  .badge { display: inline-block; font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; color: #fff; letter-spacing: .4px; }
  .CRITICAL { background: #dc2626; } .HIGH { background: #ea580c; } .MEDIUM { background: #d97706; } .LOW { background: #2563eb; } .INFO { background: #475569; } .PASS { background: #16a34a; }
  .COMPLETED { background: #16a34a; } .PARTIAL { background: #d97706; } .FAILED { background: #dc2626; } .SKIPPED { background: #64748b; }
  table.cov { width: 100%; border-collapse: collapse; font-size: 13px; }
  table.cov th, table.cov td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }
  table.cov th { color: #475569; font-size: 11.5px; text-transform: uppercase; letter-spacing: .4px; }
  pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 12.5px; }
  .tags { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0; }
  .tag { background: #e2e8f0; color: #1e293b; font-size: 11.5px; padding: 2px 8px; border-radius: 6px; font-family: monospace; }
  @media print { body { background: #fff; } .banner { -webkit-print-color-adjust: exact; print-color-adjust: exact; } }
</style>
</head>
<body>
<div class="wrap">
  <div class="banner">
    <div>
      <div style="font-size:12px; letter-spacing:1.2px; text-transform:uppercase; color:#93c5fd;">VulnSc4nn315 v{{ version }} — Safe &amp; Standards-Compliant Web Security Audit</div>
      <h1 style="margin:6px 0 4px; font-size:26px;">{{ scan.canonical_origin }}</h1>
      <div class="meta">Scan ID: {{ scan.id }} · Profile: {{ scan.profile }} · Status: {{ scan.status }} · Selesai: {{ scan.finished_at or scan.started_at }}</div>
      <div class="meta">Otorisasi: {{ scan.roe_snapshot.authorization_method }} · Scope Lock: {{ scan.roe_snapshot.scope_lock_host }} ({{ scan.roe_snapshot.pinned_ip }})</div>
    </div>
    <div style="text-align:center;">
      <div class="grade">{{ scan.posture_grade if scan.posture_grade is not none else 'N/A' }}</div>
      <div style="font-size:13px; margin-top:6px; color:#cbd5e1;">Skor: {{ (scan.posture_score ~ '/100') if scan.posture_score is not none else 'N/A' }}</div>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="lbl">Critical</div><div class="val" style="color:#dc2626">{{ sev.CRITICAL }}</div></div>
    <div class="kpi"><div class="lbl">High</div><div class="val" style="color:#ea580c">{{ sev.HIGH }}</div></div>
    <div class="kpi"><div class="lbl">Medium</div><div class="val" style="color:#d97706">{{ sev.MEDIUM }}</div></div>
    <div class="kpi"><div class="lbl">Low</div><div class="val" style="color:#2563eb">{{ sev.LOW }}</div></div>
    <div class="kpi"><div class="lbl">Info</div><div class="val" style="color:#475569">{{ sev.INFO }}</div></div>
    <div class="kpi"><div class="lbl">Passed Controls</div><div class="val" style="color:#16a34a">{{ scan.summary.passed_count or 0 }}</div></div>
  </div>

  {% if module_coverage %}
  <div class="card">
    <h2 style="margin-top:0; font-size:18px;">Cakupan Pemeriksaan Modul</h2>
    <table class="cov">
      <thead>
        <tr><th>Modul</th><th>Status</th><th>Temuan</th><th>Durasi</th><th>Catatan / Error</th></tr>
      </thead>
      <tbody>
      {% for m in module_coverage %}
        <tr>
          <td><code>{{ m.module }}</code></td>
          <td><span class="badge {{ m.status }}">{{ m.status }}</span></td>
          <td>{{ m.findings_count }}</td>
          <td>{{ m.duration_ms }} ms</td>
          <td>{{ m.error or m.reason or '—' }}</td>
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% endif %}

  <h2>Detail Temuan &amp; Panduan Remediasi</h2>
  {% for f in scan.findings %}
  <div class="card">
    <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap;">
      <div>
        <span class="badge {{ 'PASS' if f.status == 'PASS' else f.severity }}">{{ 'PASS' if f.status == 'PASS' else f.severity }}</span>
        <strong style="margin-left:8px; font-size:16px;">{{ f.title }}</strong>
      </div>
      <span style="font-family:monospace; font-size:12px; color:#64748b;">{{ f.rule_id }} · CVSS {{ "%.1f"|format(f.cvss.score) }} · {{ f.confidence }}</span>
    </div>
    <div class="tags">
      {% for o in f.standards.owasp_top_10 %}<span class="tag">{{ o }}</span>{% endfor %}
      {% for a in f.standards.owasp_asvs %}<span class="tag">ASVS {{ a }}</span>{% endfor %}
      {% for c in f.standards.cwe %}<span class="tag">{{ c }}</span>{% endfor %}
      {% for i in f.standards.iso_27001_2022 %}<span class="tag">ISO 27001 {{ i }}</span>{% endfor %}
    </div>
    <p><strong>Deskripsi:</strong> {{ f.description }}</p>
    <p><strong>Dampak:</strong> {{ f.business_impact }}</p>
    <p><strong>Bukti Teknis (Teredaksi):</strong> <code>{{ f.evidence.observed }}</code> ({{ f.affected_url }})</p>
    {% if f.status != 'PASS' and f.remediation %}
    <div style="border-top:1px solid #e2e8f0; padding-top:10px; margin-top:10px;">
      <strong>Solusi Remediasi — {{ f.remediation.title }}:</strong>
      <p style="margin:4px 0 8px;">{{ f.remediation.summary }}</p>
      {% for st_key, st in (f.remediation.stacks or {}).items() %}
      <div style="font-size:12px; font-weight:600; color:#334155;">{{ st.label }}</div>
      <pre>{{ st.snippet }}</pre>
      {% endfor %}
    </div>
    {% endif %}
  </div>
  {% endfor %}
</div>
</body>
</html>
"""

_JINJA_ENV = Environment(autoescape=select_autoescape(default=True, default_for_string=True))


def export_json(scan: dict[str, Any]) -> str:
    payload = {
        "schema_version": "1.0.0",
        "generator": f"VulnSc4nn315/{__version__}",
        "scan": scan,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def export_markdown(scan: dict[str, Any]) -> str:
    sev = scan.get("summary", {}).get("severity_counts", {})
    score_txt = (
        f"**{scan['posture_score']}/100 (Grade {scan['posture_grade']})**"
        if scan.get("posture_score") is not None and scan.get("posture_grade") is not None
        else "**N/A (Pemindaian gagal / tanpa halaman)**"
    )
    lines = [
        f"# Laporan Audit Keamanan Web — {scan['canonical_origin']}",
        "",
        f"- **Generator:** VulnSc4nn315 v{__version__} (Safe & Standards-Compliant Local Auditor)",
        f"- **Scan ID:** `{scan['id']}`",
        f"- **Profil:** `{scan['profile']}` · **Status:** `{scan['status']}`",
        f"- **Security Posture Score:** {score_txt}",
        f"- **Permintaan Terkirim:** {scan['requests_sent']} · **Halaman Diinspeksi:** {scan['pages_inspected']}",
        f"- **Metode Otorisasi:** `{scan.get('roe_snapshot', {}).get('authorization_method', '-')}`",
        "",
        "## Ringkasan Tingkat Keparahan",
        "",
        "| Critical | High | Medium | Low | Info | Passed |",
        "| :-: | :-: | :-: | :-: | :-: | :-: |",
        f"| {sev.get('CRITICAL', 0)} | {sev.get('HIGH', 0)} | {sev.get('MEDIUM', 0)} | {sev.get('LOW', 0)} | {sev.get('INFO', 0)} | {scan.get('summary', {}).get('passed_count', 0)} |",
        "",
    ]

    coverage = scan.get("summary", {}).get("module_coverage") or []
    if coverage:
        lines.extend(
            [
                "## Cakupan Pemeriksaan Modul",
                "",
                "| Modul | Status | Temuan | Durasi | Catatan / Error |",
                "| :--- | :---: | :-: | :-: | :--- |",
            ]
        )
        for m in coverage:
            note = m.get("error") or m.get("reason") or "-"
            lines.append(
                f"| `{m.get('module', '-')}` | **{m.get('status', '-')}** | {m.get('findings_count', 0)} | {m.get('duration_ms', 0)} ms | {note} |"
            )
        lines.append("")

    lines.extend(["## Detail Temuan & Panduan Remediasi", ""])

    for idx, f in enumerate(scan.get("findings", []), start=1):
        badge = "PASS" if f["status"] == "PASS" else f["severity"]
        lines.extend(
            [
                f"### {idx}. [{badge}] {f['title']} (`{f['rule_id']}`)",
                f"- **CVSS v3.1:** `{f['cvss']['score']}` (`{f['cvss']['vector']}`) · **Confidence:** `{f['confidence']}`",
                f"- **URL Terdampak:** `{f['affected_url']}`",
                f"- **Standar:** OWASP `{', '.join(f['standards'].get('owasp_top_10', [])) or '-'}` · CWE `{', '.join(f['standards'].get('cwe', [])) or '-'}` · ASVS `{', '.join(f['standards'].get('owasp_asvs', [])) or '-'}`",
                f"- **Deskripsi:** {f['description']}",
                f"- **Dampak Risiko:** {f['business_impact']}",
                f"- **Bukti Teknis:** `{f['evidence']['observed']}`",
                "",
            ]
        )
        rem = f.get("remediation") or {}
        if f["status"] != "PASS" and rem:
            lines.append(f"#### Solusi: {rem.get('title', '')}")
            lines.append(rem.get("summary", ""))
            lines.append("")
            for st in (rem.get("stacks") or {}).values():
                lines.append(f"**{st.get('label', 'Config')}:**")
                lines.append(f"```{st.get('language', '')}")
                lines.append(str(st.get("snippet", "")).rstrip())
                lines.append("```")
                lines.append("")

    return "\n".join(lines)


def export_html(scan: dict[str, Any]) -> str:
    """Render XSS-safe self-contained HTML report (autoescape=True, print-to-PDF ready)."""
    sev = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
        **(scan.get("summary", {}).get("severity_counts", {}) or {}),
    }
    module_coverage = scan.get("summary", {}).get("module_coverage") or []
    tpl = _JINJA_ENV.from_string(_HTML_TEMPLATE)
    return tpl.render(scan=scan, sev=sev, module_coverage=module_coverage, version=__version__)


def export_sarif(scan: dict[str, Any]) -> str:
    """Export OASIS SARIF 2.1.0 compliant JSON for GitHub Code Scanning / VS Code / CI-CD."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }

    for f in scan.get("findings", []):
        if f["status"] == "PASS":
            continue
        rid = f["rule_id"]
        if rid not in rules_map:
            tags = [
                *f["standards"].get("owasp_top_10", []),
                *[f"ASVS-{a}" for a in f["standards"].get("owasp_asvs", [])],
                *f["standards"].get("cwe", []),
                *[f"ISO27001-{i}" for i in f["standards"].get("iso_27001_2022", [])],
            ]
            rem = f.get("remediation") or {}
            help_md = f"## {rem.get('title', f['title'])}\n\n{rem.get('summary', f['description'])}"
            rules_map[rid] = {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {"text": rem.get("summary", f["description"]), "markdown": help_md},
                "properties": {
                    "tags": tags,
                    "security-severity": f"{float(f['cvss']['score']):.1f}",
                },
            }

        results.append(
            {
                "ruleId": rid,
                "level": level_map.get(f["severity"], "warning"),
                "message": {
                    "text": f"{f['title']} — Bukti: {f['evidence']['observed']} (CVSS {f['cvss']['score']})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["affected_url"]},
                        }
                    }
                ],
                "properties": {
                    "severity": f["severity"],
                    "confidence": f["confidence"],
                    "cvssVector": f["cvss"]["vector"],
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnSc4nn315",
                        "semanticVersion": __version__,
                        "informationUri": "http://127.0.0.1:8315",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
                "properties": {
                    "scanStatus": scan.get("status"),
                    "moduleCoverage": scan.get("summary", {}).get("module_coverage", []),
                    "pluginErrors": scan.get("summary", {}).get("plugin_errors", []),
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def compute_scan_diff(base_scan: dict[str, Any], compare_scan: dict[str, Any]) -> dict[str, Any]:
    """Compare two scans to show Fixed, New Regression, and Persisting findings."""
    def _key(f: dict[str, Any]) -> tuple[str, str]:
        return (f["rule_id"], f["affected_url"])

    base_failed = {_key(f): f for f in base_scan.get("findings", []) if f["status"] != "PASS"}
    comp_failed = {_key(f): f for f in compare_scan.get("findings", []) if f["status"] != "PASS"}

    fixed = [f for k, f in base_failed.items() if k not in comp_failed]
    new_issues = [f for k, f in comp_failed.items() if k not in base_failed]
    persisting = [f for k, f in comp_failed.items() if k in base_failed]

    base_score = base_scan.get("posture_score")
    comp_score = compare_scan.get("posture_score")
    score_delta = (
        int(comp_score) - int(base_score)
        if base_score is not None and comp_score is not None
        else None
    )
    return {
        "base_scan_id": base_scan["id"],
        "compare_scan_id": compare_scan["id"],
        "host": compare_scan["host"],
        "score_delta": score_delta,
        "base_grade": base_scan.get("posture_grade"),
        "compare_grade": compare_scan.get("posture_grade"),
        "fixed_count": len(fixed),
        "new_count": len(new_issues),
        "persisting_count": len(persisting),
        "fixed": fixed,
        "new": new_issues,
        "persisting": persisting,
    }


# ---------- Engine #2 (Local SAST/SCA) & Unified Report Exporters (v1.1) ----------

def export_code_markdown(code_scan: dict[str, Any]) -> str:
    sev = code_scan.get("severity_counts", {})
    lines = [
        f"# Laporan Local SAST & SCA — {code_scan['project_name']}",
        "",
        f"- **Generator:** VulnSc4nn315 v{__version__} (Engine #2 Static Analyzer — Zero Execution)",
        f"- **Workspace:** `{code_scan['workspace_path']}`",
        f"- **Code Posture Score:** **{code_scan['posture_score']}/100 (Grade {code_scan['posture_grade']})**",
        f"- **Berkas Dipindai:** {code_scan['files_scanned']} · **Berkas Dilewati:** {code_scan.get('skipped_files_total', 0)} · **Dependensi Terdeteksi:** {code_scan['dependencies_count']}",
        f"- **Temuan:** {sev.get('CRITICAL', 0)} Critical / {sev.get('HIGH', 0)} High / {sev.get('MEDIUM', 0)} Medium / {sev.get('LOW', 0)} Low",
        "",
        "## Detail Temuan Kode, Rahasia, & Dependensi",
        "",
    ]
    for idx, f in enumerate(code_scan.get("findings", []), start=1):
        lines.extend(
            [
                f"### {idx}. [{f['severity']}] {f['title']} (`{f['rule_id']}`)",
                f"- **Lokasi:** `{f['file_path']}:{f['line']}:{f.get('column', 1)}`",
                f"- **CVSS:** `{f['cvss']['score']}` · **CWE:** `{', '.join(f['standards'].get('cwe', []))}`",
                f"- **Deskripsi:** {f['description']}",
                f"- **Cuplikan (Teredaksi):** `{f['code_excerpt']}`",
                "",
            ]
        )
    return "\n".join(lines)


def _build_code_sarif_run(code_scan: dict[str, Any]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}

    for f in code_scan.get("findings", []):
        rid = f["rule_id"]
        if rid not in rules_map:
            rem = f.get("remediation") or {}
            tags = [*f["standards"].get("owasp_top_10", []), *f["standards"].get("cwe", [])]
            rules_map[rid] = {
                "id": rid,
                "name": rid.replace("-", "_"),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {"text": rem.get("summary", f["description"])},
                "properties": {"tags": tags, "security-severity": f"{float(f['cvss']['score']):.1f}"},
            }
        results.append(
            {
                "ruleId": rid,
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']} — {f['description']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {
                                "startLine": max(1, int(f.get("line", 1))),
                                "startColumn": max(1, int(f.get("column", 1))),
                            },
                        }
                    }
                ],
            }
        )

    return {
        "tool": {
            "driver": {
                "name": "VulnSc4nn315-SAST-SCA",
                "semanticVersion": __version__,
                "rules": list(rules_map.values()),
            }
        },
        "results": results,
    }


def export_code_sarif(code_scan: dict[str, Any]) -> str:
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [_build_code_sarif_run(code_scan)],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def export_unified_report(url_scan: dict[str, Any], code_scan: dict[str, Any]) -> dict[str, Any]:
    """Combine Engine #1 (URL Safe Audit) and Engine #2 (Local SAST/SCA) into a Unified Posture Report."""
    url_score = url_scan.get("posture_score")
    code_score = code_scan.get("posture_score")
    if url_score is not None and code_score is not None:
        combined_score: int | None = int(round((int(url_score) + int(code_score)) / 2))
    else:
        combined_score = int(code_score) if code_score is not None else None
    url_sev = url_scan.get("summary", {}).get("severity_counts", {})
    code_sev = code_scan.get("severity_counts", {})
    merged_sev = {k: int(url_sev.get(k, 0)) + int(code_sev.get(k, 0)) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}

    return {
        "schema_version": "1.1.0",
        "report_type": "UNIFIED_DEFENSE_IN_DEPTH",
        "generator": f"VulnSc4nn315/{__version__}",
        "combined_posture_score": combined_score,
        "combined_severity_counts": merged_sev,
        "url_audit": {
            "scan_id": url_scan["id"],
            "canonical_origin": url_scan["canonical_origin"],
            "posture_score": url_scan["posture_score"],
            "posture_grade": url_scan["posture_grade"],
            "findings_count": len([f for f in url_scan.get("findings", []) if f["status"] != "PASS"]),
        },
        "code_audit": {
            "code_scan_id": code_scan["id"],
            "project_name": code_scan["project_name"],
            "workspace_path": code_scan["workspace_path"],
            "posture_score": code_scan["posture_score"],
            "posture_grade": code_scan["posture_grade"],
            "files_scanned": code_scan["files_scanned"],
            "dependencies_count": code_scan["dependencies_count"],
            "findings_count": len(code_scan.get("findings", [])),
        },
    }


def export_unified_sarif(url_scan: dict[str, Any], code_scan: dict[str, Any]) -> str:
    """Combine URL SARIF run and Local SAST/SCA SARIF run into one OASIS SARIF 2.1.0 file."""
    url_sarif = json.loads(export_sarif(url_scan))
    code_run = _build_code_sarif_run(code_scan)
    url_sarif["runs"].append(code_run)
    return json.dumps(url_sarif, indent=2, ensure_ascii=False)
