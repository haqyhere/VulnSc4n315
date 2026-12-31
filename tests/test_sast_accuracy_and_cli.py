"""Tests for SAST Accuracy Corpus (FP/FN), CLI Mode, Custom Ignore File (.vs315ignore), OSV Cache, & Report Coverage."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from vulnsc4nn315.main import cli_main
from vulnsc4nn315.reporting.exporters import export_html, export_markdown, export_sarif
from vulnsc4nn315.sast_engine.runner import run_local_code_audit
from vulnsc4nn315.sca_engine.osv_sync import import_osv_bundle
from vulnsc4nn315.storage.database import LocalDatabase


CORPUS_DIR = Path(__file__).resolve().parent / "sast_corpus"


def test_sast_accuracy_corpus_precision_and_recall():
    """Measure SAST accuracy (TP/FN/FP) against vulnerable and safe multi-language corpus."""
    vuln_res = run_local_code_audit(str(CORPUS_DIR / "vulnerable"))
    safe_res = run_local_code_audit(str(CORPUS_DIR / "safe"))

    # Expected rule pairs (file_path, rule_id) across Python, JS, PHP, Go, and Dockerfile
    expected_vuln_pairs = {
        ("python_vuln.py", "VS315-SAST-001"),
        ("python_vuln.py", "VS315-SAST-002"),
        ("python_vuln.py", "VS315-SAST-003"),
        ("python_vuln.py", "VS315-SAST-006"),
        ("python_vuln.py", "VS315-SAST-007"),
        ("python_vuln.py", "VS315-SAST-008"),
        ("python_vuln.py", "VS315-SAST-009"),
        ("web_vuln.js", "VS315-SAST-001"),
        ("web_vuln.js", "VS315-SAST-002"),
        ("web_vuln.js", "VS315-SAST-003"),
        ("web_vuln.js", "VS315-SAST-006"),
        ("web_vuln.js", "VS315-SAST-009"),
        ("app_vuln.php", "VS315-SAST-001"),
        ("app_vuln.php", "VS315-SAST-002"),
        ("app_vuln.php", "VS315-SAST-003"),
        ("app_vuln.php", "VS315-SAST-006"),
        ("tls_vuln.go", "VS315-SAST-009"),
        ("Dockerfile", "VS315-IAC-001"),
        ("Dockerfile", "VS315-IAC-002"),
        ("Dockerfile", "VS315-IAC-003"),
    }

    detected_vuln_pairs = {(f["file_path"], f["rule_id"]) for f in vuln_res["findings"]}
    tp = len(expected_vuln_pairs & detected_vuln_pairs)
    fn_pairs = expected_vuln_pairs - detected_vuln_pairs
    fp_findings = safe_res["findings"]

    recall = tp / len(expected_vuln_pairs)
    precision = tp / (tp + len(fp_findings)) if (tp + len(fp_findings)) else 1.0

    assert not fn_pairs, f"False negatives in vulnerable corpus: {sorted(fn_pairs)}"
    assert not fp_findings, f"False positives in safe corpus: {[(f['file_path'], f['rule_id'], f['line']) for f in fp_findings]}"
    assert recall == 1.0
    assert precision == 1.0


def test_custom_vs315ignore_is_opt_in_not_auto_loaded(tmp_path: Path):
    """A .vs315ignore file in target repo is NOT loaded automatically; only when user explicitly selects it."""
    repo = tmp_path / "proj"
    repo.mkdir()
    (repo / ".vs315ignore").write_text("ignored_dir/\n*.py\n", encoding="utf-8")
    (repo / "bad.py").write_text('import os\nos.system("id")\n', encoding="utf-8")
    (repo / "ignored_dir").mkdir()
    (repo / "ignored_dir" / "other.js").write_text("el.innerHTML = x;\n", encoding="utf-8")

    # Without explicit ignore_file, target's .vs315ignore is ignored -> both findings detected!
    res_no_opt = run_local_code_audit(str(repo))
    assert res_no_opt["ignore_file_used"] is None
    assert res_no_opt["skipped_ignored_files"] == 0
    assert len(res_no_opt["findings"]) == 2

    # User explicitly selects their own ignore file (even outside repo)
    user_ignore = tmp_path / "my.vs315ignore"
    user_ignore.write_text("ignored_dir/\n", encoding="utf-8")
    res_with_opt = run_local_code_audit(str(repo), ignore_file=str(user_ignore))
    assert res_with_opt["ignore_file_used"] == str(user_ignore.resolve())
    assert res_with_opt["skipped_ignored_dirs"] == 1
    assert any(f["file_path"] == "bad.py" for f in res_with_opt["findings"])
    assert not any(f["file_path"].startswith("ignored_dir/") for f in res_with_opt["findings"])


def test_cli_scan_code_fail_on_and_ignore_file(tmp_path: Path, capsys, monkeypatch):
    """CLI `vulnsc4nn315 scan-code` supports --fail-on, --format, --output, and --ignore-file."""
    monkeypatch.setenv("VULNSC4NN315_DATA_DIR", str(tmp_path / "data"))
    out_sarif = tmp_path / "report.sarif.json"

    # Vulnerable corpus with --fail-on high must exit with code 2
    with pytest.raises(SystemExit) as exc_info:
        cli_main(
            [
                "scan-code",
                str(CORPUS_DIR / "vulnerable"),
                "--fail-on",
                "high",
                "--format",
                "sarif",
                "--output",
                str(out_sarif),
            ]
        )
    assert exc_info.value.code == 2
    assert out_sarif.exists()
    sarif_obj = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["results"]) >= 10

    # Safe corpus with --fail-on low must pass cleanly (no SystemExit)
    cli_main(["scan-code", str(CORPUS_DIR / "safe"), "--fail-on", "low", "--format", "json"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["posture_score"] == 100
    assert data["findings"] == []


def test_cli_scan_url_and_dead_target_exit_code(tmp_path: Path, capsys, monkeypatch):
    """CLI `vulnsc4nn315 scan-url` returns exit code 3 on dead target and exports reports on live target."""
    monkeypatch.setenv("VULNSC4NN315_DATA_DIR", str(tmp_path / "data"))

    # Dead target -> exit code 3 (FAILED)
    with pytest.raises(SystemExit) as exc_dead:
        cli_main(["scan-url", "http://127.0.0.1:1", "--profile", "quick", "--roe-accept"])
    assert exc_dead.value.code == 3
    out_dead = capsys.readouterr().out
    assert "FAILED" in out_dead
    assert "N/A" in out_dead

    # Live local fixture -> runs cleanly and prints coverage
    class OkHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>hello</body></html>")

    srv = HTTPServer(("127.0.0.1", 0), OkHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cli_main(["scan-url", f"http://127.0.0.1:{port}", "--profile", "quick", "--roe-accept", "--format", "summary"])
    finally:
        srv.shutdown()

    out_live = capsys.readouterr().out
    assert "Coverage" in out_live
    assert "HTTP_SECURITY_HEADERS=COMPLETED" in out_live


def test_osv_offline_cache_import_cli_and_sca_matching(tmp_path: Path, capsys, monkeypatch):
    """OSV JSON bundle imported offline into SQLite cache is matched during SCA scans."""
    data_dir = tmp_path / "data"
    monkeypatch.setenv("VULNSC4NN315_DATA_DIR", str(data_dir))

    # Create an OSV schema bundle for a custom package not in the static curated list
    osv_bundle = tmp_path / "osv_bundle.json"
    osv_bundle.write_text(
        json.dumps(
            [
                {
                    "id": "GHSA-xxxx-yyyy-zzzz",
                    "aliases": ["CVE-2025-99999"],
                    "summary": "FastAPI custom advisory for offline OSV cache verification.",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "starlette"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "0.40.0"}],
                                }
                            ],
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )

    # Import via CLI `cve-sync --from-file`
    cli_main(["cve-sync", "--from-file", str(osv_bundle)])
    imp_out = json.loads(capsys.readouterr().out)
    assert imp_out["imported"] == 1
    assert imp_out["stats"]["total_advisories"] == 1

    # Check `--status`
    cli_main(["cve-sync", "--status"])
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["total_advisories"] == 1

    # Scan a project using starlette==0.36.0 -> OSV offline cache detects CVE-2025-99999!
    proj = tmp_path / "osv_proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("starlette==0.36.0\n", encoding="utf-8")

    db = LocalDatabase(data_dir / "vulnsc4nn315.db")
    res = run_local_code_audit(str(proj), cached_advisories=db.list_osv_advisories())
    assert any(f["rule_id"] == "VS315-SCA-CVE-2025-99999" for f in res["findings"])

    # Upgraded version starlette==0.40.0 -> no longer flagged
    (proj / "requirements.txt").write_text("starlette==0.40.0\n", encoding="utf-8")
    res_fixed = run_local_code_audit(str(proj), cached_advisories=db.list_osv_advisories())
    assert not any(f["rule_id"] == "VS315-SCA-CVE-2025-99999" for f in res_fixed["findings"])


def test_exporters_include_module_coverage_and_plugin_errors():
    """HTML, Markdown, and SARIF exporters display module coverage and plugin errors."""
    scan = {
        "id": "scn_cov",
        "canonical_origin": "http://127.0.0.1:8080",
        "host": "127.0.0.1",
        "profile": "standard",
        "status": "PARTIAL",
        "posture_score": 82,
        "posture_grade": "B",
        "requests_sent": 5,
        "pages_inspected": 1,
        "started_at": "2027-01-01T00:00:00+00:00",
        "finished_at": "2027-01-01T00:00:05+00:00",
        "roe_snapshot": {"authorization_method": "LOCAL_LOOPBACK", "scope_lock_host": "127.0.0.1", "pinned_ip": "127.0.0.1"},
        "summary": {
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0},
            "passed_count": 2,
            "module_coverage": [
                {"module": "HTTP_SECURITY_HEADERS", "status": "COMPLETED", "findings_count": 1, "duration_ms": 12, "error": None, "reason": None},
                {"module": "CORS_POLICY", "status": "PARTIAL", "findings_count": 1, "duration_ms": 15000, "error": "Timeout modul setelah 15.0s", "reason": "1 temuan parsial disimpan"},
                {"module": "DNS_EMAIL_SECURITY", "status": "SKIPPED", "findings_count": 0, "duration_ms": 0, "error": None, "reason": "Target lokal"},
            ],
            "plugin_errors": [{"plugin": "CORS_POLICY", "error": "Timeout modul setelah 15.0s", "timed_out": True, "partial_findings_saved": 1}],
        },
        "findings": [],
    }
    html = export_html(scan)
    md = export_markdown(scan)
    sarif = json.loads(export_sarif(scan))

    assert "Cakupan Pemeriksaan Modul" in html
    assert "CORS_POLICY" in html and "Timeout modul setelah 15.0s" in html
    assert "## Cakupan Pemeriksaan Modul" in md
    assert "DNS_EMAIL_SECURITY" in md and "SKIPPED" in md
    assert sarif["runs"][0]["properties"]["scanStatus"] == "PARTIAL"
    assert len(sarif["runs"][0]["properties"]["moduleCoverage"]) == 3
    assert len(sarif["runs"][0]["properties"]["pluginErrors"]) == 1
