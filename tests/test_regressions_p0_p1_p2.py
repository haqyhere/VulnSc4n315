"""Regression tests for P0, P1, and P2 fixes in VulnSc4n315."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from vulnsc4nn315.api.app import create_app
from vulnsc4nn315.compliance.gate import AuthorizationGate
from vulnsc4nn315.config import PolicyConfig, load_policy
from vulnsc4nn315.models import ScanProfile, ScanRequest, TargetTier
from vulnsc4nn315.orchestrator import ScanOrchestrator
from vulnsc4nn315.reporting.exporters import export_html, export_markdown
from vulnsc4nn315.sast_engine.runner import run_local_code_audit
from vulnsc4nn315.storage.database import LocalDatabase
from vulnsc4nn315.transport.safe_http import (
    SSRFBlockedError,
    classify_ip,
    resolve_and_pin_target_async,
)

import pytest
from fastapi.testclient import TestClient


def test_p0_dead_target_fails_without_grade(tmp_path: Path):
    """P0-1: Unreachable target (0 pages fetched) must end as FAILED with no score/grade."""
    policy = PolicyConfig(data_dir=tmp_path, request_timeout_seconds=1.0)
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)
    orch = ScanOrchestrator(policy, db, gate)

    scan = asyncio.run(
        orch.run_scan_sync(
            ScanRequest(url="http://127.0.0.1:1", profile=ScanProfile.QUICK, roe_accepted=True)
        )
    )
    assert scan["status"] == "FAILED"
    assert scan["pages_inspected"] == 0
    assert scan["posture_score"] is None
    assert scan["posture_grade"] is None
    assert scan["halt_reason"]
    # Exporters must render gracefully without crashing when score/grade are None
    html = export_html(scan)
    md = export_markdown(scan)
    assert "N/A" in html
    assert "N/A" in md


def test_p0_gitignore_does_not_hide_findings_by_default(tmp_path: Path):
    """P0-2: Target repo .gitignore (e.g. '*.py') must NOT hide vulnerable files by default."""
    repo = tmp_path / "hidden_repo"
    repo.mkdir()
    (repo / ".gitignore").write_text("*.py\n", encoding="utf-8")
    (repo / "vuln.py").write_text(
        'import os\ndef run(x):\n    os.system(f"echo {x}")\n',
        encoding="utf-8",
    )

    # Default scan ignores target .gitignore and finds the vulnerability
    res_default = run_local_code_audit(str(repo))
    assert res_default["files_scanned"] >= 2
    assert res_default["respect_gitignore"] is False
    assert res_default["skipped_ignored_files"] == 0
    assert any(f["rule_id"] == "VS315-SAST-003" for f in res_default["findings"])
    assert res_default["posture_grade"] != "A+"

    # Opt-in respect_gitignore=True skips *.py and reports exact skipped count
    res_opt = run_local_code_audit(str(repo), respect_gitignore=True)
    assert res_opt["respect_gitignore"] is True
    assert res_opt["skipped_ignored_files"] == 1
    assert res_opt["skipped_files_total"] >= 1
    assert not any(f["file_path"] == "vuln.py" for f in res_opt["findings"])


def test_p0_sast_code_excerpt_redacts_cli_passwords_and_literals(tmp_path: Path):
    """P0-3: Secrets embedded in os.system / mysql -p... must never appear raw in SAST code_excerpt."""
    repo = tmp_path / "cli_secret_repo"
    repo.mkdir()
    (repo / "db_ops.py").write_text(
        "\n".join(
            [
                "import os, subprocess",
                'os.system("mysql -u root -pMyUltraSecretMysqlPass99 -e \'SHOW DATABASES\'")',
                'subprocess.run("curl -u admin:CurlSuperSecret42 https://internal.example", shell=True)',
                "os.system(f'PGPASSWORD=PgSecretValue777 psql -U app')",
            ]
        ),
        encoding="utf-8",
    )

    res = run_local_code_audit(str(repo))
    assert any(f["rule_id"] == "VS315-SAST-003" for f in res["findings"])

    serialized = json.dumps(res)
    for raw_secret in ("MyUltraSecretMysqlPass99", "CurlSuperSecret42", "PgSecretValue777"):
        assert raw_secret not in serialized
    for finding in res["findings"]:
        assert "MyUltraSecretMysqlPass99" not in finding["code_excerpt"]
        assert "CurlSuperSecret42" not in finding["code_excerpt"]
        assert "PgSecretValue777" not in finding["code_excerpt"]


def test_p1_anti_ssrf_nat64_6to4_and_non_global():
    """P1-1: NAT64, 6to4, Teredo, 192.0.0.192, 198.18.0.1, and other non-global IPs must be blocked."""
    blocked_ips = (
        "64:ff9b::a9fe:a9fe",      # NAT64 -> 169.254.169.254
        "64:ff9b:1::a9fe:a9fe",    # NAT64 local-use
        "2002:a9fe:a9fe::",        # 6to4 -> 169.254.169.254
        "192.0.0.192",             # IETF Protocol / Oracle Cloud metadata
        "198.18.0.1",              # Benchmarking RFC 2544
        "198.51.100.1",            # TEST-NET-2 documentation (non-global)
        "2001:db8::1",             # IPv6 documentation (non-global)
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
    )
    for ip in blocked_ips:
        with pytest.raises(SSRFBlockedError, match="SSRF|terlarang|global"):
            classify_ip(ip)

    # NAT64 / 6to4 wrapping RFC1918 LAN must classify as TIER2_PRIVATE_LAN (never TIER3_PUBLIC)
    assert classify_ip("64:ff9b::c0a8:101") == TargetTier.TIER2_PRIVATE_LAN
    assert classify_ip("2002:c0a8:101::") == TargetTier.TIER2_PRIVATE_LAN
    # Normal loopback, LAN, and public global remain intact
    assert classify_ip("127.0.0.1") == TargetTier.TIER1_LOCAL
    assert classify_ip("::1") == TargetTier.TIER1_LOCAL
    assert classify_ip("192.168.1.1") == TargetTier.TIER2_PRIVATE_LAN
    assert classify_ip("93.184.216.34") == TargetTier.TIER3_PUBLIC


def test_p1_vdp_check_post_csrf_and_lan_rules_plus_verify(tmp_path: Path):
    """P1-2: vdp-check must require POST+CSRF and enforce allow_internal_lan; verify flow must too."""
    policy = PolicyConfig(data_dir=tmp_path, allow_internal_lan=False)
    app = create_app(policy)
    client = TestClient(app)

    # Old GET method must no longer work (405 Method Not Allowed)
    r_get = client.get("/api/v1/targets/vdp-check?url=http://192.168.1.1")
    assert r_get.status_code == 405

    # POST without CSRF token -> 403
    r_no_csrf = client.post("/api/v1/targets/vdp-check", json={"url": "http://192.168.1.1"})
    assert r_no_csrf.status_code == 403

    csrf = client.get("/api/v1/session").json()["csrf_token"]

    # POST with CSRF to LAN target while allow_internal_lan=False -> 403
    r_lan = client.post(
        "/api/v1/targets/vdp-check",
        json={"url": "http://192.168.1.1"},
        headers={"X-VS315-CSRF": csrf},
    )
    assert r_lan.status_code == 403

    # Verify init to LAN target while allow_internal_lan=False -> 403
    r_ver_init = client.post(
        "/api/v1/targets/verify/init",
        json={"url": "http://192.168.1.1"},
        headers={"X-VS315-CSRF": csrf},
    )
    assert r_ver_init.status_code == 403

    # Verify check against a pre-existing LAN verification record while allow_internal_lan=False -> 403
    db = app.state.db
    tgt = db.upsert_target("http://192.168.1.1", "192.168.1.1", TargetTier.TIER2_PRIVATE_LAN)
    ver = db.create_verification(tgt["id"], "vs315-dummy-token")
    r_ver_chk = client.post(
        "/api/v1/targets/verify/check",
        json={"verification_id": ver["id"], "method": "WELL_KNOWN"},
        headers={"X-VS315-CSRF": csrf},
    )
    assert r_ver_chk.status_code == 403


def test_p1_docker_container_bind_env_and_dockerfile(monkeypatch):
    """P1-3: Container env allows 0.0.0.0 bind while default host remains strictly 127.0.0.1."""
    monkeypatch.delenv("VULNSC4NN315_CONTAINER_BIND_ALL", raising=False)
    default_cfg = load_policy()
    assert default_cfg.host == "127.0.0.1"

    monkeypatch.setenv("VULNSC4NN315_CONTAINER_BIND_ALL", "1")
    container_cfg = load_policy()
    assert container_cfg.host == "0.0.0.0"

    dockerfile_text = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert "VULNSC4NN315_CONTAINER_BIND_ALL=1" in dockerfile_text


def test_p2_ipv6_host_header_allowed_and_spoofed_rejected(tmp_path: Path):
    """P2-3: Host: [::1]:8315 and [::1] must be accepted via urlsplit; spoofed hosts rejected."""
    app = create_app(PolicyConfig(data_dir=tmp_path))
    client = TestClient(app)

    for good_host in ("127.0.0.1:8315", "localhost:8315", "[::1]:8315", "[::1]"):
        r = client.get("/api/v1/health", headers={"Host": good_host})
        assert r.status_code == 200, f"Expected 200 for Host={good_host}, got {r.status_code}"

    for bad_host in ("attacker.example:8315", "[::1]@evil.example", "[::1]:notaport", "evil.local"):
        r = client.get("/api/v1/health", headers={"Host": bad_host})
        assert r.status_code == 403, f"Expected 403 for Host={bad_host}, got {r.status_code}"


def test_p2_plugin_timeout_preserves_partial_findings_and_records_errors(tmp_path: Path, monkeypatch):
    """P2-1 & P2-2 & P2-5: Plugin timeout saves partial findings, records errors/coverage, marks PARTIAL, cleans _active."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from vulnsc4nn315.models import (
        AuditDomain,
        CVSSInfo,
        Confidence,
        FindingEvidence,
        RawFinding,
        Severity,
        StandardsMapping,
    )
    import vulnsc4nn315.orchestrator as orch_mod

    class SimpleHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")

    server = HTTPServer(("127.0.0.1", 0), SimpleHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    async def slow_cors_with_partial(artifacts, transport, sink=None):
        f = RawFinding(
            rule_id="VS315-COR-001",
            domain=AuditDomain.CORS_POLICY,
            title="Partial CORS finding before timeout",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            cvss=CVSSInfo(score=7.5, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            standards=StandardsMapping(cwe=["CWE-942"]),
            description="Synthetic partial finding.",
            business_impact="Test impact.",
            evidence=FindingEvidence(url=artifacts.target.canonical_url, observed="partial"),
            remediation_id="REM-COR-POLICY",
            affected_url=artifacts.target.canonical_url,
        )
        if sink is not None:
            sink.append(f)
        await asyncio.sleep(5.0)
        return [f]

    async def crashing_headers(artifacts):
        raise RuntimeError("simulated headers plugin crash")

    monkeypatch.setattr(orch_mod, "run_cors_audit", slow_cors_with_partial)
    monkeypatch.setattr(orch_mod, "run_headers_csp_audit", crashing_headers)

    policy = PolicyConfig(data_dir=tmp_path)
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)
    orch = ScanOrchestrator(policy, db, gate, plugin_timeout_seconds=0.25)

    try:
        scan = asyncio.run(
            orch.run_scan_sync(
                ScanRequest(url=f"http://127.0.0.1:{port}", profile=ScanProfile.QUICK, roe_accepted=True)
            )
        )
    finally:
        server.shutdown()

    # Partial status because plugins timed out / failed
    assert scan["status"] == "PARTIAL"
    # Partial finding appended to sink before timeout MUST be preserved!
    assert any(f["rule_id"] == "VS315-COR-001" for f in scan["findings"])
    # Errors must be persisted in summary["plugin_errors"]
    errs = {e["plugin"]: e for e in scan["summary"]["plugin_errors"]}
    assert "CORS_POLICY" in errs and errs["CORS_POLICY"]["timed_out"] is True
    assert errs["CORS_POLICY"]["partial_findings_saved"] == 1
    assert "HTTP_SECURITY_HEADERS" in errs and "simulated headers plugin crash" in errs["HTTP_SECURITY_HEADERS"]["error"]
    # Coverage must report all 9 domains
    cov = {m["module"]: m for m in scan["summary"]["module_coverage"]}
    assert cov["CORS_POLICY"]["status"] == "PARTIAL"
    assert cov["HTTP_SECURITY_HEADERS"]["status"] == "FAILED"
    assert cov["DNS_EMAIL_SECURITY"]["status"] == "SKIPPED"
    assert cov["COOKIE_SESSION"]["status"] == "COMPLETED"
    # _active and _tasks must be cleaned up after completion
    assert scan["id"] not in orch._active
    assert scan["id"] not in orch._tasks


def test_p2_async_start_scan_tracks_task_and_cleans_active(tmp_path: Path):
    """P2-4 & P2-5: start_scan keeps task ref while running and removes _active/_tasks once done."""
    async def _run():
        target = await resolve_and_pin_target_async("http://127.0.0.1:1")
        assert target.pinned_ip == "127.0.0.1"

        policy = PolicyConfig(data_dir=tmp_path, request_timeout_seconds=1.0)
        db = LocalDatabase(policy.db_path)
        gate = AuthorizationGate(policy, db)
        orch = ScanOrchestrator(policy, db, gate)

        started = await orch.start_scan(
            ScanRequest(url="http://127.0.0.1:1", profile=ScanProfile.QUICK, roe_accepted=True)
        )
        sid = started["scan_id"]
        task = orch._tasks.get(sid)
        assert task is not None
        await task
        # Allow done callback to fire
        await asyncio.sleep(0)
        assert sid not in orch._active
        assert sid not in orch._tasks

    asyncio.run(_run())


