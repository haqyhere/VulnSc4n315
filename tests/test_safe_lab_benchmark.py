"""Safe Lab Benchmark Suite: Hardened App vs Misconfigured App vs Hostile Target Simulator."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from vulnsc4nn315.compliance.gate import AuthorizationGate
from vulnsc4nn315.config import PolicyConfig
from vulnsc4nn315.models import ScanMode, ScanProfile, ScanRequest
from vulnsc4nn315.orchestrator import ScanOrchestrator
from vulnsc4nn315.reporting.exporters import (
    compute_scan_diff,
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)
from vulnsc4nn315.storage.database import LocalDatabase


def _start_fixture_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[HTTPServer, str]:
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, f"http://127.0.0.1:{port}"


# ---------- Fixture A: Hardened Reference App ----------
class HardenedHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_common_headers(self):
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
        )
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.end_headers()

    def do_HEAD(self):
        self.send_response(200)
        self._send_common_headers()
        self.end_headers()

    def do_GET(self):
        if self.path == "/.well-known/security.txt":
            body = b"Contact: mailto:sec@example.test\nExpires: 2029-01-01T00:00:00.000Z\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/":
            body = (
                b'<!doctype html><html><head><title>Hardened App</title></head><body>'
                b'<a href="https://example.org" target="_blank" rel="noopener noreferrer">Ext</a>'
                b'<script src="https://cdn.example.org/app.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._send_common_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Not Found")


# ---------- Fixture B: Misconfigured Reference App ----------
class MisconfiguredHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, PUT, DELETE, TRACE")
        self.end_headers()

    def do_HEAD(self):
        self.send_response(302)
        xfh = self.headers.get("X-Forwarded-Host")
        if xfh:
            self.send_header("Location", f"https://{xfh}/login")
        else:
            self.send_header("Location", "/login")
        self.end_headers()

    def do_GET(self):
        if self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
            return
        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"DB_PASS=TOP_SECRET_VALUE_12345\nAPI_KEY=LIVE_SECRET_9999\n")
            return
        if self.path == "/openapi.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi": "3.1.0", "info": {"title": "Internal API"}}')
            return
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "Apache/2.4.49 (Unix)")
            self.send_header("X-Powered-By", "PHP/7.4.3")
            self.send_header("Set-Cookie", "sessionid=SUPER_SECRET_TOKEN_999; Path=/")
            self.send_header("Cache-Control", "public, max-age=3600")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            body = (
                b'<html><head><title>Vuln App</title>'
                b'<script src="https://cdn.thirdparty.invalid/jquery-3.4.1.min.js"></script>'
                b'</head><body>'
                b'<form action="http://127.0.0.1/login" method="post"><input type="password" name="pw"></form>'
                b'<a href="https://external.invalid" target="_blank">External</a>'
                b"</body></html>"
            )
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Traceback (most recent call last):\n  File 'app.py', line 42")


# ---------- Fixture C: Hostile Target Simulator (XSS payload + HTTP 429 Circuit Breaker) ----------
class HostileRateLimitHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        self.send_response(429)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", '<script>alert("xss-hdr")</script>')
        self.end_headers()
        self.wfile.write(b"Too Many Requests")


def test_safe_lab_benchmark_hardened_vs_misconfigured(tmp_path: Path):
    policy = PolicyConfig(data_dir=tmp_path)
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)
    orch = ScanOrchestrator(policy, db, gate)

    srv_a, url_a = _start_fixture_server(HardenedHandler)
    srv_b, url_b = _start_fixture_server(MisconfiguredHandler)
    try:
        scan_a = asyncio.run(
            orch.run_scan_sync(ScanRequest(url=url_a, profile=ScanProfile.STANDARD, roe_accepted=True))
        )
        scan_b = asyncio.run(
            orch.run_scan_sync(ScanRequest(url=url_b, profile=ScanProfile.STANDARD, roe_accepted=True))
        )
    finally:
        srv_a.shutdown()
        srv_b.shutdown()

    # 1. Hardened App Assertions (0 Critical/High/Medium, Grade A or A+)
    sev_a = scan_a["summary"]["severity_counts"]
    assert sev_a["CRITICAL"] == 0
    assert sev_a["HIGH"] == 0
    assert sev_a["MEDIUM"] == 0
    assert scan_a["posture_grade"] in {"A+", "A"}
    assert scan_a["posture_score"] >= 90

    # 2. Misconfigured App Assertions (Detects all key issues across domains)
    rules_b = {f["rule_id"] for f in scan_b["findings"] if f["status"] == "FAIL"}
    expected_rules = {
        "VS315-HDR-001",  # Missing CSP
        "VS315-HDR-004",  # Missing Clickjacking protection
        "VS315-HDR-009",  # Server/X-Powered-By version disclosure
        "VS315-CKI-002",  # Cookie missing HttpOnly
        "VS315-CKI-003",  # Cookie missing SameSite
        "VS315-COR-001",  # CORS reflected origin + credentials
        "VS315-HTM-001",  # Insecure password form over HTTP
        "VS315-HTM-003",  # Missing SRI on external script
        "VS315-CVE-001",  # Apache 2.4.49 CISA KEV
        "VS315-CVE-003",  # jQuery 3.4.1 EOL/XSS
        "VS315-HYG-001",  # Exposed /.git/HEAD
        "VS315-HYG-002",  # Exposed /.env
        "VS315-HYG-005",  # Exposed /openapi.json
        "VS315-HYG-007",  # Risky OPTIONS Allow methods
        "VS315-HYG-008",  # Verbose 404 traceback
        "VS315-HYG-009",  # X-Forwarded-Host reflection
        "VS315-HYG-011",  # Cache-Control: public with Set-Cookie
    }
    missing = expected_rules - rules_b
    assert not missing, f"Aturan tidak terdeteksi: {missing}"
    assert scan_b["posture_score"] < 40
    assert scan_b["posture_grade"] in {"D", "F"}

    # 3. ZERO SECRET EXTRACTION & PII REDACTION CHECK across ALL export formats!
    out_json = export_json(scan_b)
    out_md = export_markdown(scan_b)
    out_html = export_html(scan_b)
    out_sarif = export_sarif(scan_b)

    for secret in ("SUPER_SECRET_TOKEN_999", "TOP_SECRET_VALUE_12345", "LIVE_SECRET_9999"):
        assert secret not in out_json
        assert secret not in out_md
        assert secret not in out_html
        assert secret not in out_sarif

    # 4. SARIF 2.1.0 Structural Validation
    sarif_obj = json.loads(out_sarif)
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["tool"]["driver"]["rules"]) >= 12
    assert len(sarif_obj["runs"][0]["results"]) >= 12

    # 5. Scan Diff Verification (Misconfigured -> Hardened shows improvement)
    diff = compute_scan_diff(scan_b, scan_a)
    assert diff["score_delta"] > 50
    assert diff["fixed_count"] >= 12

    # 6. Audit Log Chain Integrity
    assert db.verify_audit_chain()["valid"] is True


def test_hostile_target_circuit_breaker_and_xss_escaping(tmp_path: Path):
    policy = PolicyConfig(data_dir=tmp_path)
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)
    orch = ScanOrchestrator(policy, db, gate)

    srv_c, url_c = _start_fixture_server(HostileRateLimitHandler)
    try:
        scan_c = asyncio.run(
            orch.run_scan_sync(ScanRequest(url=url_c, profile=ScanProfile.STANDARD, roe_accepted=True))
        )
    finally:
        srv_c.shutdown()

    # Circuit breaker must halt cleanly on 2x HTTP 429
    assert scan_c["status"] == "HALTED_SAFELY"
    assert "429" in (scan_c["halt_reason"] or "")

    # Exported HTML must escape any hostile <script> tag from target headers
    html_report = export_html(scan_c)
    assert '<script>alert("xss-hdr")</script>' not in html_report


def test_bug_bounty_vdp_mode_hard_locks_active_hygiene_off(tmp_path: Path):
    """Verify Bug Bounty / VDP mode strictly disables Domain 9 active probing (/.git, /.env, etc.)."""
    policy = PolicyConfig(data_dir=tmp_path)
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)
    orch = ScanOrchestrator(policy, db, gate)

    srv_b, url_b = _start_fixture_server(MisconfiguredHandler)
    try:
        scan_vdp = asyncio.run(
            orch.run_scan_sync(
                ScanRequest(
                    url=url_b,
                    profile=ScanProfile.STANDARD,
                    scan_mode=ScanMode.BUG_BOUNTY_VDP,
                    roe_accepted=True,
                    vdp_program_url="https://hackerone.com/demo-vdp",
                    vdp_in_scope_attested=True,
                )
            )
        )
    finally:
        srv_b.shutdown()

    rules_vdp = {f["rule_id"] for f in scan_vdp["findings"] if f["status"] == "FAIL"}
    # Passive rules STILL work thoroughly
    assert "VS315-HDR-001" in rules_vdp
    assert "VS315-CKI-002" in rules_vdp
    assert "VS315-HTM-003" in rules_vdp
    assert "VS315-CVE-001" in rules_vdp
    # Domain 9 active path/header probes MUST NOT run in Bug Bounty Passive-Only mode!
    assert "VS315-HYG-001" not in rules_vdp  # /.git/HEAD not probed
    assert "VS315-HYG-002" not in rules_vdp  # /.env not probed
    assert "VS315-HYG-005" not in rules_vdp  # /openapi.json not probed
    assert "VS315-HYG-009" not in rules_vdp  # X-Forwarded-Host not probed
    assert scan_vdp["roe_snapshot"]["passive_only_lock"] is True
