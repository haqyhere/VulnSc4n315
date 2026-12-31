"""Security, Anti-SSRF, Compliance Gate, Redaction, Audit Hash Chain, and API Hardening Tests."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vulnsc4nn315.api.app import create_app
from vulnsc4nn315.compliance.gate import AuthorizationGate, AuthorizationRequiredError
from vulnsc4nn315.config import PolicyConfig
from vulnsc4nn315.models import ScanMode, TargetTier
from vulnsc4nn315.scoring.redactor import redact_headers, redact_set_cookie, redact_text
from vulnsc4nn315.storage.database import LocalDatabase
from vulnsc4nn315.transport.safe_http import (
    SSRFBlockedError,
    SafeHTTPTransport,
    SafetyViolationError,
    classify_ip,
    resolve_and_pin_target,
)


def test_anti_ssrf_and_scheme_blocks():
    # Forbidden URL schemes
    for bad in ("file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO", "ftp://example.com", "javascript:alert(1)"):
        with pytest.raises(SafetyViolationError):
            resolve_and_pin_target(bad)

    # Embedded credentials in URL blocked
    with pytest.raises(SafetyViolationError):
        resolve_and_pin_target("http://admin:secret@127.0.0.1:8080/")

    # Hard-blocked cloud metadata & link-local IPs
    for ip in ("169.254.169.254", "::ffff:169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1", "fe80::1", "fd00:ec2::254"):
        with pytest.raises(SSRFBlockedError):
            classify_ip(ip)

    assert classify_ip("127.0.0.1") == TargetTier.TIER1_LOCAL
    assert classify_ip("192.168.1.10") == TargetTier.TIER2_PRIVATE_LAN
    assert classify_ip("93.184.216.34") == TargetTier.TIER3_PUBLIC


def test_read_only_http_method_enforcement():
    policy = PolicyConfig()
    transport = SafeHTTPTransport(policy, allowed_host="127.0.0.1", allowed_tier=TargetTier.TIER1_LOCAL)
    for forbidden_method in ("POST", "PUT", "DELETE", "PATCH", "TRACE"):
        with pytest.raises(SafetyViolationError):
            asyncio.run(transport.request(forbidden_method, "http://127.0.0.1:9/"))


def test_pii_and_secret_redaction():
    raw_cookie = "sessionid=SUPER_SECRET_COOKIE_VALUE_XYZ; Path=/; HttpOnly; SameSite=Lax"
    masked = redact_set_cookie(raw_cookie)
    assert "SUPER_SECRET_COOKIE_VALUE_XYZ" not in masked
    assert "sessionid=[REDACTED_LEN_29]" in masked
    assert "HttpOnly" in masked
    assert "SameSite=Lax" in masked

    hdrs = redact_headers([
        ("Set-Cookie", raw_cookie),
        ("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart12345"),
        ("X-Custom", "aws=AKIAIOSFODNN7EXAMPLE"),
    ])
    assert "SUPER_SECRET_COOKIE_VALUE_XYZ" not in str(hdrs)
    assert "eyJhbGciOiJIUzI1NiJ9" not in str(hdrs)
    assert "AKIAIOSFODNN7EXAMPLE" not in str(hdrs)

    txt = redact_text("postgres://admin:MySuperPass123@db.internal:5432/prod")
    assert "MySuperPass123" not in txt
    assert "[REDACTED_PASSWORD]" in txt


def test_authorization_gate_3_tiers(tmp_path: Path):
    policy = PolicyConfig(data_dir=tmp_path, allow_internal_lan=False)
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)

    # RoE not accepted -> rejected
    with pytest.raises(PermissionError):
        gate.authorize_scan("http://127.0.0.1:8080", roe_accepted=False)

    # Tier 1 loopback with RoE -> allowed
    target, _, roe = gate.authorize_scan("http://127.0.0.1:8080", roe_accepted=True)
    assert target.tier == TargetTier.TIER1_LOCAL
    assert roe["authorization_method"] == "LOCAL_LOOPBACK"

    # Tier 2 private LAN when allow_internal_lan=False -> rejected
    with pytest.raises(AuthorizationRequiredError):
        gate.authorize_scan("http://192.168.1.50/", roe_accepted=True)

    # Tier 3 public IP unverified -> rejected in owned_verified mode
    with pytest.raises(AuthorizationRequiredError):
        gate.authorize_scan("https://93.184.216.34/", roe_accepted=True)

    # Tier 3 public IP in Bug Bounty / VDP mode without program URL or scope attestation -> rejected
    with pytest.raises(PermissionError):
        gate.authorize_scan(
            "https://93.184.216.34/",
            roe_accepted=True,
            scan_mode=ScanMode.BUG_BOUNTY_VDP,
            vdp_program_url="",
            vdp_in_scope_attested=True,
        )
    with pytest.raises(PermissionError):
        gate.authorize_scan(
            "https://93.184.216.34/",
            roe_accepted=True,
            scan_mode=ScanMode.BUG_BOUNTY_VDP,
            vdp_program_url="https://hackerone.com/example-program",
            vdp_in_scope_attested=False,
        )

    # Tier 3 public IP in Bug Bounty / VDP mode with valid program URL + attestation -> allowed with STRICT passive lock!
    t_vdp, _, roe_vdp = gate.authorize_scan(
        "https://93.184.216.34/",
        roe_accepted=True,
        scan_mode=ScanMode.BUG_BOUNTY_VDP,
        vdp_program_url="https://hackerone.com/example-program",
        vdp_in_scope_attested=True,
    )
    assert t_vdp.tier == TargetTier.TIER3_PUBLIC
    assert roe_vdp["authorization_method"] == "BUG_BOUNTY_VDP_PASSIVE"
    assert roe_vdp["passive_only_lock"] is True
    assert roe_vdp["vdp_program_url"] == "https://hackerone.com/example-program"


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path):
    db = LocalDatabase(tmp_path / "audit.db")
    db.append_audit_log("SCAN_STARTED", "127.0.0.1", details={"scan_id": "scn_1"})
    db.append_audit_log("SCAN_COMPLETED", "127.0.0.1", details={"scan_id": "scn_1", "score": 95})

    res = db.verify_audit_chain()
    assert res["valid"] is True
    assert res["total_entries"] == 2

    # Simulate tampering directly in SQLite
    conn = sqlite3.connect(str(tmp_path / "audit.db"))
    conn.execute("UPDATE audit_logs SET target_host = 'evil.example' WHERE id = 1")
    conn.commit()
    conn.close()

    res_tampered = db.verify_audit_chain()
    assert res_tampered["valid"] is False
    assert res_tampered["broken_at_id"] == 1


def test_api_host_guard_csrf_and_csp(tmp_path: Path):
    policy = PolicyConfig(data_dir=tmp_path)
    app = create_app(policy)
    client = TestClient(app)

    # Verify full Local Web UI and static assets are served properly
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "URL Security Audit" in r_idx.text
    assert "Bug Bounty / VDP Mode" in r_idx.text
    assert "Finding &amp; Fix Studio" in r_idx.text
    assert "skip-link" in r_idx.text
    assert "style=" not in r_idx.text  # Strict CSP style-src 'self' (zero inline styles)

    r_css = client.get("/static/styles.css")
    assert r_css.status_code == 200
    assert '[data-theme="light"]' in r_css.text

    r_js = client.get("/static/app.js")
    assert r_js.status_code == 200
    assert ".innerHTML" not in r_js.text
    assert ".outerHTML" not in r_js.text
    assert "insertAdjacentHTML" not in r_js.text

    # Health check returns strict CSP & security headers
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"

    # DNS Rebinding Host Header Guard rejects non-localhost Host
    r_bad_host = client.get("/api/v1/health", headers={"Host": "attacker.example.com"})
    assert r_bad_host.status_code == 403

    # POST without CSRF token -> 403
    r_no_csrf = client.post("/api/v1/scans", json={"url": "http://127.0.0.1:9", "roe_accepted": True})
    assert r_no_csrf.status_code == 403

    # Fetch session CSRF token -> POST reaches validation (returns 400 because roe_accepted=False)
    csrf = client.get("/api/v1/session").json()["csrf_token"]
    r_with_csrf = client.post(
        "/api/v1/scans",
        json={"url": "http://127.0.0.1:9", "roe_accepted": False},
        headers={"X-VS315-CSRF": csrf},
    )
    assert r_with_csrf.status_code == 400
