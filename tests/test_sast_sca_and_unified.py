"""Tests for Engine #2: Local SAST, Secret Hygiene, Lockfile SCA, CycloneDX SBOM, Path Jail, & Unified Report."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vulnsc4nn315.api.app import create_app
from vulnsc4nn315.config import PolicyConfig
from vulnsc4nn315.reporting.exporters import export_code_sarif, export_unified_sarif
from vulnsc4nn315.sast_engine.runner import run_local_code_audit
from vulnsc4nn315.sast_engine.workspace_jail import WorkspaceJailError, walk_workspace_safely
from vulnsc4nn315.sca_engine.sca_scanner import export_cyclonedx_sbom


def _create_sample_vulnerable_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)

    # 1. Python file with AST-detectable flaws (NEVER executed!)
    (repo / "app.py").write_text(
        "\n".join(
            [
                "import hashlib, os, pickle, subprocess, yaml, jwt, requests",
                "DEBUG = True",
                "def handler(cursor, user_input, token):",
                '    cursor.execute(f"SELECT * FROM users WHERE id = {user_input}")',
                "    subprocess.run(user_input, shell=True)",
                "    pickle.loads(user_input)",
                "    yaml.load(user_input)",
                "    hashlib.md5(b'pw')",
                '    jwt.decode(token, options={"verify_signature": False})',
                '    requests.get("https://example.test", verify=False)',
            ]
        ),
        encoding="utf-8",
    )

    # 2. JS file with XSS, SQLi template literal, eval, and hardcoded secret
    (repo / "client.js").write_text(
        "\n".join(
            [
                'const key = "ghp_9K2mPqR7vX4nL8wZ3jT6cB5hF1yD0sA9uE7r";',
                'const dbUrl = "postgres://admin:UltraSecretPass987@db.local:5432/app";',
                "function render(el, html) { el.innerHTML = html; }",
                "function runSql(db, id) { return db.query(`SELECT * FROM orders WHERE id = ${id}`); }",
                "function badEval(s) { return eval(s); }",
            ]
        ),
        encoding="utf-8",
    )

    # 3. Vulnerable manifests (npm & pypi)
    (repo / "package.json").write_text(
        json.dumps({"name": "demo", "dependencies": {"lodash": "4.17.19", "minimist": "1.2.5"}}),
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("PyYAML==5.3.1\nFlask==2.2.0\n", encoding="utf-8")

    # 4. Insecure Dockerfile
    (repo / "Dockerfile").write_text("FROM python:latest\nCOPY .env /app/.env\nCMD ['python3', 'app.py']\n", encoding="utf-8")

    # 5. Symlink escape attempt pointing outside workspace jail (/etc/passwd)
    if Path("/etc/passwd").exists():
        os.symlink("/etc/passwd", repo / "escape_link.txt")


def test_workspace_jail_blocks_symlink_escape_and_system_dirs(tmp_path: Path):
    repo = tmp_path / "jail_repo"
    _create_sample_vulnerable_repo(repo)

    walk = walk_workspace_safely(str(repo))
    rel_paths = {f.rel_path for f in walk.files}
    assert "app.py" in rel_paths
    assert "escape_link.txt" not in rel_paths
    assert "escape_link.txt" in walk.skipped_symlinks

    # System root refused
    with pytest.raises(WorkspaceJailError):
        walk_workspace_safely("/")


def test_local_sast_secret_sca_iac_and_zero_secret_leak(tmp_path: Path):
    repo = tmp_path / "vuln_repo"
    _create_sample_vulnerable_repo(repo)

    result = run_local_code_audit(str(repo))
    rule_ids = {f["rule_id"] for f in result["findings"]}

    # Python AST + Multi-Lang SAST + Secrets + SCA + IaC all detected
    assert "VS315-SAST-001" in rule_ids  # SQLi
    assert "VS315-SAST-002" in rule_ids  # XSS innerHTML
    assert "VS315-SAST-003" in rule_ids  # Command Injection shell=True
    assert "VS315-SAST-006" in rule_ids  # pickle / yaml / eval
    assert "VS315-SAST-007" in rule_ids  # md5
    assert "VS315-SAST-008" in rule_ids  # JWT verify_signature=False
    assert "VS315-SAST-009" in rule_ids  # DEBUG=True / verify=False
    assert "VS315-SEC-002" in rule_ids   # GitHub PAT
    assert "VS315-SEC-003" in rule_ids   # DB URI password
    assert "VS315-IAC-001" in rule_ids   # FROM :latest
    assert "VS315-IAC-002" in rule_ids   # COPY .env
    assert "VS315-IAC-003" in rule_ids   # Missing non-root USER
    assert any(r.startswith("VS315-SCA-CVE-") for r in rule_ids)

    # STRICT PRIVACY ASSERTION: Raw secrets NEVER stored in output or SARIF!
    serialized = json.dumps(result)
    sarif_str = export_code_sarif(result)
    for raw_secret in ("ghp_9K2mPqR7vX4nL8wZ3jT6cB5hF1yD0sA9uE7r", "UltraSecretPass987"):
        assert raw_secret not in serialized
        assert raw_secret not in sarif_str

    # SARIF 2.1.0 includes accurate line/column region
    sarif_obj = json.loads(sarif_str)
    assert sarif_obj["version"] == "2.1.0"
    first_loc = sarif_obj["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert first_loc["region"]["startLine"] >= 1

    # CycloneDX 1.5 SBOM validation
    sbom_obj = json.loads(export_cyclonedx_sbom(result["project_name"], result["dependencies"]))
    assert sbom_obj["bomFormat"] == "CycloneDX"
    assert sbom_obj["specVersion"] == "1.5"
    pkg_names = {c["name"] for c in sbom_obj["components"]}
    assert {"lodash", "minimist", "PyYAML", "Flask"}.issubset(pkg_names)


def test_code_scan_api_and_unified_report_endpoints(tmp_path: Path):
    repo = tmp_path / "api_repo"
    _create_sample_vulnerable_repo(repo)

    policy = PolicyConfig(data_dir=tmp_path / "data")
    app = create_app(policy)
    client = TestClient(app)
    csrf = client.get("/api/v1/session").json()["csrf_token"]

    # Create code scan via API
    r_create = client.post(
        "/api/v1/code-scans",
        json={"workspace_path": str(repo)},
        headers={"X-VS315-CSRF": csrf},
    )
    assert r_create.status_code == 201
    cs = r_create.json()
    cs_id = cs["id"]
    assert cs["files_scanned"] >= 5
    assert cs["dependencies_count"] >= 4

    # Export SBOM & SARIF via API
    r_sbom = client.get(f"/api/v1/code-scans/{cs_id}/export?format=sbom")
    assert r_sbom.status_code == 200
    assert json.loads(r_sbom.text)["bomFormat"] == "CycloneDX"

    r_sarif = client.get(f"/api/v1/code-scans/{cs_id}/export?format=sarif")
    assert r_sarif.status_code == 200
    assert json.loads(r_sarif.text)["version"] == "2.1.0"

    # Unified SARIF helper merges both runs cleanly
    dummy_url_scan = {
        "id": "scn_demo",
        "canonical_origin": "http://127.0.0.1:8080",
        "posture_score": 80,
        "posture_grade": "B",
        "summary": {"severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0}},
        "findings": [],
    }
    unified = json.loads(export_unified_sarif(dummy_url_scan, cs))
    assert len(unified["runs"]) == 2
    assert unified["runs"][0]["tool"]["driver"]["name"] == "VulnSc4nn315"
    assert unified["runs"][1]["tool"]["driver"]["name"] == "VulnSc4nn315-SAST-SCA"

    # Verify Audit Log Hash Chain remains valid after code scans
    audit = client.get("/api/v1/audit-logs").json()
    assert audit["integrity"]["valid"] is True
