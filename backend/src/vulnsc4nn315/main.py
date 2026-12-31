"""CLI & Local Web Server entrypoint for VulnSc4nn315.

Usage:
  vulnsc4nn315                                       # Start local Web UI (default)
  vulnsc4nn315 serve                                 # Start local Web UI explicitly
  vulnsc4nn315 scan-code ./proyek --fail-on high     # CI-ready Local SAST/SCA CLI scan
  vulnsc4nn315 scan-url http://127.0.0.1:8080 --roe-accept --fail-on high
  vulnsc4nn315 cve-sync [--from-file bundle.json]    # Update local OSV/CVE SQLite cache
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Sequence

import uvicorn

from vulnsc4nn315 import __version__
from vulnsc4nn315.api.app import create_app
from vulnsc4nn315.compliance.gate import AuthorizationGate, AuthorizationRequiredError
from vulnsc4nn315.config import load_policy
from vulnsc4nn315.models import ScanMode, ScanProfile, ScanRequest
from vulnsc4nn315.orchestrator import ScanOrchestrator
from vulnsc4nn315.reporting.exporters import (
    export_code_markdown,
    export_code_sarif,
    export_html,
    export_json,
    export_markdown,
    export_sarif,
)
from vulnsc4nn315.sast_engine.runner import run_local_code_audit
from vulnsc4nn315.sast_engine.workspace_jail import WorkspaceJailError
from vulnsc4nn315.sca_engine.osv_sync import import_osv_bundle, sync_osv_cache
from vulnsc4nn315.sca_engine.sca_scanner import export_cyclonedx_sbom
from vulnsc4nn315.storage.database import LocalDatabase
from vulnsc4nn315.transport.safe_http import SafetyViolationError

_SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _should_fail_on(findings: list[dict], threshold: str | None, *, require_fail_status: bool = False) -> bool:
    if not threshold:
        return False
    min_rank = _SEV_ORDER[threshold.upper()]
    for f in findings:
        if require_fail_status and f.get("status") == "PASS":
            continue
        sev = str(f.get("severity", "INFO")).upper()
        if _SEV_ORDER.get(sev, 0) >= min_rank:
            return True
    return False


def _write_or_print(content: str, output_path: str | None) -> None:
    if output_path:
        p = Path(output_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        print(f"Laporan ditulis ke: {p}", file=sys.stderr)
    else:
        print(content)


def _cmd_serve() -> int:
    policy = load_policy()
    app = create_app(policy)
    print("============================================================")
    print(f"  VulnSc4nn315 v{__version__} — Safe Local Web Vulnerability Auditor")
    print(f"  Local Web UI : http://{policy.host}:{policy.port}")
    print("  Safety Mode  : NON-INTRUSIVE READ-ONLY + 3-TIER AUTH GATE")
    print("============================================================")
    uvicorn.run(app, host=policy.host, port=policy.port, log_level="info")
    return 0


def _cmd_scan_code(args: argparse.Namespace) -> int:
    policy = load_policy()
    cached_advisories = []
    if not args.no_osv_cache and policy.db_path.exists():
        try:
            db = LocalDatabase(policy.db_path)
            cached_advisories = db.list_osv_advisories()
        except Exception:
            cached_advisories = []

    try:
        result = run_local_code_audit(
            args.path,
            respect_gitignore=bool(args.respect_gitignore),
            ignore_file=args.ignore_file,
            cached_advisories=cached_advisories,
        )
    except WorkspaceJailError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    fmt = args.format
    if fmt == "json":
        content = json.dumps(result, indent=2, ensure_ascii=False)
    elif fmt == "md":
        content = export_code_markdown(result)
    elif fmt == "sarif":
        content = export_code_sarif(result)
    elif fmt == "sbom":
        content = export_cyclonedx_sbom(result["project_name"], result.get("dependencies", []))
    else:
        sev = result.get("severity_counts", {})
        lines = [
            f"VulnSc4nn315 v{__version__} — Local SAST & SCA",
            f"Workspace : {result['workspace_path']}",
            f"Score     : {result['posture_score']}/100 (Grade {result['posture_grade']})",
            f"Files     : {result['files_scanned']} scanned, {result.get('skipped_files_total', 0)} skipped",
            f"Deps      : {result['dependencies_count']}",
            (
                f"Findings  : {sev.get('CRITICAL', 0)} CRITICAL, {sev.get('HIGH', 0)} HIGH, "
                f"{sev.get('MEDIUM', 0)} MEDIUM, {sev.get('LOW', 0)} LOW, {sev.get('INFO', 0)} INFO"
            ),
        ]
        for f in result.get("findings", []):
            lines.append(f"  [{f['severity']}] {f['rule_id']} {f['file_path']}:{f['line']} — {f['title']}")
        content = "\n".join(lines)

    _write_or_print(content, args.output)
    if _should_fail_on(result.get("findings", []), args.fail_on):
        return 2
    return 0


def _cmd_scan_url(args: argparse.Namespace) -> int:
    policy = load_policy()
    db = LocalDatabase(policy.db_path)
    gate = AuthorizationGate(policy, db)
    orch = ScanOrchestrator(policy, db, gate)

    req = ScanRequest(
        url=args.url,
        profile=ScanProfile(args.profile),
        scan_mode=ScanMode(args.mode),
        roe_accepted=bool(args.roe_accept),
        lan_attestation=bool(args.lan_attestation),
        vdp_program_url=args.vdp_program_url,
        vdp_in_scope_attested=bool(args.vdp_in_scope),
        operator_label=args.operator,
    )
    try:
        detail = asyncio.run(orch.run_scan_sync(req))
    except (AuthorizationRequiredError, PermissionError, SafetyViolationError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    fmt = args.format
    if fmt == "json":
        content = export_json(detail)
    elif fmt == "md":
        content = export_markdown(detail)
    elif fmt == "html":
        content = export_html(detail)
    elif fmt == "sarif":
        content = export_sarif(detail)
    else:
        sev = detail.get("summary", {}).get("severity_counts", {})
        score_str = (
            f"{detail['posture_score']}/100 (Grade {detail['posture_grade']})"
            if detail.get("posture_score") is not None
            else "N/A"
        )
        lines = [
            f"VulnSc4nn315 v{__version__} — Safe URL Security Audit",
            f"Target    : {detail.get('canonical_origin')}",
            f"Status    : {detail.get('status')}",
            f"Score     : {score_str}",
            f"Pages     : {detail.get('pages_inspected', 0)} (Requests: {detail.get('requests_sent', 0)})",
            (
                f"Findings  : {sev.get('CRITICAL', 0)} CRITICAL, {sev.get('HIGH', 0)} HIGH, "
                f"{sev.get('MEDIUM', 0)} MEDIUM, {sev.get('LOW', 0)} LOW, {sev.get('INFO', 0)} INFO"
            ),
        ]
        if detail.get("halt_reason"):
            lines.append(f"Note      : {detail['halt_reason']}")
        coverage = detail.get("summary", {}).get("module_coverage", [])
        if coverage:
            cov_parts = [f"{m['module']}={m['status']}" for m in coverage]
            lines.append(f"Coverage  : {', '.join(cov_parts)}")
        content = "\n".join(lines)

    _write_or_print(content, args.output)
    if detail.get("status") == "FAILED":
        return 3
    if _should_fail_on(detail.get("findings", []), args.fail_on, require_fail_status=True):
        return 2
    return 0


def _cmd_cve_sync(args: argparse.Namespace) -> int:
    policy = load_policy()
    db = LocalDatabase(policy.db_path)

    if args.status:
        stats = db.get_osv_cache_stats()
        print(json.dumps(stats, indent=2, ensure_ascii=False))
        return 0

    if args.from_file:
        try:
            count = import_osv_bundle(args.from_file, db)
        except Exception as exc:
            print(f"ERROR: Gagal mengimpor berkas OSV '{args.from_file}': {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"imported": count, "stats": db.get_osv_cache_stats()}, indent=2, ensure_ascii=False))
        return 0

    try:
        res = sync_osv_cache(db, timeout=float(args.timeout))
    except Exception as exc:
        print(f"ERROR: Gagal sinkronisasi OSV.dev: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnsc4nn315",
        description="VulnSc4nn315 — Safe-by-Design Hybrid Web Security Auditor & Local SAST/SCA Workbench",
    )
    parser.add_argument("--version", action="version", version=f"vulnsc4nn315 {__version__}")

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="Jalankan antarmuka web lokal (default jika tanpa subperintah)")

    p_code = sub.add_parser("scan-code", help="Pindai direktori kode lokal (SAST/Secret/IaC/SCA) untuk CLI & CI")
    p_code.add_argument("path", help="Path direktori proyek lokal yang akan dipindai")
    p_code.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Keluar dengan kode 2 jika ditemukan temuan >= tingkat keparahan ini",
    )
    p_code.add_argument(
        "--format",
        choices=("summary", "json", "md", "sarif", "sbom"),
        default="summary",
        help="Format keluaran (default: summary)",
    )
    p_code.add_argument("-o", "--output", default=None, help="Tulis laporan ke berkas alih-alih stdout")
    p_code.add_argument(
        "--ignore-file",
        default=None,
        help="Berkas pola abaikan pilihan pengguna (misalnya .vs315ignore); tidak dimuat otomatis dari target",
    )
    p_code.add_argument(
        "--respect-gitignore",
        action="store_true",
        default=False,
        help="Aktifkan penyaringan .gitignore dari repositori target (nonaktif secara default)",
    )
    p_code.add_argument(
        "--no-osv-cache",
        action="store_true",
        default=False,
        help="Jangan gunakan cache OSV/CVE SQLite lokal",
    )

    p_url = sub.add_parser("scan-url", help="Jalankan audit URL aman (read-only) dari CLI")
    p_url.add_argument("url", help="URL target terotorisasi")
    p_url.add_argument("--profile", choices=("quick", "standard", "deep"), default="standard")
    p_url.add_argument("--mode", choices=("owned_verified", "bug_bounty_vdp"), default="owned_verified")
    p_url.add_argument("--roe-accept", action="store_true", help="Konfirmasi Rules of Engagement (wajib)")
    p_url.add_argument("--lan-attestation", action="store_true", help="Deklarasi otorisasi internal LAN")
    p_url.add_argument("--vdp-program-url", default=None, help="URL program Bug Bounty / VDP resmi")
    p_url.add_argument("--vdp-in-scope", action="store_true", help="Deklarasi target In-Scope VDP")
    p_url.add_argument("--operator", default="cli-operator", help="Label operator di audit log")
    p_url.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Keluar dengan kode 2 jika ditemukan temuan >= tingkat keparahan ini",
    )
    p_url.add_argument(
        "--format",
        choices=("summary", "json", "md", "html", "sarif"),
        default="summary",
    )
    p_url.add_argument("-o", "--output", default=None, help="Tulis laporan ke berkas alih-alih stdout")

    p_cve = sub.add_parser("cve-sync", help="Perbarui atau inspeksi cache offline advisory OSV/CVE di SQLite")
    p_cve.add_argument("--status", action="store_true", help="Tampilkan statistik cache OSV lokal tanpa akses jaringan")
    p_cve.add_argument("--from-file", default=None, help="Impor bundle OSV JSON lokal secara offline")
    p_cve.add_argument("--timeout", type=float, default=15.0, help="Timeout HTTP ke api.osv.dev (detik)")

    return parser


def cli_main(argv: Sequence[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command in (None, "serve"):
        code = _cmd_serve()
    elif args.command == "scan-code":
        code = _cmd_scan_code(args)
    elif args.command == "scan-url":
        code = _cmd_scan_url(args)
    elif args.command == "cve-sync":
        code = _cmd_cve_sync(args)
    else:
        parser.print_help()
        code = 1

    if code != 0:
        raise SystemExit(code)


if __name__ == "__main__":
    cli_main()
