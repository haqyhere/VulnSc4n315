"""Hardened Local FastAPI Application (127.0.0.1 Only, Host Guard, CSRF Guard, Strict CSP, SSE)."""

from __future__ import annotations

import asyncio
import json
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from pydantic import BaseModel, Field

from vulnsc4nn315 import __version__
from vulnsc4nn315.compliance.gate import AuthorizationGate, AuthorizationRequiredError
from vulnsc4nn315.config import PolicyConfig, load_policy
from vulnsc4nn315.models import ScanRequest, VerifyCheckRequest, VerifyInitRequest
from vulnsc4nn315.orchestrator import ScanOrchestrator
from vulnsc4nn315.reporting.exporters import (
    compute_scan_diff,
    export_code_markdown,
    export_code_sarif,
    export_html,
    export_json,
    export_markdown,
    export_sarif,
    export_unified_report,
    export_unified_sarif,
)
from vulnsc4nn315.sast_engine.runner import run_local_code_audit
from vulnsc4nn315.sast_engine.workspace_jail import WorkspaceJailError
from vulnsc4nn315.sca_engine.sca_scanner import export_cyclonedx_sbom
from vulnsc4nn315.storage.database import LocalDatabase


class CodeScanRequest(BaseModel):
    workspace_path: str = Field(..., min_length=1, max_length=1024)
    operator_label: str = Field(default="local-operator", max_length=120)
    respect_gitignore: bool = False
    ignore_file: str | None = Field(default=None, max_length=1024)


class VdpCheckRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
from vulnsc4nn315.transport.safe_http import (
    SSRFBlockedError,
    SafetyViolationError,
    resolve_and_pin_target_async,
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

_ALLOWED_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}


def _parse_host_header(raw_host: str) -> str | None:
    """Safely extract hostname from RFC 9110 Host header (including IPv6 literals like [::1]:8315)."""
    cleaned = raw_host.strip()
    if not cleaned:
        return ""
    try:
        parsed = urlsplit(f"//{cleaned}")
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            return None
        _ = parsed.port  # Validates numeric port if present
        return (parsed.hostname or "").lower()
    except ValueError:
        return None


def create_app(policy: PolicyConfig | None = None) -> FastAPI:
    cfg = policy or load_policy()
    db = LocalDatabase(cfg.db_path)
    gate = AuthorizationGate(cfg, db)
    orchestrator = ScanOrchestrator(cfg, db, gate)
    csrf_secret = secrets.token_urlsafe(32)

    app = FastAPI(
        title="VulnSc4nn315 Local Security Auditor",
        version=__version__,
        docs_url=None,     # Disable public Swagger UI in local app hardening
        redoc_url=None,
        openapi_url=None,
    )
    app.state.policy = cfg
    app.state.db = db
    app.state.gate = gate
    app.state.orchestrator = orchestrator
    app.state.csrf_secret = csrf_secret

    @app.middleware("http")
    async def local_security_middleware(request: Request, call_next):
        # 1. Anti-DNS-Rebinding Host Header Guard (STRIDE Spoofing protection, IPv6-safe via urlsplit)
        raw_host = request.headers.get("host") or ""
        host_hdr = _parse_host_header(raw_host)
        if host_hdr is None or (host_hdr and host_hdr not in _ALLOWED_LOCAL_HOSTS):
            return JSONResponse(
                status_code=403,
                content={"detail": f"Host header '{raw_host}' ditolak. VulnSc4nn315 hanya melayani akses lokal (127.0.0.1 / [::1])."},
            )

        # 2. Anti-CSRF Guard on all mutative API endpoints
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api/"):
            req_token = request.headers.get("x-vs315-csrf", "")
            if not secrets.compare_digest(req_token, csrf_secret):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "CSRF token lokal (X-VS315-CSRF) tidak valid atau tidak disertakan."},
                )

        response: Response = await call_next(request)

        # 3. Strict Security Headers on our own Local Web UI (SEC-04)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index_page():
        idx = STATIC_DIR / "index.html"
        if not idx.exists():
            return HTMLResponse("<h1>VulnSc4nn315 Local Server Running</h1>")
        return FileResponse(idx)

    @app.get("/api/v1/session")
    async def get_local_session() -> dict[str, Any]:
        """Provide per-boot CSRF token to the same-origin local SPA."""
        return {
            "csrf_token": csrf_secret,
            "version": __version__,
            "bind": f"{cfg.host}:{cfg.port}",
        }

    @app.get("/api/v1/health")
    async def health_check() -> dict[str, Any]:
        chain = await asyncio.to_thread(db.verify_audit_chain)
        return {
            "status": "ok",
            "app": "VulnSc4nn315",
            "version": __version__,
            "bind": f"{cfg.host}:{cfg.port}",
            "audit_chain": chain,
            "rules_domains": 9,
            "rules_total": 57,
            "safe_mode": "NON_INTRUSIVE_READ_ONLY",
        }

    @app.post("/api/v1/targets/vdp-check")
    async def check_target_security_txt(req: VdpCheckRequest) -> dict[str, Any]:
        """Passively fetch /.well-known/security.txt (RFC 9116) to help researchers discover official VDP/Bug Bounty policy."""
        from vulnsc4nn315.models import TargetTier
        from vulnsc4nn315.transport.safe_http import SafeHTTPTransport

        try:
            t = await resolve_and_pin_target_async(req.url)
        except (SSRFBlockedError, SafetyViolationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if t.tier == TargetTier.TIER2_PRIVATE_LAN and not cfg.allow_internal_lan:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Pemeriksaan security.txt untuk target jaringan internal LAN (RFC1918) ditolak. "
                    "Aktifkan 'allow_internal_lan: true' di config/policy.yaml terlebih dahulu."
                ),
            )

        transport = SafeHTTPTransport(cfg, allowed_host=t.host, allowed_tier=t.tier, rps=2.0, verify_tls=(t.tier.value != "TIER1_LOCAL"))
        for path in ("/.well-known/security.txt", "/security.txt"):
            sec_url = f"{t.canonical_origin}{path}"
            try:
                resp = await transport.request("GET", sec_url, follow_redirects=True, max_bytes=32768)
                if resp.status_code == 200 and "html" not in resp.content_type.lower() and "contact:" in resp.text.lower():
                    policy_url = sec_url
                    contacts: list[str] = []
                    for ln in resp.text.splitlines():
                        s = ln.strip()
                        if s.lower().startswith("policy:"):
                            policy_url = s.split(":", 1)[1].strip()
                        elif s.lower().startswith("contact:"):
                            contacts.append(s.split(":", 1)[1].strip())
                    return {
                        "found": True,
                        "security_txt_url": sec_url,
                        "suggested_vdp_url": policy_url,
                        "contacts": contacts[:3],
                        "preview": resp.text[:600],
                    }
            except Exception:
                continue
        return {
            "found": False,
            "security_txt_url": f"{t.canonical_origin}/.well-known/security.txt",
            "suggested_vdp_url": None,
            "contacts": [],
            "preview": "",
        }

    @app.get("/api/v1/targets/classify")
    async def classify_target_url(url: str = Query(..., min_length=3)) -> dict[str, Any]:
        try:
            t = await resolve_and_pin_target_async(url)
            target_row = await asyncio.to_thread(db.upsert_target, t.canonical_origin, t.host, t.tier)
            from vulnsc4nn315.models import utc_now_iso

            active_v = await asyncio.to_thread(db.get_active_verification, target_row["id"], utc_now_iso())
            return {
                "canonical_url": t.canonical_url,
                "canonical_origin": t.canonical_origin,
                "host": t.host,
                "pinned_ip": t.pinned_ip,
                "tier": t.tier.value,
                "verified": t.tier.value == "TIER1_LOCAL" or bool(active_v),
                "verification_expires_at": active_v["expires_at"] if active_v else None,
            }
        except (SSRFBlockedError, SafetyViolationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/targets/verify/init")
    async def init_verification(req: VerifyInitRequest) -> dict[str, Any]:
        try:
            challenge = await asyncio.to_thread(gate.init_verification_challenge, req.url)
            return challenge.model_dump()
        except AuthorizationRequiredError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (SSRFBlockedError, SafetyViolationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/targets/verify/check")
    async def check_verification(req: VerifyCheckRequest) -> dict[str, Any]:
        try:
            return await gate.check_verification(req.verification_id, req.method)
        except AuthorizationRequiredError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/api/v1/targets")
    async def list_targets() -> dict[str, Any]:
        return {"targets": await asyncio.to_thread(db.list_targets)}

    @app.post("/api/v1/scans", status_code=202)
    async def start_scan(req: ScanRequest) -> dict[str, Any]:
        try:
            return await orchestrator.start_scan(req)
        except AuthorizationRequiredError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "AUTHORIZATION_REQUIRED",
                    "message": str(exc),
                    "tier": exc.tier.value,
                    "host": exc.host,
                    "canonical_origin": exc.canonical_origin,
                },
            ) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (SSRFBlockedError, SafetyViolationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/scans/{scan_id}/stream")
    async def stream_scan_progress(scan_id: str):
        handle = orchestrator.get_handle(scan_id)

        async def event_gen():
            if not handle:
                detail = await asyncio.to_thread(db.get_scan_detail, scan_id)
                if detail:
                    payload = json.dumps(
                        {
                            "scan_id": scan_id,
                            "status": detail["status"],
                            "posture_score": detail["posture_score"],
                            "posture_grade": detail["posture_grade"],
                        }
                    )
                    yield f"event: complete\ndata: {payload}\n\n"
                return

            q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
            for past in list(handle.events):
                yield f"event: {past['event']}\ndata: {json.dumps(past['data'])}\n\n"
            if handle.done:
                return
            handle.subscribers.append(q)
            try:
                while True:
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=15.0)
                        yield f"event: {ev['event']}\ndata: {json.dumps(ev['data'])}\n\n"
                        if ev["event"] == "complete":
                            break
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        if handle.done:
                            break
            finally:
                if q in handle.subscribers:
                    handle.subscribers.remove(q)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    @app.post("/api/v1/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str) -> dict[str, Any]:
        cancelled = orchestrator.cancel_scan(scan_id)
        return {"scan_id": scan_id, "cancelled": cancelled}

    @app.get("/api/v1/scans")
    async def list_scans(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        return {"scans": await asyncio.to_thread(db.list_scans, limit=limit)}

    @app.get("/api/v1/scans/diff")
    async def diff_scans(base: str = Query(...), compare: str = Query(...)) -> dict[str, Any]:
        s1 = await asyncio.to_thread(db.get_scan_detail, base)
        s2 = await asyncio.to_thread(db.get_scan_detail, compare)
        if not s1 or not s2:
            raise HTTPException(status_code=404, detail="Salah satu Scan ID tidak ditemukan.")
        return compute_scan_diff(s1, s2)

    @app.get("/api/v1/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        detail = await asyncio.to_thread(db.get_scan_detail, scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Scan ID tidak ditemukan.")
        return detail

    @app.delete("/api/v1/scans/{scan_id}")
    async def delete_scan(scan_id: str) -> dict[str, Any]:
        ok = await asyncio.to_thread(db.delete_scan, scan_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Scan ID tidak ditemukan.")
        await asyncio.to_thread(db.append_audit_log, action="SCAN_PURGED", target_host="local", details={"scan_id": scan_id})
        return {"deleted": True, "scan_id": scan_id}

    @app.get("/api/v1/scans/{scan_id}/export")
    async def export_scan_report(
        scan_id: str,
        format: str = Query("html", pattern="^(html|md|json|sarif)$"),
    ):
        detail = await asyncio.to_thread(db.get_scan_detail, scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Scan ID tidak ditemukan.")

        safe_host = "".join(c if c.isalnum() or c in ".-_" else "_" for c in detail["host"])
        await asyncio.to_thread(
            db.append_audit_log,
            action="REPORT_EXPORTED",
            target_host=detail["host"],
            details={"scan_id": scan_id, "format": format},
        )

        if format == "html":
            content = export_html(detail)
            return HTMLResponse(
                content,
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_host}-{scan_id}.html"'},
            )
        if format == "md":
            content = export_markdown(detail)
            return PlainTextResponse(
                content,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_host}-{scan_id}.md"'},
            )
        if format == "sarif":
            content = export_sarif(detail)
            return PlainTextResponse(
                content,
                media_type="application/sarif+json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_host}-{scan_id}.sarif.json"'},
            )
        content = export_json(detail)
        return PlainTextResponse(
            content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_host}-{scan_id}.json"'},
        )

    @app.get("/api/v1/remediations/{remediation_id}")
    async def get_remediation(remediation_id: str) -> dict[str, Any]:
        return orchestrator.kb.get(remediation_id)

    @app.get("/api/v1/audit-logs")
    async def get_audit_logs(limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
        return {
            "integrity": await asyncio.to_thread(db.verify_audit_chain),
            "logs": await asyncio.to_thread(db.list_audit_logs, limit=limit),
        }

    # ---------- Engine #2: Local SAST & SCA Endpoints (v1.1) ----------

    @app.post("/api/v1/code-scans", status_code=201)
    async def create_code_scan(req: CodeScanRequest) -> dict[str, Any]:
        cached_adv = await asyncio.to_thread(db.list_osv_advisories)
        try:
            result = await asyncio.to_thread(
                run_local_code_audit,
                req.workspace_path,
                orchestrator.kb,
                respect_gitignore=req.respect_gitignore,
                ignore_file=req.ignore_file,
                cached_advisories=cached_adv,
            )
        except WorkspaceJailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        cs_id = await asyncio.to_thread(db.save_code_scan, result)
        await asyncio.to_thread(
            db.append_audit_log,
            action="CODE_SCAN_COMPLETED",
            target_host=result["project_name"],
            actor_label=req.operator_label,
            details={
                "code_scan_id": cs_id,
                "workspace_path": result["workspace_path"],
                "files_scanned": result["files_scanned"],
                "skipped_files_total": result.get("skipped_files_total", 0),
                "posture_score": result["posture_score"],
                "posture_grade": result["posture_grade"],
            },
        )
        return (await asyncio.to_thread(db.get_code_scan_detail, cs_id)) or {}

    @app.get("/api/v1/code-scans")
    async def list_code_scans(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        return {"code_scans": await asyncio.to_thread(db.list_code_scans, limit=limit)}

    @app.get("/api/v1/code-scans/{code_scan_id}")
    async def get_code_scan(code_scan_id: str) -> dict[str, Any]:
        detail = await asyncio.to_thread(db.get_code_scan_detail, code_scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Code Scan ID tidak ditemukan.")
        return detail

    @app.delete("/api/v1/code-scans/{code_scan_id}")
    async def delete_code_scan(code_scan_id: str) -> dict[str, Any]:
        ok = await asyncio.to_thread(db.delete_code_scan, code_scan_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Code Scan ID tidak ditemukan.")
        await asyncio.to_thread(db.append_audit_log, action="CODE_SCAN_PURGED", target_host="local", details={"code_scan_id": code_scan_id})
        return {"deleted": True, "code_scan_id": code_scan_id}

    @app.get("/api/v1/code-scans/{code_scan_id}/export")
    async def export_code_scan_report(
        code_scan_id: str,
        format: str = Query("sarif", pattern="^(json|md|sarif|sbom)$"),
    ):
        detail = await asyncio.to_thread(db.get_code_scan_detail, code_scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Code Scan ID tidak ditemukan.")
        safe_proj = "".join(c if c.isalnum() or c in ".-_" else "_" for c in detail["project_name"])

        if format == "sbom":
            content = export_cyclonedx_sbom(detail["project_name"], detail.get("dependencies", []))
            return PlainTextResponse(
                content,
                media_type="application/vnd.cyclonedx+json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_proj}-sbom.cdx.json"'},
            )
        if format == "sarif":
            content = export_code_sarif(detail)
            return PlainTextResponse(
                content,
                media_type="application/sarif+json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_proj}-{code_scan_id}.sarif.json"'},
            )
        if format == "md":
            content = export_code_markdown(detail)
            return PlainTextResponse(
                content,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-{safe_proj}-{code_scan_id}.md"'},
            )
        return JSONResponse(detail)

    @app.get("/api/v1/reports/unified")
    async def unified_report(
        url_scan: str = Query(...),
        code_scan: str = Query(...),
        format: str = Query("json", pattern="^(json|sarif)$"),
    ):
        u_detail = await asyncio.to_thread(db.get_scan_detail, url_scan)
        c_detail = await asyncio.to_thread(db.get_code_scan_detail, code_scan)
        if not u_detail or not c_detail:
            raise HTTPException(status_code=404, detail="URL Scan ID atau Code Scan ID tidak ditemukan.")
        if format == "sarif":
            return PlainTextResponse(
                export_unified_sarif(u_detail, c_detail),
                media_type="application/sarif+json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="vulnsc4nn315-unified-{url_scan}-{code_scan}.sarif.json"'},
            )
        return export_unified_report(u_detail, c_detail)

    return app
