"""7-Stage Deterministic Async Scan Orchestrator with SSE Telemetry & Fault Isolation."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from dataclasses import dataclass, field
from typing import Any

from vulnsc4nn315.compliance.gate import AuthorizationGate
from vulnsc4nn315.config import PolicyConfig, ProfileLimits
from vulnsc4nn315.crawler.safe_crawler import collect_site_artifacts
from vulnsc4nn315.models import (
    RawFinding,
    ScanMode,
    ScanProfile,
    ScanRequest,
    ScanStatus,
    Severity,
    TargetTier,
)
from vulnsc4nn315.plugins.compliance_meta import run_compliance_metadata_audit
from vulnsc4nn315.plugins.cookies_session import run_cookie_session_audit
from vulnsc4nn315.plugins.cors_policy import run_cors_audit
from vulnsc4nn315.plugins.dns_email import run_dns_email_audit
from vulnsc4nn315.plugins.headers_csp import run_headers_csp_audit
from vulnsc4nn315.plugins.html_surface import run_html_surface_audit
from vulnsc4nn315.plugins.safe_hygiene import run_safe_active_hygiene_audit
from vulnsc4nn315.plugins.tech_cve import run_tech_cve_audit
from vulnsc4nn315.plugins.tls_crypto import run_tls_crypto_audit
from vulnsc4nn315.scoring.engine import (
    RemediationKnowledgeBase,
    compute_posture_summary,
    enrich_and_deduplicate,
)
from vulnsc4nn315.storage.database import LocalDatabase
from vulnsc4nn315.transport.safe_http import (
    CircuitBreakerTrippedError,
    SafeHTTPTransport,
)


@dataclass
class ActiveScanHandle:
    scan_id: str
    transport: SafeHTTPTransport
    events: list[dict[str, Any]] = field(default_factory=list)
    subscribers: list[asyncio.Queue[dict[str, Any]]] = field(default_factory=list)
    done: bool = False

    async def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        ev = {"event": event_type, "data": payload}
        self.events.append(ev)
        for q in list(self.subscribers):
            await q.put(ev)


class ScanOrchestrator:
    """Coordinates authorized scans, streams SSE progress, and persists results locally."""

    def __init__(
        self,
        policy: PolicyConfig,
        db: LocalDatabase,
        gate: AuthorizationGate,
        plugin_timeout_seconds: float = 15.0,
    ) -> None:
        self.policy = policy
        self.db = db
        self.gate = gate
        self.kb = RemediationKnowledgeBase()
        self.plugin_timeout_seconds = plugin_timeout_seconds
        self._active: dict[str, ActiveScanHandle] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def get_handle(self, scan_id: str) -> ActiveScanHandle | None:
        return self._active.get(scan_id)

    def cancel_scan(self, scan_id: str) -> bool:
        handle = self._active.get(scan_id)
        if not handle or handle.done:
            return False
        handle.transport.cancel()
        return True

    async def start_scan(self, req: ScanRequest) -> dict[str, Any]:
        target, target_row, roe_snapshot = await asyncio.to_thread(
            self.gate.authorize_scan,
            raw_url=req.url,
            roe_accepted=req.roe_accepted,
            lan_attestation=req.lan_attestation,
            operator_label=req.operator_label,
            scan_mode=req.scan_mode,
            vdp_program_url=req.vdp_program_url,
            vdp_in_scope_attested=req.vdp_in_scope_attested,
        )
        scan_id = await asyncio.to_thread(self.db.create_scan, target_row["id"], req.profile, roe_snapshot)
        await asyncio.to_thread(
            self.db.append_audit_log,
            action="SCAN_STARTED",
            target_host=target.host,
            actor_label=req.operator_label,
            details={"scan_id": scan_id, "profile": req.profile.value, "roe": roe_snapshot},
        )

        passive_only = bool(roe_snapshot.get("passive_only_lock"))
        verify_tls = target.tier != TargetTier.TIER1_LOCAL
        transport = SafeHTTPTransport(
            self.policy,
            allowed_host=target.host,
            allowed_tier=target.tier,
            rps=1.0 if passive_only else None,
            verify_tls=verify_tls,
        )
        handle = ActiveScanHandle(scan_id=scan_id, transport=transport)
        self._active[scan_id] = handle

        task = asyncio.create_task(
            self._execute_pipeline(handle, target, req.profile, req.operator_label, passive_only=passive_only),
            name=f"vs315-scan-{scan_id}",
        )
        self._tasks[scan_id] = task
        task.add_done_callback(lambda _t, sid=scan_id: self._tasks.pop(sid, None))
        return {
            "scan_id": scan_id,
            "target_id": target_row["id"],
            "canonical_origin": target.canonical_origin,
            "host": target.host,
            "tier": target.tier.value,
            "scan_mode": req.scan_mode.value,
            "passive_only_lock": passive_only,
            "profile": req.profile.value,
            "status": ScanStatus.RUNNING.value,
        }

    async def run_scan_sync(self, req: ScanRequest) -> dict[str, Any]:
        """Run a scan to completion directly (ideal for automated tests & CLI)."""
        target, target_row, roe_snapshot = await asyncio.to_thread(
            self.gate.authorize_scan,
            raw_url=req.url,
            roe_accepted=req.roe_accepted,
            lan_attestation=req.lan_attestation,
            operator_label=req.operator_label,
            scan_mode=req.scan_mode,
            vdp_program_url=req.vdp_program_url,
            vdp_in_scope_attested=req.vdp_in_scope_attested,
        )
        scan_id = await asyncio.to_thread(self.db.create_scan, target_row["id"], req.profile, roe_snapshot)
        await asyncio.to_thread(
            self.db.append_audit_log,
            action="SCAN_STARTED",
            target_host=target.host,
            actor_label=req.operator_label,
            details={"scan_id": scan_id, "profile": req.profile.value, "roe": roe_snapshot},
        )
        passive_only = bool(roe_snapshot.get("passive_only_lock"))
        verify_tls = target.tier != TargetTier.TIER1_LOCAL
        transport = SafeHTTPTransport(
            self.policy,
            allowed_host=target.host,
            allowed_tier=target.tier,
            rps=1.0 if passive_only else None,
            verify_tls=verify_tls,
        )
        handle = ActiveScanHandle(scan_id=scan_id, transport=transport)
        self._active[scan_id] = handle
        await self._execute_pipeline(handle, target, req.profile, req.operator_label, passive_only=passive_only)
        return (await asyncio.to_thread(self.db.get_scan_detail, scan_id)) or {}

    async def _execute_pipeline(
        self,
        handle: ActiveScanHandle,
        target,
        profile: ScanProfile,
        operator_label: str,
        passive_only: bool = False,
    ) -> None:
        base_limits = self.policy.profiles[profile.value]
        if passive_only:
            # Bug Bounty / VDP Hard Passive Lock: max 5 pages, depth <= 1, Domain 9 active probing OFF, robots.txt ON
            limits = ProfileLimits(
                max_pages=min(base_limits.max_pages, 5),
                max_depth=min(base_limits.max_depth, 1),
                enable_safe_active_hygiene=False,
                respect_robots_txt=True,
            )
        else:
            limits = base_limits
        raw_findings: list[RawFinding] = []
        pages_records: list[dict[str, Any]] = []
        module_coverage: list[dict[str, Any]] = []
        plugin_errors: list[dict[str, Any]] = []
        status = ScanStatus.COMPLETED
        halt_reason: str | None = None

        _ALL_DOMAINS = (
            "TLS_CRYPTO",
            "HTTP_SECURITY_HEADERS",
            "COOKIE_SESSION",
            "CORS_POLICY",
            "DNS_EMAIL_SECURITY",
            "PASSIVE_HTML_SURFACE",
            "TECH_CVE_ADVISORY",
            "COMPLIANCE_METADATA",
            "SAFE_ACTIVE_HYGIENE",
        )

        try:
            await handle.emit("stage", {"stage": "CRAWL", "progress": 10, "message": "Mengumpulkan artefak dasar (robots.txt, security.txt, halaman target)..."})
            artifacts = await collect_site_artifacts(target, handle.transport, limits, progress_cb=handle.emit)
            pages_records = [
                {
                    "url": p.url,
                    "status_code": p.response.status_code,
                    "content_type": p.response.content_type,
                    "response_time_ms": p.response.elapsed_ms,
                    "redacted_headers": p.redacted_headers,
                }
                for p in artifacts.pages
            ]

            if not pages_records:
                status = ScanStatus.FAILED
                halt_reason = (
                    f"Target '{target.canonical_origin}' tidak dapat dijangkau: "
                    "tidak ada halaman yang berhasil diambil."
                )
                for mod in _ALL_DOMAINS:
                    module_coverage.append(
                        {
                            "module": mod,
                            "status": "SKIPPED",
                            "findings_count": 0,
                            "duration_ms": 0,
                            "error": None,
                            "reason": "Target tidak dapat dijangkau (0 halaman diambil)",
                        }
                    )
            else:
                # Fault-isolated plugin helper with incremental sink retention & error/coverage tracking
                async def _run_plugin(
                    name: str,
                    progress: int,
                    coro,
                    *,
                    sink: list[RawFinding] | None = None,
                    note: str | None = None,
                ):
                    await handle.emit(
                        "stage",
                        {
                            "stage": name,
                            "progress": progress,
                            "message": f"Menjalankan modul {name}...",
                            "requests_sent": handle.transport.requests_sent,
                        },
                    )
                    started = time.monotonic()
                    try:
                        res = await asyncio.wait_for(coro, timeout=self.plugin_timeout_seconds)
                        elapsed_ms = int((time.monotonic() - started) * 1000)
                        if sink is not None:
                            f_cnt = len(sink)
                        elif isinstance(res, tuple):
                            f_cnt = len(res[0])
                        elif isinstance(res, list):
                            f_cnt = len(res)
                        else:
                            f_cnt = 0
                        module_coverage.append(
                            {
                                "module": name,
                                "status": "COMPLETED",
                                "findings_count": f_cnt,
                                "duration_ms": elapsed_ms,
                                "error": None,
                                "reason": note,
                            }
                        )
                        return res
                    except CircuitBreakerTrippedError:
                        elapsed_ms = int((time.monotonic() - started) * 1000)
                        partial_saved = len(sink) if sink else 0
                        if sink:
                            raw_findings.extend(sink)
                        module_coverage.append(
                            {
                                "module": name,
                                "status": "PARTIAL" if partial_saved else "SKIPPED",
                                "findings_count": partial_saved,
                                "duration_ms": elapsed_ms,
                                "error": None,
                                "reason": "Dihentikan oleh circuit breaker",
                            }
                        )
                        raise
                    except asyncio.TimeoutError:
                        elapsed_ms = int((time.monotonic() - started) * 1000)
                        partial_saved = len(sink) if sink else 0
                        if sink:
                            raw_findings.extend(sink)
                        err_msg = f"Timeout modul setelah {self.plugin_timeout_seconds:.1f}s"
                        plugin_errors.append(
                            {
                                "plugin": name,
                                "error": err_msg,
                                "timed_out": True,
                                "partial_findings_saved": partial_saved,
                            }
                        )
                        module_coverage.append(
                            {
                                "module": name,
                                "status": "PARTIAL" if partial_saved else "FAILED",
                                "findings_count": partial_saved,
                                "duration_ms": elapsed_ms,
                                "error": err_msg,
                                "reason": (
                                    f"{partial_saved} temuan parsial disimpan sebelum timeout"
                                    if partial_saved
                                    else None
                                ),
                            }
                        )
                        await handle.emit(
                            "plugin_warning",
                            {
                                "plugin": name,
                                "error": err_msg,
                                "timed_out": True,
                                "partial_findings_saved": partial_saved,
                            },
                        )
                        return None
                    except Exception as exc:
                        elapsed_ms = int((time.monotonic() - started) * 1000)
                        partial_saved = len(sink) if sink else 0
                        if sink:
                            raw_findings.extend(sink)
                        err_msg = str(exc) or exc.__class__.__name__
                        plugin_errors.append(
                            {
                                "plugin": name,
                                "error": err_msg,
                                "timed_out": False,
                                "partial_findings_saved": partial_saved,
                            }
                        )
                        module_coverage.append(
                            {
                                "module": name,
                                "status": "PARTIAL" if partial_saved else "FAILED",
                                "findings_count": partial_saved,
                                "duration_ms": elapsed_ms,
                                "error": err_msg,
                                "reason": None,
                            }
                        )
                        await handle.emit(
                            "plugin_warning",
                            {
                                "plugin": name,
                                "error": err_msg,
                                "timed_out": False,
                                "partial_findings_saved": partial_saved,
                            },
                        )
                        return None

                # Domain 1: TLS & Crypto
                tls_sink: list[RawFinding] = []
                tls_res = await _run_plugin(
                    "TLS_CRYPTO", 25, run_tls_crypto_audit(artifacts, handle.transport, sink=tls_sink), sink=tls_sink
                )
                tls_meta: dict = {}
                if tls_res:
                    tls_findings, tls_meta = tls_res
                    raw_findings.extend(tls_findings)

                # Domain 2: Headers & CSP AST
                hdr_res = await _run_plugin("HTTP_SECURITY_HEADERS", 38, run_headers_csp_audit(artifacts))
                if hdr_res:
                    raw_findings.extend(hdr_res)

                # Domain 3: Cookie & Session
                cki_res = await _run_plugin("COOKIE_SESSION", 48, run_cookie_session_audit(artifacts))
                if cki_res:
                    raw_findings.extend(cki_res)

                # Domain 4: CORS
                cors_sink: list[RawFinding] = []
                cor_res = await _run_plugin(
                    "CORS_POLICY", 58, run_cors_audit(artifacts, handle.transport, sink=cors_sink), sink=cors_sink
                )
                if cor_res:
                    raw_findings.extend(cor_res)

                # Domain 5: DNS & Email Security (explicitly skipped for non-public or IP targets)
                is_ip_literal = False
                try:
                    ipaddress.ip_address(target.host)
                    is_ip_literal = True
                except ValueError:
                    is_ip_literal = False

                if target.tier != TargetTier.TIER3_PUBLIC or is_ip_literal:
                    module_coverage.append(
                        {
                            "module": "DNS_EMAIL_SECURITY",
                            "status": "SKIPPED",
                            "findings_count": 0,
                            "duration_ms": 0,
                            "error": None,
                            "reason": "Target lokal/LAN atau IP literal (pemeriksaan DNS publik dilewati)",
                        }
                    )
                else:
                    dns_res = await _run_plugin("DNS_EMAIL_SECURITY", 68, run_dns_email_audit(artifacts))
                    if dns_res:
                        raw_findings.extend(dns_res)

                # Domain 6: Passive HTML / DOM Surface
                htm_res = await _run_plugin("PASSIVE_HTML_SURFACE", 76, run_html_surface_audit(artifacts))
                if htm_res:
                    raw_findings.extend(htm_res)

                # Domain 7: Tech Fingerprint & CVE Advisory
                cve_res = await _run_plugin("TECH_CVE_ADVISORY", 84, run_tech_cve_audit(artifacts))
                detected_tech: dict[str, str] = {}
                if cve_res:
                    cve_findings, detected_tech = cve_res
                    raw_findings.extend(cve_findings)

                # Domain 8: Compliance Metadata
                cmp_res = await _run_plugin("COMPLIANCE_METADATA", 90, run_compliance_metadata_audit(artifacts))
                if cmp_res:
                    raw_findings.extend(cmp_res)

                # Domain 9: Safe Active Hygiene (profile-gated; passive hygiene still runs when active probes off)
                hyg_sink: list[RawFinding] = []
                hyg_note = (
                    None
                    if limits.enable_safe_active_hygiene
                    else "Probing aktif dinonaktifkan (mode passive-only / profil quick); hanya cek pasif dijalankan"
                )
                hyg_res = await _run_plugin(
                    "SAFE_ACTIVE_HYGIENE",
                    95,
                    run_safe_active_hygiene_audit(
                        artifacts,
                        handle.transport,
                        tls_meta=tls_meta,
                        detected_tech=detected_tech,
                        enabled=limits.enable_safe_active_hygiene,
                        sink=hyg_sink,
                    ),
                    sink=hyg_sink,
                    note=hyg_note,
                )
                if hyg_res:
                    raw_findings.extend(hyg_res)

                if plugin_errors and status == ScanStatus.COMPLETED:
                    status = ScanStatus.PARTIAL

        except CircuitBreakerTrippedError as exc:
            halt_reason = str(exc)
            status = ScanStatus.CANCELLED if "dibatalkan" in halt_reason.lower() else ScanStatus.HALTED_SAFELY
            covered = {m["module"] for m in module_coverage}
            for mod in _ALL_DOMAINS:
                if mod not in covered:
                    module_coverage.append(
                        {
                            "module": mod,
                            "status": "SKIPPED",
                            "findings_count": 0,
                            "duration_ms": 0,
                            "error": None,
                            "reason": "Dilewati setelah pemindaian dihentikan",
                        }
                    )
        except Exception as exc:
            halt_reason = f"Kesalahan internal: {exc}"
            status = ScanStatus.FAILED

        # Enrich, redact, score, and persist
        try:
            enriched = enrich_and_deduplicate(raw_findings, self.kb)
            if len(pages_records) == 0:
                summary = {
                    "posture_score": None,
                    "posture_grade": None,
                    "severity_counts": {s.value: 0 for s in Severity},
                    "passed_count": 0,
                    "total_failed": 0,
                    "domain_deductions": {},
                    "owasp_top_10_breakdown": {},
                    "owasp_asvs_breakdown": {},
                }
            else:
                summary = compute_posture_summary(enriched)

            summary["module_coverage"] = module_coverage
            summary["plugin_errors"] = plugin_errors

            await asyncio.to_thread(self.db.save_crawled_pages, handle.scan_id, pages_records)
            await asyncio.to_thread(self.db.save_findings, handle.scan_id, enriched)
            await asyncio.to_thread(
                self.db.finalize_scan,
                scan_id=handle.scan_id,
                status=status,
                posture_score=summary["posture_score"],
                posture_grade=summary["posture_grade"],
                requests_sent=handle.transport.requests_sent,
                pages_inspected=len(pages_records),
                summary=summary,
                halt_reason=halt_reason,
            )
            await asyncio.to_thread(
                self.db.append_audit_log,
                action=f"SCAN_{status.value}",
                target_host=target.host,
                actor_label=operator_label,
                details={
                    "scan_id": handle.scan_id,
                    "posture_score": summary["posture_score"],
                    "posture_grade": summary["posture_grade"],
                    "requests_sent": handle.transport.requests_sent,
                    "halt_reason": halt_reason,
                    "plugin_errors_count": len(plugin_errors),
                },
            )

            await handle.emit(
                "complete",
                {
                    "scan_id": handle.scan_id,
                    "status": status.value,
                    "posture_score": summary["posture_score"],
                    "posture_grade": summary["posture_grade"],
                    "requests_sent": handle.transport.requests_sent,
                    "pages_inspected": len(pages_records),
                    "severity_counts": summary["severity_counts"],
                    "halt_reason": halt_reason,
                    "plugin_errors": plugin_errors,
                    "module_coverage": module_coverage,
                },
            )
        finally:
            handle.done = True
            self._active.pop(handle.scan_id, None)
