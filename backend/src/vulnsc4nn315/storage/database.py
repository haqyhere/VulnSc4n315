"""SQLite WAL local database repository with SHA-256 Hash-Chained Audit Log."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from vulnsc4nn315.models import (
    EnrichedFinding,
    ScanProfile,
    ScanStatus,
    TargetTier,
    utc_now_iso,
)

GENESIS_HASH = "0" * 64


class LocalDatabase:
    """Thread-safe local SQLite storage enforcing parameterized queries and append-only audit integrity."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS targets (
                    id TEXT PRIMARY KEY,
                    canonical_origin TEXT UNIQUE NOT NULL,
                    host TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS verifications (
                    id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    method TEXT NOT NULL,
                    token TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verified_at TEXT,
                    expires_at TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    status TEXT NOT NULL,
                    posture_score INTEGER,
                    posture_grade TEXT,
                    requests_sent INTEGER NOT NULL DEFAULT 0,
                    pages_inspected INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    halt_reason TEXT,
                    roe_snapshot_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS crawled_pages (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    content_type TEXT,
                    response_time_ms INTEGER NOT NULL DEFAULT 0,
                    redacted_headers_json TEXT NOT NULL DEFAULT '{}',
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    cvss_vector TEXT NOT NULL,
                    cvss_json TEXT NOT NULL,
                    standards_json TEXT NOT NULL,
                    description TEXT NOT NULL,
                    business_impact TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    remediation_id TEXT NOT NULL,
                    remediation_json TEXT NOT NULL DEFAULT '{}',
                    affected_url TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_host TEXT NOT NULL,
                    actor_label TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS osv_kev_cache (
                    id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    affected_spec TEXT NOT NULL,
                    cve_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    is_kev INTEGER NOT NULL DEFAULT 0,
                    summary TEXT NOT NULL,
                    fixed_version TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS code_scans (
                    id TEXT PRIMARY KEY,
                    workspace_path TEXT NOT NULL,
                    project_name TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    dependencies_count INTEGER NOT NULL DEFAULT 0,
                    posture_score INTEGER NOT NULL DEFAULT 100,
                    posture_grade TEXT NOT NULL DEFAULT 'A+',
                    created_at TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_id);
                CREATE INDEX IF NOT EXISTS idx_verif_target ON verifications(target_id);
                """
            )

    # ---------- Audit Log (SHA-256 Hash Chain) ----------

    @staticmethod
    def _compute_entry_hash(
        prev_hash: str,
        timestamp_utc: str,
        action: str,
        target_host: str,
        actor_label: str,
        details_json: str,
    ) -> str:
        payload = f"{prev_hash}|{timestamp_utc}|{action}|{target_host}|{actor_label}|{details_json}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append_audit_log(
        self,
        action: str,
        target_host: str,
        actor_label: str = "local-operator",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = utc_now_iso()
        details_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else GENESIS_HASH
            entry_hash = self._compute_entry_hash(
                prev_hash, ts, action, target_host, actor_label, details_json
            )
            cur = conn.execute(
                """
                INSERT INTO audit_logs (timestamp_utc, action, target_host, actor_label, details_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, action, target_host, actor_label, details_json, prev_hash, entry_hash),
            )
            return {
                "id": cur.lastrowid,
                "timestamp_utc": ts,
                "action": action,
                "target_host": target_host,
                "actor_label": actor_label,
                "details": details or {},
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (min(limit, 500),)
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "timestamp_utc": r["timestamp_utc"],
                    "action": r["action"],
                    "target_host": r["target_host"],
                    "actor_label": r["actor_label"],
                    "details": json.loads(r["details_json"]),
                    "prev_hash": r["prev_hash"],
                    "entry_hash": r["entry_hash"],
                }
                for r in rows
            ]

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
            expected_prev = GENESIS_HASH
            for r in rows:
                if r["prev_hash"] != expected_prev:
                    return {
                        "valid": False,
                        "total_entries": len(rows),
                        "broken_at_id": r["id"],
                        "reason": "prev_hash mismatch",
                    }
                recomputed = self._compute_entry_hash(
                    r["prev_hash"],
                    r["timestamp_utc"],
                    r["action"],
                    r["target_host"],
                    r["actor_label"],
                    r["details_json"],
                )
                if recomputed != r["entry_hash"]:
                    return {
                        "valid": False,
                        "total_entries": len(rows),
                        "broken_at_id": r["id"],
                        "reason": "entry_hash tampered",
                    }
                expected_prev = r["entry_hash"]
            return {
                "valid": True,
                "total_entries": len(rows),
                "head_hash": expected_prev if rows else GENESIS_HASH,
            }

    # ---------- Targets & Verifications ----------

    def upsert_target(self, canonical_origin: str, host: str, tier: TargetTier) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM targets WHERE canonical_origin = ?", (canonical_origin,)
            ).fetchone()
            if existing:
                if existing["tier"] != tier.value:
                    conn.execute(
                        "UPDATE targets SET tier = ? WHERE id = ?", (tier.value, existing["id"])
                    )
                return dict(existing) | {"tier": tier.value}
            tid = f"tgt_{uuid.uuid4().hex[:12]}"
            now = utc_now_iso()
            conn.execute(
                "INSERT INTO targets (id, canonical_origin, host, tier, created_at) VALUES (?, ?, ?, ?, ?)",
                (tid, canonical_origin, host, tier.value, now),
            )
            return {
                "id": tid,
                "canonical_origin": canonical_origin,
                "host": host,
                "tier": tier.value,
                "created_at": now,
            }

    def list_targets(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT t.*,
                       (SELECT v.status FROM verifications v WHERE v.target_id = t.id ORDER BY v.created_at DESC LIMIT 1) AS latest_verif_status,
                       (SELECT v.expires_at FROM verifications v WHERE v.target_id = t.id ORDER BY v.created_at DESC LIMIT 1) AS latest_verif_expires
                FROM targets t
                ORDER BY t.created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def create_verification(
        self, target_id: str, token: str, method: str = "PENDING"
    ) -> dict[str, Any]:
        vid = f"ver_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verifications (id, target_id, method, token, status, created_at)
                VALUES (?, ?, ?, ?, 'PENDING', ?)
                """,
                (vid, target_id, method, token, now),
            )
            return {
                "id": vid,
                "target_id": target_id,
                "method": method,
                "token": token,
                "status": "PENDING",
                "created_at": now,
            }

    def get_verification(self, verification_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT v.*, t.canonical_origin, t.host, t.tier
                FROM verifications v
                JOIN targets t ON t.id = v.target_id
                WHERE v.id = ?
                """,
                (verification_id,),
            ).fetchone()
            return dict(row) if row else None

    def mark_verification_verified(
        self, verification_id: str, method: str, verified_at: str, expires_at: str
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE verifications
                SET status = 'VERIFIED', method = ?, verified_at = ?, expires_at = ?
                WHERE id = ?
                """,
                (method, verified_at, expires_at, verification_id),
            )

    def get_active_verification(self, target_id: str, now_iso: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM verifications
                WHERE target_id = ? AND status = 'VERIFIED' AND expires_at > ?
                ORDER BY verified_at DESC LIMIT 1
                """,
                (target_id, now_iso),
            ).fetchone()
            return dict(row) if row else None

    # ---------- Scans, Pages, & Findings ----------

    def create_scan(
        self,
        target_id: str,
        profile: ScanProfile,
        roe_snapshot: dict[str, Any],
    ) -> str:
        scan_id = f"scn_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, target_id, profile, status, started_at, roe_snapshot_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    target_id,
                    profile.value,
                    ScanStatus.RUNNING.value,
                    now,
                    json.dumps(roe_snapshot, ensure_ascii=False),
                ),
            )
        return scan_id

    def finalize_scan(
        self,
        scan_id: str,
        status: ScanStatus,
        posture_score: int | None,
        posture_grade: str | None,
        requests_sent: int,
        pages_inspected: int,
        summary: dict[str, Any],
        halt_reason: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE scans
                SET status = ?, posture_score = ?, posture_grade = ?,
                    requests_sent = ?, pages_inspected = ?, finished_at = ?,
                    halt_reason = ?, summary_json = ?
                WHERE id = ?
                """,
                (
                    status.value,
                    posture_score,
                    posture_grade,
                    requests_sent,
                    pages_inspected,
                    now,
                    halt_reason,
                    json.dumps(summary, ensure_ascii=False),
                    scan_id,
                ),
            )

    def save_crawled_pages(self, scan_id: str, pages: list[dict[str, Any]]) -> None:
        with self._lock, self._connect() as conn:
            for p in pages:
                conn.execute(
                    """
                    INSERT INTO crawled_pages (id, scan_id, url, status_code, content_type, response_time_ms, redacted_headers_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"pg_{uuid.uuid4().hex[:12]}",
                        scan_id,
                        p["url"],
                        int(p.get("status_code", 0)),
                        p.get("content_type", ""),
                        int(p.get("response_time_ms", 0)),
                        json.dumps(p.get("redacted_headers", {}), ensure_ascii=False),
                    ),
                )

    def save_findings(self, scan_id: str, findings: list[EnrichedFinding]) -> None:
        with self._lock, self._connect() as conn:
            for f in findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, scan_id, rule_id, domain, title, status, severity, confidence,
                        cvss_score, cvss_vector, cvss_json, standards_json,
                        description, business_impact, evidence_json,
                        remediation_id, remediation_json, affected_url
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.finding_id,
                        scan_id,
                        f.rule_id,
                        f.domain.value,
                        f.title,
                        f.status,
                        f.severity.value,
                        f.confidence.value,
                        f.cvss.score,
                        f.cvss.vector,
                        f.cvss.model_dump_json(),
                        f.standards.model_dump_json(),
                        f.description,
                        f.business_impact,
                        f.evidence.model_dump_json(),
                        f.remediation_id,
                        json.dumps(f.remediation, ensure_ascii=False),
                        f.affected_url,
                    ),
                )

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.*, t.canonical_origin, t.host, t.tier
                FROM scans s
                JOIN targets t ON t.id = s.target_id
                ORDER BY s.started_at DESC
                LIMIT ?
                """,
                (min(limit, 200),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["summary"] = json.loads(d.pop("summary_json", "{}") or "{}")
                d["roe_snapshot"] = json.loads(d.pop("roe_snapshot_json", "{}") or "{}")
                out.append(d)
            return out

    def get_scan_detail(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, t.canonical_origin, t.host, t.tier
                FROM scans s
                JOIN targets t ON t.id = s.target_id
                WHERE s.id = ?
                """,
                (scan_id,),
            ).fetchone()
            if not row:
                return None
            scan = dict(row)
            scan["summary"] = json.loads(scan.pop("summary_json", "{}") or "{}")
            scan["roe_snapshot"] = json.loads(scan.pop("roe_snapshot_json", "{}") or "{}")

            finding_rows = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY cvss_score DESC, rule_id ASC",
                (scan_id,),
            ).fetchall()
            findings = []
            for fr in finding_rows:
                findings.append(
                    {
                        "finding_id": fr["id"],
                        "rule_id": fr["rule_id"],
                        "domain": fr["domain"],
                        "title": fr["title"],
                        "status": fr["status"],
                        "severity": fr["severity"],
                        "confidence": fr["confidence"],
                        "cvss": json.loads(fr["cvss_json"]),
                        "standards": json.loads(fr["standards_json"]),
                        "description": fr["description"],
                        "business_impact": fr["business_impact"],
                        "evidence": json.loads(fr["evidence_json"]),
                        "remediation_id": fr["remediation_id"],
                        "remediation": json.loads(fr["remediation_json"]),
                        "affected_url": fr["affected_url"],
                    }
                )

            page_rows = conn.execute(
                "SELECT * FROM crawled_pages WHERE scan_id = ? ORDER BY url ASC", (scan_id,)
            ).fetchall()
            pages = [
                {
                    "url": pr["url"],
                    "status_code": pr["status_code"],
                    "content_type": pr["content_type"],
                    "response_time_ms": pr["response_time_ms"],
                    "redacted_headers": json.loads(pr["redacted_headers_json"]),
                }
                for pr in page_rows
            ]

            scan["findings"] = findings
            scan["pages"] = pages
            return scan

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    # ---------- Local SAST & SCA Code Scans (Engine #2 — v1.1) ----------

    def save_code_scan(self, result: dict[str, Any]) -> str:
        cs_id = f"cscn_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        stored = {"id": cs_id, "created_at": now, **result}
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO code_scans (
                    id, workspace_path, project_name, files_scanned, dependencies_count,
                    posture_score, posture_grade, created_at, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cs_id,
                    result["workspace_path"],
                    result["project_name"],
                    int(result.get("files_scanned", 0)),
                    int(result.get("dependencies_count", 0)),
                    int(result.get("posture_score", 100)),
                    str(result.get("posture_grade", "A+")),
                    now,
                    json.dumps(stored, ensure_ascii=False),
                ),
            )
        return cs_id

    def list_code_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, workspace_path, project_name, files_scanned, dependencies_count,
                       posture_score, posture_grade, created_at, result_json
                FROM code_scans ORDER BY created_at DESC LIMIT ?
                """,
                (min(limit, 200),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                parsed = json.loads(d.pop("result_json", "{}") or "{}")
                d["severity_counts"] = parsed.get("severity_counts", {})
                out.append(d)
            return out

    def get_code_scan_detail(self, code_scan_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT result_json FROM code_scans WHERE id = ?", (code_scan_id,)
            ).fetchone()
            return json.loads(row["result_json"]) if row else None

    def delete_code_scan(self, code_scan_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM code_scans WHERE id = ?", (code_scan_id,))
            return cur.rowcount > 0

    # ---------- Offline OSV / CVE Advisory Cache ----------

    def upsert_osv_advisories(self, records: list[dict[str, Any]]) -> int:
        """Insert or update normalized OSV/CVE advisories in the local offline SQLite cache."""
        if not records:
            return 0
        now = utc_now_iso()
        count = 0
        with self._lock, self._connect() as conn:
            for rec in records:
                adv_id = str(rec.get("id") or f"{rec['ecosystem']}:{rec['package_name'].lower()}:{rec['cve_id']}")
                conn.execute(
                    """
                    INSERT INTO osv_kev_cache (
                        id, source, package_name, ecosystem, affected_spec,
                        cve_id, severity, cvss_score, is_kev, summary, fixed_version, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        source=excluded.source,
                        affected_spec=excluded.affected_spec,
                        severity=excluded.severity,
                        cvss_score=excluded.cvss_score,
                        is_kev=excluded.is_kev,
                        summary=excluded.summary,
                        fixed_version=excluded.fixed_version,
                        updated_at=excluded.updated_at
                    """,
                    (
                        adv_id,
                        str(rec.get("source", "OSV")),
                        str(rec["package_name"]).lower(),
                        str(rec["ecosystem"]).lower(),
                        str(rec.get("affected_spec", "")),
                        str(rec["cve_id"]),
                        str(rec.get("severity", "MEDIUM")).upper(),
                        float(rec.get("cvss_score", 5.0)),
                        1 if rec.get("is_kev") else 0,
                        str(rec.get("summary", ""))[:500],
                        rec.get("fixed_version"),
                        str(rec.get("updated_at") or now),
                    ),
                )
                count += 1
        return count

    def list_osv_advisories(
        self, ecosystem: str | None = None, package_name: str | None = None
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            clauses: list[str] = []
            params: list[Any] = []
            if ecosystem:
                clauses.append("ecosystem = ?")
                params.append(ecosystem.lower())
            if package_name:
                clauses.append("package_name = ?")
                params.append(package_name.lower())
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM osv_kev_cache {where} ORDER BY cvss_score DESC, cve_id ASC",
                tuple(params),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_osv_cache_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS total, MAX(updated_at) AS last_updated FROM osv_kev_cache"
            ).fetchone()
            return {
                "total_advisories": int(row["total"]) if row else 0,
                "last_updated": row["last_updated"] if row else None,
            }
