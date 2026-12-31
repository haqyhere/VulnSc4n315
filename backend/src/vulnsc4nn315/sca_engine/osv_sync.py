"""OSV.dev Vulnerability Database Sync & Offline Cache Loader for VulnSc4nn315."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from vulnsc4nn315.models import utc_now_iso
from vulnsc4nn315.storage.database import LocalDatabase

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

_ECO_TO_OSV = {
    "npm": "npm",
    "pypi": "PyPI",
    "packagist": "Packagist",
    "go": "Go",
}

_OSV_TO_ECO = {
    "npm": "npm",
    "pypi": "pypi",
    "packagist": "packagist",
    "go": "go",
}

_DEFAULT_WATCHLIST: list[dict[str, str]] = [
    {"ecosystem": "pypi", "name": "django"},
    {"ecosystem": "pypi", "name": "flask"},
    {"ecosystem": "pypi", "name": "fastapi"},
    {"ecosystem": "pypi", "name": "jinja2"},
    {"ecosystem": "pypi", "name": "pyyaml"},
    {"ecosystem": "pypi", "name": "requests"},
    {"ecosystem": "pypi", "name": "urllib3"},
    {"ecosystem": "pypi", "name": "pillow"},
    {"ecosystem": "npm", "name": "express"},
    {"ecosystem": "npm", "name": "axios"},
    {"ecosystem": "npm", "name": "lodash"},
    {"ecosystem": "npm", "name": "jsonwebtoken"},
    {"ecosystem": "go", "name": "golang.org/x/net"},
]


def _severity_from_osv(vuln: dict[str, Any]) -> tuple[str, float]:
    """Derive (severity_label, numeric_cvss) from OSV database_specific or severity array."""
    db_spec = vuln.get("database_specific") or {}
    sev_str = str(db_spec.get("severity") or "").upper()
    if sev_str == "MODERATE":
        sev_str = "MEDIUM"

    score = 0.0
    for item in vuln.get("severity") or []:
        raw_score = str(item.get("score") or "")
        try:
            score = max(score, float(raw_score))
        except ValueError:
            pass

    if not sev_str:
        if score >= 9.0:
            sev_str = "CRITICAL"
        elif score >= 7.0:
            sev_str = "HIGH"
        elif score >= 4.0:
            sev_str = "MEDIUM"
        elif score > 0.0:
            sev_str = "LOW"
        else:
            sev_str = "MEDIUM"

    if score <= 0.0:
        score = {"CRITICAL": 9.5, "HIGH": 7.8, "MEDIUM": 5.8, "LOW": 3.5, "INFO": 0.0}.get(sev_str, 5.8)

    return sev_str, score


def normalize_osv_vuln(vuln: dict[str, Any], default_eco: str = "", default_pkg: str = "") -> list[dict[str, Any]]:
    """Normalize one OSV vulnerability JSON object into osv_kev_cache records."""
    osv_id = str(vuln.get("id") or "").strip()
    if not osv_id:
        return []
    aliases = [str(a) for a in (vuln.get("aliases") or []) if str(a).startswith("CVE-")]
    cve_id = aliases[0] if aliases else osv_id
    sev, cvss_score = _severity_from_osv(vuln)
    summary = str(vuln.get("summary") or vuln.get("details") or f"Advisory {cve_id}").strip().splitlines()[0][:400]
    now = utc_now_iso()

    records: list[dict[str, Any]] = []
    affected_entries = vuln.get("affected") or []
    for aff in affected_entries:
        pkg = aff.get("package") or {}
        eco_raw = str(pkg.get("ecosystem") or default_eco).lower()
        eco = _OSV_TO_ECO.get(eco_raw, eco_raw)
        pkg_name = str(pkg.get("name") or default_pkg).strip().lower()
        if not eco or not pkg_name:
            continue

        fixed_ver: str | None = None
        affected_spec = ""
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev and ev["fixed"]:
                    fixed_ver = str(ev["fixed"]).lstrip("v")
                    affected_spec = f"<{fixed_ver}"
                    break
            if fixed_ver:
                break

        if not fixed_ver:
            continue

        records.append(
            {
                "id": f"osv:{eco}:{pkg_name}:{cve_id}:{fixed_ver}",
                "source": "OSV",
                "package_name": pkg_name,
                "ecosystem": eco,
                "affected_spec": affected_spec,
                "cve_id": cve_id,
                "severity": sev,
                "cvss_score": cvss_score,
                "is_kev": False,
                "summary": summary,
                "fixed_version": fixed_ver,
                "updated_at": now,
            }
        )

    return records


def import_osv_bundle(bundle_path: str | Path, db: LocalDatabase) -> int:
    """Import OSV JSON entries (either OSV schema objects or pre-normalized cache dicts) offline."""
    path = Path(bundle_path).expanduser().resolve()
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data if isinstance(data, list) else data.get("vulns") or data.get("advisories") or []

    records: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if "affected_spec" in item and "package_name" in item and "cve_id" in item:
            records.append(item)
        else:
            records.extend(normalize_osv_vuln(item))

    return db.upsert_osv_advisories(records)


def sync_osv_cache(
    db: LocalDatabase,
    packages: list[dict[str, str]] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Query OSV.dev API for a package list (or default watchlist) and store results in SQLite cache."""
    targets = packages or _DEFAULT_WATCHLIST
    queries: list[dict[str, Any]] = []
    meta: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for pkg in targets:
        eco_l = str(pkg.get("ecosystem", "")).lower()
        name = str(pkg.get("name", "")).strip()
        osv_eco = _ECO_TO_OSV.get(eco_l)
        if not osv_eco or not name or (eco_l, name.lower()) in seen:
            continue
        seen.add((eco_l, name.lower()))
        queries.append({"package": {"name": name, "ecosystem": osv_eco}})
        meta.append((eco_l, name.lower()))

    if not queries:
        return {"synced": 0, "queried_packages": 0, "stats": db.get_osv_cache_stats()}

    records: list[dict[str, Any]] = []
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(OSV_QUERYBATCH_URL, json={"queries": queries})
        resp.raise_for_status()
        results = resp.json().get("results") or []

        # Collect unique vuln IDs (cap per package to keep sync lightweight & polite)
        vuln_ids: list[tuple[str, str, str]] = []
        seen_ids: set[str] = set()
        for (eco_l, pkg_name), res_item in zip(meta, results):
            for v in (res_item.get("vulns") or [])[:10]:
                vid = str(v.get("id") or "")
                if vid and vid not in seen_ids:
                    seen_ids.add(vid)
                    vuln_ids.append((vid, eco_l, pkg_name))

        for vid, eco_l, pkg_name in vuln_ids:
            try:
                v_resp = client.get(OSV_VULN_URL.format(vuln_id=vid))
                if v_resp.status_code == 200:
                    records.extend(normalize_osv_vuln(v_resp.json(), default_eco=eco_l, default_pkg=pkg_name))
            except Exception:
                continue

    inserted = db.upsert_osv_advisories(records)
    return {
        "synced": inserted,
        "queried_packages": len(queries),
        "stats": db.get_osv_cache_stats(),
    }
