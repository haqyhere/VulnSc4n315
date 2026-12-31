"""Software Composition Analysis (SCA) Lockfile/Manifest Scanner & CycloneDX 1.5 SBOM Generator."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from vulnsc4nn315 import __version__
from vulnsc4nn315.models import utc_now_iso
from vulnsc4nn315.sast_engine.workspace_jail import SafeSourceFile

# Curated offline OSV/CVE/CISA-KEV dependency advisory catalog
# (ecosystem, package_lower, max_vuln_exclusive, cve_id, severity, cvss, is_kev, fixed_ver, summary)
_SCA_ADVISORIES: list[tuple[str, str, tuple[int, ...], str, str, float, bool, str, str]] = [
    ("npm", "lodash", (4, 17, 21), "CVE-2021-23337", "HIGH", 7.2, False, "4.17.21", "Lodash Command Injection / Prototype Pollution."),
    ("npm", "axios", (1, 6, 0), "CVE-2023-45857", "MEDIUM", 6.5, False, "1.6.0", "Axios XSRF-TOKEN exposure to third-party hosts."),
    ("npm", "express", (4, 19, 2), "CVE-2024-29041", "MEDIUM", 6.1, False, "4.19.2", "Express.js Open Redirect via malformed URL."),
    ("npm", "jsonwebtoken", (9, 0, 0), "CVE-2022-23529", "HIGH", 7.6, False, "9.0.0", "jsonwebtoken improper secretOrPublicKey validation."),
    ("npm", "minimist", (1, 2, 6), "CVE-2021-44906", "CRITICAL", 9.8, False, "1.2.6", "minimist Prototype Pollution vulnerability."),
    ("npm", "jquery", (3, 5, 0), "CVE-2020-11022", "MEDIUM", 6.1, False, "3.5.0", "jQuery DOM XSS in htmlPrefilter."),
    ("pypi", "django", (4, 2, 11), "CVE-2024-27351", "HIGH", 7.5, False, "4.2.11", "Django ReDoS in Truncator.words()."),
    ("pypi", "flask", (2, 3, 2), "CVE-2023-30861", "HIGH", 7.5, False, "2.3.2", "Flask session cookie caching vulnerability."),
    ("pypi", "pyyaml", (5, 4, 0), "CVE-2020-14343", "CRITICAL", 9.8, True, "6.0.1", "PyYAML arbitrary code execution via full_load (KEV-class)."),
    ("pypi", "pillow", (10, 2, 0), "CVE-2023-50447", "HIGH", 8.1, False, "10.2.0", "Pillow arbitrary code execution via ImageMath.eval."),
    ("pypi", "urllib3", (2, 0, 7), "CVE-2023-45803", "MEDIUM", 4.2, False, "2.0.7", "urllib3 request body not stripped on cross-origin redirect."),
    ("pypi", "jinja2", (3, 1, 4), "CVE-2024-34064", "MEDIUM", 6.1, False, "3.1.4", "Jinja2 HTML attribute injection via xmlattr filter."),
    ("pypi", "requests", (2, 31, 0), "CVE-2023-32681", "MEDIUM", 6.1, False, "2.31.0", "Requests Proxy-Authorization header leak on redirect."),
    ("packagist", "laravel/framework", (10, 48, 0), "CVE-2024-29291", "MEDIUM", 5.3, False, "10.48.0", "Laravel security hardening advisory."),
    ("go", "golang.org/x/net", (0, 23, 0), "CVE-2023-45288", "HIGH", 7.5, False, "0.23.0", "Go HTTP/2 CONTINUATION flood DoS."),
]

_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*(?:==|~=)\s*([0-9][0-9A-Za-z._-]*)")
_GO_REQ_RE = re.compile(r"^\s*([a-zA-Z0-9._/-]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)")


def _parse_ver(v: str) -> tuple[int, ...]:
    cleaned = v.lstrip("^~>=<v ")
    nums = [int(x) for x in re.findall(r"\d+", cleaned)]
    return tuple(nums[:3]) if nums else (0, 0, 0)


def extract_dependencies(files: list[SafeSourceFile]) -> list[dict[str, str]]:
    """Extract (ecosystem, name, version, source_file) statically from manifest/lockfiles."""
    deps: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(eco: str, name: str, version: str, src: str) -> None:
        key = (eco, name.lower(), version)
        if key not in seen and version:
            seen.add(key)
            deps.append({"ecosystem": eco, "name": name, "version": version, "source_file": src})

    for sf in files:
        fname = sf.abs_path.name.lower()
        if fname == "package.json":
            try:
                data = json.loads(sf.content)
                for sec in ("dependencies", "devDependencies"):
                    for pkg, ver in (data.get(sec) or {}).items():
                        if isinstance(ver, str):
                            _add("npm", pkg, ver.lstrip("^~ "), sf.rel_path)
            except Exception:
                pass
        elif fname == "package-lock.json":
            try:
                data = json.loads(sf.content)
                for pkg, info in (data.get("dependencies") or {}).items():
                    if isinstance(info, dict) and info.get("version"):
                        _add("npm", pkg, str(info["version"]), sf.rel_path)
            except Exception:
                pass
        elif fname == "requirements.txt" or fname.endswith("-requirements.txt"):
            for ln in sf.content.splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                m = _REQ_LINE_RE.match(s)
                if m:
                    _add("pypi", m.group(1), m.group(2), sf.rel_path)
        elif fname == "composer.lock":
            try:
                data = json.loads(sf.content)
                for pkg in (data.get("packages") or []):
                    if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
                        _add("packagist", str(pkg["name"]), str(pkg["version"]).lstrip("v"), sf.rel_path)
            except Exception:
                pass
        elif fname == "go.mod":
            for ln in sf.content.splitlines():
                m = _GO_REQ_RE.match(ln)
                if m:
                    _add("go", m.group(1), m.group(2), sf.rel_path)

    return deps


def match_sca_vulnerabilities(deps: list[dict[str, str]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for d in deps:
        eco = d["ecosystem"]
        name_l = d["name"].lower()
        vt = _parse_ver(d["version"])
        if vt == (0, 0, 0):
            continue
        for adv_eco, adv_pkg, max_excl, cve_id, sev, cvss, is_kev, fixed_ver, summary in _SCA_ADVISORIES:
            if adv_eco == eco and adv_pkg == name_l and vt < max_excl:
                findings.append(
                    {
                        "rule_id": f"VS315-SCA-{cve_id}",
                        "category": "SCA_DEPENDENCY",
                        "title": f"Dependensi Rentan: {d['name']} {d['version']} ({cve_id}){' [CISA KEV]' if is_kev else ''}",
                        "severity": sev,
                        "confidence": "CONFIRMED",
                        "cvss": {
                            "version": "3.1",
                            "score": cvss,
                            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        },
                        "standards": {
                            "owasp_top_10": ["A06:2021-Vulnerable and Outdated Components"],
                            "owasp_asvs": ["V14.2.1"],
                            "cwe": ["CWE-1104"],
                            "iso_27001_2022": ["A.8.8"],
                        },
                        "file_path": d["source_file"],
                        "line": 1,
                        "column": 1,
                        "code_excerpt": f"{eco}: {d['name']}=={d['version']} -> Upgrade to >= {fixed_ver}",
                        "description": f"{summary} Versi aman yang direkomendasikan: >= {fixed_ver}.",
                        "package_name": d["name"],
                        "ecosystem": eco,
                        "installed_version": d["version"],
                        "fixed_version": fixed_ver,
                        "cve_id": cve_id,
                        "is_kev": is_kev,
                        "remediation_id": "REM-SCA-UPGRADE",
                    }
                )
    return findings


def export_cyclonedx_sbom(project_name: str, deps: list[dict[str, str]]) -> str:
    """Generate a CycloneDX 1.5 JSON Software Bill of Materials (SBOM)."""
    purl_prefix = {"npm": "pkg:npm", "pypi": "pkg:pypi", "packagist": "pkg:composer", "go": "pkg:golang"}
    components = []
    for d in deps:
        pref = purl_prefix.get(d["ecosystem"], "pkg:generic")
        components.append(
            {
                "type": "library",
                "name": d["name"],
                "version": d["version"],
                "purl": f"{pref}/{d['name']}@{d['version']}",
                "properties": [{"name": "vulnsc4nn315:source_file", "value": d["source_file"]}],
            }
        )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "tools": [{"vendor": "VulnSc4nn315", "name": "VulnSc4nn315-SCA", "version": __version__}],
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }
    return json.dumps(sbom, indent=2, ensure_ascii=False)
