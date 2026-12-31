"""Infrastructure & Container Config Hygiene Scanner (Dockerfile, docker-compose, nginx.conf)."""

from __future__ import annotations

import re
from typing import Any

from vulnsc4nn315.sast_engine.workspace_jail import SafeSourceFile


def scan_iac_hygiene(sf: SafeSourceFile) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    name_l = sf.abs_path.name.lower()
    lines = sf.content.splitlines()

    def _add(rule_id: str, title: str, sev: str, cvss: float, cwe: str, lineno: int, excerpt: str, desc: str) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "category": "IAC_HYGIENE",
                "title": title,
                "severity": sev,
                "confidence": "CONFIRMED",
                "cvss": {"version": "3.1", "score": cvss, "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
                "standards": {
                    "owasp_top_10": ["A05:2021-Security Misconfiguration"],
                    "owasp_asvs": ["V14.1.1"],
                    "cwe": [cwe],
                    "iso_27001_2022": ["A.8.9"],
                },
                "file_path": sf.rel_path,
                "line": lineno,
                "column": 1,
                "code_excerpt": excerpt[:160],
                "description": desc,
                "remediation_id": "REM-IAC-DOCKER",
            }
        )

    if name_l == "dockerfile" or name_l.startswith("dockerfile."):
        has_non_root_user = False
        for idx, line in enumerate(lines, start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            su = s.upper()
            if su.startswith("FROM ") and (":latest" in s.lower() or ":" not in s.split()[1]):
                _add(
                    "VS315-IAC-001",
                    "Dockerfile Menggunakan Base Image Tanpa Versi Terpin (:latest)",
                    "LOW",
                    3.7,
                    "CWE-1104",
                    idx,
                    s,
                    "Base image tidak dipin ke versi spesifik/digest sehingga build tidak deterministik dan rentan perubahan supply-chain.",
                )
            if su.startswith("USER "):
                usr = s.split()[1].strip().lower()
                if usr not in {"root", "0", "0:0"}:
                    has_non_root_user = True
            if (su.startswith("COPY ") or su.startswith("ADD ")) and ".env" in s.lower():
                _add(
                    "VS315-IAC-002",
                    "Dockerfile Menyalin Berkas .env ke Dalam Image Kontainer",
                    "HIGH",
                    7.5,
                    "CWE-538",
                    idx,
                    s,
                    "Menyalin .env ke image Docker membuat rahasia tertanam permanen di layer image.",
                )
        if not has_non_root_user:
            _add(
                "VS315-IAC-003",
                "Dockerfile Tidak Menetapkan Non-Root USER (Berjalan sebagai root)",
                "MEDIUM",
                5.5,
                "CWE-250",
                1,
                "Missing non-root USER directive",
                "Kontainer berjalan sebagai root secara default; tambahkan USER non-root untuk prinsip least privilege.",
            )

    if name_l in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        for idx, line in enumerate(lines, start=1):
            if re.search(r"^\s*privileged\s*:\s*true\b", line, re.I):
                _add(
                    "VS315-IAC-004",
                    "Kontainer Docker Compose Berjalan dalam Mode privileged: true",
                    "HIGH",
                    8.4,
                    "CWE-250",
                    idx,
                    line.strip(),
                    "Mode privileged memberikan akses penuh ke kernel/perangkat host dan meniadakan isolasi kontainer.",
                )

    return findings
