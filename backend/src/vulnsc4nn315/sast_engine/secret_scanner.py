"""Secret & Credential Hygiene Scanner with Entropy Validation & Mandatory Auto-Redaction."""

from __future__ import annotations

import math
import re
from typing import Any

from vulnsc4nn315.sast_engine.workspace_jail import SafeSourceFile

_STRICT_PLACEHOLDERS = ("example", "sample", "dummy", "changeme", "placeholder", "your_", "replace_with", "fake", "mock", "xxxx")
_GENERIC_PLACEHOLDERS = (*_STRICT_PLACEHOLDERS, "insert_here", "12345678")

_SECRET_RULES: list[tuple[str, str, re.Pattern[str], str, float]] = [
    (
        "VS315-SEC-001",
        "Private Cryptographic Key Tertanam di Kode Sumber",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "CRITICAL",
        9.1,
    ),
    (
        "VS315-SEC-002",
        "Hardcoded Cloud / Service API Key (AWS / GitHub / Stripe / Google)",
        re.compile(r"\b(AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,}|sk_live_[0-9a-zA-Z]{20,}|AIza[0-9A-Za-z\-_]{35})\b"),
        "CRITICAL",
        9.1,
    ),
    (
        "VS315-SEC-003",
        "Database Connection URI Mengandung Kata Sandi Eksplisit",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:([^@\s/'\"]{6,})@[^\s'\"]+"),
        "HIGH",
        8.2,
    ),
    (
        "VS315-SEC-004",
        "Potensi Hardcoded Secret / Password Berentropi Tinggi",
        re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|db[_-]?password|access[_-]?token|private[_-]?token)\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-!@#$%^&*]{16,})['\"]"),
        "HIGH",
        7.5,
    ),
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _mask_secret(raw: str) -> str:
    if len(raw) <= 8:
        return f"[REDACTED_LEN_{len(raw)}]"
    return f"{raw[:4]}****...**** (len={len(raw)})"


def scan_secrets(sf: SafeSourceFile) -> list[dict[str, Any]]:
    # Skip lockfiles and documentation samples where hashes are normal
    if sf.rel_path.endswith((".lock", "package-lock.json", "yarn.lock", "go.sum")):
        return []

    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(sf.content.splitlines(), start=1):
        line_l = line.lower()
        for rule_id, title, pat, sev, cvss in _SECRET_RULES:
            m = pat.search(line)
            if not m:
                continue
            secret_val = m.group(1) if m.lastindex else m.group(0)
            ph_list = _STRICT_PLACEHOLDERS if rule_id in {"VS315-SEC-001", "VS315-SEC-002"} else _GENERIC_PLACEHOLDERS
            if any(ph in secret_val.lower() for ph in ph_list):
                continue
            if rule_id == "VS315-SEC-004" and any(ph in line_l for ph in ph_list):
                continue
            # Entropy filter for generic key=value rule (reduces false positives dramatically)
            if rule_id == "VS315-SEC-004" and _shannon_entropy(secret_val) < 3.5:
                continue

            masked_preview = _mask_secret(secret_val)
            findings.append(
                {
                    "rule_id": rule_id,
                    "category": "SECRET_HYGIENE",
                    "title": title,
                    "severity": sev,
                    "confidence": "CONFIRMED" if rule_id != "VS315-SEC-004" else "FIRM",
                    "cvss": {
                        "version": "3.1",
                        "score": cvss,
                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    },
                    "standards": {
                        "owasp_top_10": ["A02:2021-Cryptographic Failures", "A07:2021-Identification and Authentication Failures"],
                        "owasp_asvs": ["V2.10.4", "V6.4.1"],
                        "cwe": ["CWE-798"],
                        "iso_27001_2022": ["A.8.12", "A.8.24"],
                    },
                    "file_path": sf.rel_path,
                    "line": idx,
                    "column": m.start() + 1,
                    # MANDATORY PRIVACY: Never store raw secret value!
                    "code_excerpt": f"Detected secret token: {masked_preview} (raw value automatically redacted)",
                    "description": f"Terdeteksi kredensial/rahasia tertanam secara statis pada berkas '{sf.rel_path}' baris {idx}.",
                    "remediation_id": "REM-SEC-SECRETS",
                }
            )
            break
    return findings
