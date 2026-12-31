"""Multi-Language Static SAST Scanner (JS/TS, PHP, Go) — Linear-Time ReDoS-Safe Rules."""

from __future__ import annotations

import re
from typing import Any

from vulnsc4nn315.sast_engine.workspace_jail import SafeSourceFile

# Each rule: (rule_id, extensions, pattern, title, severity, cvss, cwe, owasp, asvs, desc, rem_id)
_MULTI_LANG_RULES: list[tuple[str, tuple[str, ...], re.Pattern[str], str, str, float, list[str], list[str], list[str], str, str]] = [
    (
        "VS315-SAST-001",
        (".js", ".ts", ".jsx", ".tsx", ".mjs"),
        re.compile(r"\b(?:query|execute)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`"),
        "Potensi SQL Injection pada Template Literal JS/TS",
        "CRITICAL",
        9.8,
        ["CWE-89"],
        ["A03:2021-Injection"],
        ["V5.3.4"],
        "Interpolasi template literal (${...}) di dalam kueri SQL membuka celah SQL Injection. Gunakan parameterized placeholders ($1 / ?).",
        "REM-SAST-SQLI",
    ),
    (
        "VS315-SAST-001",
        (".php",),
        re.compile(r"\b(?:mysqli_query|mysql_query|->query)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)\b"),
        "Potensi SQL Injection Langsung dari Superglobal PHP",
        "CRITICAL",
        9.8,
        ["CWE-89"],
        ["A03:2021-Injection"],
        ["V5.3.4"],
        "Input langsung dari $_GET/$_POST digabungkan ke kueri SQL tanpa PDO prepared statements.",
        "REM-SAST-SQLI",
    ),
    (
        "VS315-SAST-002",
        (".js", ".ts", ".jsx", ".tsx"),
        re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()"),
        "Unsafe DOM XSS Sink (innerHTML / dangerouslySetInnerHTML / document.write)",
        "HIGH",
        7.4,
        ["CWE-79"],
        ["A03:2021-Injection"],
        ["V5.3.3"],
        "Menyisipkan HTML mentah ke DOM berisiko DOM XSS. Gunakan textContent atau sanitasi dengan DOMPurify.",
        "REM-SAST-XSS",
    ),
    (
        "VS315-SAST-002",
        (".php", ".blade.php"),
        re.compile(r"\{!!\s*\$[a-zA-Z0-9_>-]+\s*!!\}"),
        "Unescaped Blade Output ({!! $var !!}) Berisiko XSS",
        "HIGH",
        7.4,
        ["CWE-79"],
        ["A03:2021-Injection"],
        ["V5.3.3"],
        "Sintaks {!! ... !!} menonaktifkan HTML escaping Laravel Blade. Gunakan {{ ... }}.",
        "REM-SAST-XSS",
    ),
    (
        "VS315-SAST-003",
        (".js", ".ts", ".mjs"),
        re.compile(r"\b(?:child_process\.exec|execSync)\s*\("),
        "Risiko OS Command Injection (child_process.exec / execSync)",
        "HIGH",
        8.6,
        ["CWE-78"],
        ["A03:2021-Injection"],
        ["V5.3.8"],
        "Gunakan execFile() atau spawn() dengan array argumen tanpa shell alih-alih exec().",
        "REM-SAST-CMDI",
    ),
    (
        "VS315-SAST-003",
        (".php",),
        re.compile(r"\b(?:shell_exec|passthru|system|exec)\s*\([^)]*\$"),
        "Risiko OS Command Injection PHP (shell_exec / system / exec)",
        "CRITICAL",
        9.8,
        ["CWE-78"],
        ["A03:2021-Injection"],
        ["V5.3.8"],
        "Eksekusi perintah OS menggunakan variabel dinamis berisiko Command Injection.",
        "REM-SAST-CMDI",
    ),
    (
        "VS315-SAST-006",
        (".js", ".ts", ".jsx", ".tsx", ".mjs"),
        re.compile(r"(?:\beval\s*\(|new\s+Function\s*\()"),
        "Dynamic Code Execution (eval / new Function)",
        "HIGH",
        8.1,
        ["CWE-94"],
        ["A03:2021-Injection"],
        ["V5.2.4"],
        "eval() dan new Function() mengeksekusi string sebagai kode JavaScript dan melanggar CSP ketat.",
        "REM-SAST-DESER",
    ),
    (
        "VS315-SAST-006",
        (".php",),
        re.compile(r"\bunserialize\s*\([^)]*\$"),
        "Unsafe PHP Deserialization (unserialize)",
        "CRITICAL",
        9.8,
        ["CWE-502"],
        ["A08:2021-Software and Data Integrity Failures"],
        ["V5.5.3"],
        "unserialize() pada data tak tepercaya memungkinkan PHP Object Injection. Gunakan json_decode().",
        "REM-SAST-DESER",
    ),
    (
        "VS315-SAST-009",
        (".js", ".ts", ".mjs"),
        re.compile(r"rejectUnauthorized\s*:\s*false"),
        "Verifikasi Sertifikat TLS Dinonaktifkan (rejectUnauthorized: false)",
        "HIGH",
        7.4,
        ["CWE-295"],
        ["A02:2021-Cryptographic Failures"],
        ["V9.2.1"],
        "Menonaktifkan rejectUnauthorized membuka koneksi HTTPS terhadap serangan MITM.",
        "REM-SAST-CONFIG",
    ),
    (
        "VS315-SAST-009",
        (".go",),
        re.compile(r"InsecureSkipVerify\s*:\s*true"),
        "Verifikasi Sertifikat TLS Go Dinonaktifkan (InsecureSkipVerify: true)",
        "HIGH",
        7.4,
        ["CWE-295"],
        ["A02:2021-Cryptographic Failures"],
        ["V9.2.1"],
        "InsecureSkipVerify: true menonaktifkan validasi rantai sertifikat TLS.",
        "REM-SAST-CONFIG",
    ),
]


def scan_multi_lang_sast(sf: SafeSourceFile) -> list[dict[str, Any]]:
    rel_l = sf.rel_path.lower()
    applicable = [r for r in _MULTI_LANG_RULES if rel_l.endswith(r[1])]
    if not applicable:
        return []

    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(sf.content.splitlines(), start=1):
        stripped = line.strip()
        # Skip single-line comments to reduce false positives
        if stripped.startswith(("//", "#", "/*", "*")):
            continue
        for rule_id, _, pat, title, sev, cvss, cwe, owasp, asvs, desc, rem_id in applicable:
            m = pat.search(line)
            if m:
                findings.append(
                    {
                        "rule_id": rule_id,
                        "category": "SAST_MULTI_LANG",
                        "title": title,
                        "severity": sev,
                        "confidence": "FIRM",
                        "cvss": {
                            "version": "3.1",
                            "score": cvss,
                            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        },
                        "standards": {
                            "owasp_top_10": owasp,
                            "owasp_asvs": asvs,
                            "cwe": cwe,
                            "iso_27001_2022": ["A.8.28"],
                        },
                        "file_path": sf.rel_path,
                        "line": idx,
                        "column": m.start() + 1,
                        "code_excerpt": stripped[:180],
                        "description": desc,
                        "remediation_id": rem_id,
                    }
                )
    return findings
