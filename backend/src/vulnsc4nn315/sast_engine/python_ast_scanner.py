"""Python AST Static Security Analyzer (Zero Code Execution, High-Precision AST Rules)."""

from __future__ import annotations

import ast
from typing import Any

from vulnsc4nn315.sast_engine.workspace_jail import SafeSourceFile

_SQL_CALL_NAMES = {"execute", "executemany", "raw", "executescript"}
_SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}
_HTTP_CLIENT_CALLS = {"get", "post", "put", "delete", "head", "request", "patch"}


def _get_call_name(node: ast.Call) -> tuple[str, str]:
    """Return (owner_or_empty, func_name)."""
    fn = node.func
    if isinstance(fn, ast.Name):
        return "", fn.id
    if isinstance(fn, ast.Attribute):
        owner = fn.value.id if isinstance(fn.value, ast.Name) else ""
        return owner, fn.attr
    return "", ""


def _is_dynamic_sql_arg(arg: ast.expr) -> bool:
    """Detect f-string, % formatting, .format(), or + string concatenation on SQL queries."""
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        return True
    return False


def _line_excerpt(lines: list[str], lineno: int) -> str:
    idx = max(0, lineno - 1)
    if idx < len(lines):
        return lines[idx].strip()[:180]
    return ""


def scan_python_ast(sf: SafeSourceFile) -> list[dict[str, Any]]:
    if not sf.rel_path.endswith(".py"):
        return []
    try:
        tree = ast.parse(sf.content, filename=sf.rel_path)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    lines = sf.content.splitlines()

    def _add(
        rule_id: str,
        title: str,
        severity: str,
        cvss_score: float,
        cvss_vector: str,
        cwe: list[str],
        owasp: list[str],
        asvs: list[str],
        lineno: int,
        col: int,
        description: str,
        remediation_id: str,
    ) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "category": "SAST_PYTHON_AST",
                "title": title,
                "severity": severity,
                "confidence": "CONFIRMED",
                "cvss": {"version": "3.1", "score": cvss_score, "vector": cvss_vector},
                "standards": {
                    "owasp_top_10": owasp,
                    "owasp_asvs": asvs,
                    "cwe": cwe,
                    "iso_27001_2022": ["A.8.28"],
                },
                "file_path": sf.rel_path,
                "line": lineno,
                "column": col + 1,
                "code_excerpt": _line_excerpt(lines, lineno),
                "description": description,
                "remediation_id": remediation_id,
            }
        )

    for node in ast.walk(tree):
        # VS315-SAST-009: DEBUG = True assignment
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if (
                    isinstance(tgt, ast.Name)
                    and tgt.id == "DEBUG"
                    and isinstance(node.value, ast.Constant)
                    and node.value.value is True
                ):
                    _add(
                        "VS315-SAST-009",
                        "Mode DEBUG Diaktifkan Secara Permanen (DEBUG = True)",
                        "MEDIUM",
                        5.3,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        ["CWE-489"],
                        ["A05:2021-Security Misconfiguration"],
                        ["V14.3.2"],
                        node.lineno,
                        node.col_offset,
                        "Konstanta DEBUG = True dapat membocorkan stack trace, konfigurasi, dan variabel lingkungan di produksi.",
                        "REM-SAST-CONFIG",
                    )

        if not isinstance(node, ast.Call):
            continue

        owner, name = _get_call_name(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # VS315-SAST-001: SQL Injection via dynamic string construction
        if name in _SQL_CALL_NAMES and node.args and _is_dynamic_sql_arg(node.args[0]):
            _add(
                "VS315-SAST-001",
                f"Potensi SQL Injection pada Pemanggilan {name}()",
                "CRITICAL",
                9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                ["CWE-89"],
                ["A03:2021-Injection"],
                ["V5.3.4"],
                node.lineno,
                node.col_offset,
                f"Kueri SQL pada {name}() disusun dengan penggabungan/interpolasi string dinamis alih-alih parameterized query.",
                "REM-SAST-SQLI",
            )

        # VS315-SAST-002: Django/Jinja mark_safe with dynamic arg
        if name == "mark_safe" and node.args and not isinstance(node.args[0], ast.Constant):
            _add(
                "VS315-SAST-002",
                "Potensi XSS via mark_safe() dengan Input Dinamis",
                "HIGH",
                7.4,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N",
                ["CWE-79"],
                ["A03:2021-Injection"],
                ["V5.3.3"],
                node.lineno,
                node.col_offset,
                "Penggunaan mark_safe() menonaktifkan auto-escaping template terhadap data dinamis.",
                "REM-SAST-XSS",
            )

        # VS315-SAST-003: OS Command Injection
        if (owner == "os" and name in {"system", "popen"}) or (
            name in _SUBPROCESS_FUNCS
            and isinstance(kw_map.get("shell"), ast.Constant)
            and kw_map["shell"].value is True
        ):
            _add(
                "VS315-SAST-003",
                f"Risiko OS Command Injection ({owner + '.' if owner else ''}{name} / shell=True)",
                "CRITICAL",
                9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                ["CWE-78"],
                ["A03:2021-Injection"],
                ["V5.3.8"],
                node.lineno,
                node.col_offset,
                "Eksekusi perintah melalui shell (os.system atau subprocess dengan shell=True) berisiko tinggi Command Injection.",
                "REM-SAST-CMDI",
            )

        # VS315-SAST-006: Unsafe Deserialization & Dynamic Eval
        if (owner in {"pickle", "_pickle", "cPickle"} and name in {"load", "loads"}) or (
            owner == "" and name in {"eval", "exec"}
        ):
            _add(
                "VS315-SAST-006",
                f"Eksekusi Kode / Deserialisasi Tidak Aman ({owner + '.' if owner else ''}{name})",
                "CRITICAL",
                9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                ["CWE-502", "CWE-94"],
                ["A08:2021-Software and Data Integrity Failures"],
                ["V5.5.3"],
                node.lineno,
                node.col_offset,
                f"Pemanggilan {owner + '.' if owner else ''}{name}() dapat memicu eksekusi kode arbitrer (RCE) bila menerima data tak tepercaya.",
                "REM-SAST-DESER",
            )

        if owner == "yaml" and name == "load":
            loader_kw = kw_map.get("Loader")
            is_safe = isinstance(loader_kw, ast.Attribute) and loader_kw.attr in {"SafeLoader", "CSafeLoader"}
            if not is_safe:
                _add(
                    "VS315-SAST-006",
                    "Unsafe YAML Deserialization (yaml.load Tanpa SafeLoader)",
                    "HIGH",
                    8.8,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    ["CWE-502"],
                    ["A08:2021-Software and Data Integrity Failures"],
                    ["V5.5.3"],
                    node.lineno,
                    node.col_offset,
                    "yaml.load() tanpa SafeLoader memungkinkan konstruksi objek Python arbitrer. Gunakan yaml.safe_load().",
                    "REM-SAST-DESER",
                )

        # VS315-SAST-007: Weak hash (MD5 / SHA1)
        if owner == "hashlib" and name in {"md5", "sha1"}:
            ufs = kw_map.get("usedforsecurity")
            if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                _add(
                    "VS315-SAST-007",
                    f"Algoritma Hash Lemah (hashlib.{name})",
                    "MEDIUM",
                    5.9,
                    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    ["CWE-327"],
                    ["A02:2021-Cryptographic Failures"],
                    ["V6.2.2"],
                    node.lineno,
                    node.col_offset,
                    f"Penggunaan hashlib.{name}() tidak aman untuk kriptografi atau penyimpanan kata sandi.",
                    "REM-SAST-CRYPTO",
                )

        # VS315-SAST-008: Insecure JWT decode (verify_signature: False)
        if owner == "jwt" and name == "decode":
            opts = kw_map.get("options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value == "verify_signature"
                        and isinstance(v, ast.Constant)
                        and v.value is False
                    ):
                        _add(
                            "VS315-SAST-008",
                            "Verifikasi Tanda Tangan JWT Dinonaktifkan (verify_signature=False)",
                            "CRITICAL",
                            9.1,
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            ["CWE-347"],
                            ["A07:2021-Identification and Authentication Failures"],
                            ["V3.5.3"],
                            node.lineno,
                            node.col_offset,
                            "jwt.decode() menonaktifkan verifikasi tanda tangan sehingga token palsu dapat diterima.",
                            "REM-SAST-CONFIG",
                        )

        # VS315-SAST-009: TLS verification disabled (verify=False) or app.run(debug=True)
        if name in _HTTP_CLIENT_CALLS and isinstance(kw_map.get("verify"), ast.Constant) and kw_map["verify"].value is False:
            _add(
                "VS315-SAST-009",
                "Verifikasi Sertifikat TLS Dinonaktifkan (verify=False)",
                "HIGH",
                7.4,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                ["CWE-295"],
                ["A02:2021-Cryptographic Failures"],
                ["V9.2.1"],
                node.lineno,
                node.col_offset,
                "Klien HTTP menonaktifkan verifikasi sertifikat TLS sehingga rentan terhadap serangan MITM.",
                "REM-SAST-CONFIG",
            )

        if name == "run" and isinstance(kw_map.get("debug"), ast.Constant) and kw_map["debug"].value is True:
            _add(
                "VS315-SAST-009",
                "Server Web Dijalankan dengan debug=True",
                "MEDIUM",
                6.5,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                ["CWE-489"],
                ["A05:2021-Security Misconfiguration"],
                ["V14.3.2"],
                node.lineno,
                node.col_offset,
                "Menjalankan Flask/web server dengan debug=True mengaktifkan debugger interaktif yang berbahaya di produksi.",
                "REM-SAST-CONFIG",
            )

    return findings
