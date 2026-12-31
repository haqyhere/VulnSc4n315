"""Domain 9: Safe Active Hygiene & Exposure Verification (VS315-HYG-001 .. VS315-HYG-015).

STRICT SAFETY CONTRACT:
- Fixed tiny allowlist only (NO wordlist brute-forcing).
- Only runs on verified/authorized targets when enabled by profile (Standard/Deep).
- Uses Soft-404 baseline fingerprinting to eliminate false positives.
- ZERO SECRET EXTRACTION: inspects only minimal magic/structural markers in memory and NEVER
  persists or displays file contents/secrets.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import parse_qs, urlsplit

from bs4 import BeautifulSoup

from vulnsc4nn315.crawler.safe_crawler import CollectedArtifacts
from vulnsc4nn315.models import (
    AuditDomain,
    CVSSInfo,
    Confidence,
    FindingEvidence,
    RawFinding,
    Severity,
    StandardsMapping,
)
from vulnsc4nn315.transport.safe_http import (
    CircuitBreakerTrippedError,
    SafeHTTPResponse,
    SafeHTTPTransport,
)

_ENV_LINE_RE = re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,40}\s*=\s*.+$")
_VERBOSE_ERR_RE = re.compile(
    r"(Traceback \(most recent call last\)|Werkzeug Debugger|Whoops! There was an error|"
    r"Django Version:|Laravel|Fatal error:.*on line \d+|Express.*Error: Cannot GET)",
    re.I,
)
_REDIRECT_PARAM_NAMES = {"next", "redirect", "redirect_uri", "return", "returnurl", "url", "goto", "continue"}
_RISKY_HTTP_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}


def _is_soft_404(resp: SafeHTTPResponse, baseline_status: int, baseline_len: int, baseline_ct: str) -> bool:
    if resp.status_code != 200:
        return True
    if baseline_status == 200:
        # SPA / catch-all router returns 200 HTML for any nonexistent route
        if "html" in resp.content_type.lower() and abs(len(resp.body) - baseline_len) <= max(120, int(baseline_len * 0.1)):
            return True
        if resp.content_type.split(";")[0].strip().lower() == baseline_ct and len(resp.body) == baseline_len:
            return True
    return False


async def run_safe_active_hygiene_audit(
    artifacts: CollectedArtifacts,
    transport: SafeHTTPTransport,
    tls_meta: dict,
    detected_tech: dict[str, str],
    enabled: bool = True,
    sink: list[RawFinding] | None = None,
) -> list[RawFinding]:
    findings: list[RawFinding] = sink if sink is not None else []
    origin = artifacts.target.canonical_origin
    probe_timeout = min(transport.policy.request_timeout_seconds, 4.0)

    # Passive Hygiene checks (always safe even in Quick mode)
    # VS315-HYG-011: Cache-Control: public with Set-Cookie
    for page in artifacts.pages:
        resp = page.response
        has_set_cookie = any(k.lower() == "set-cookie" for k, _ in resp.multi_headers)
        cc = resp.headers.get("cache-control", "").lower()
        if has_set_cookie and "public" in cc:
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-011",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Konflik Cache-Control: public pada Respons Berisi Set-Cookie",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A04:2021-Insecure Design"],
                        owasp_asvs=["V8.2.1"],
                        cwe=["CWE-524"],
                    ),
                    description="Respons yang menetapkan cookie juga menandai Cache-Control: public.",
                    business_impact="Berisiko kebocoran sesi atau data pengguna melalui shared proxy/CDN cache.",
                    evidence=FindingEvidence(url=resp.final_url, observed=f"Cache-Control: {cc} + Set-Cookie hadir"),
                    remediation_id="REM-HYG-HTTP-CACHE",
                    affected_url=resp.final_url,
                )
            )
            break

    # VS315-HYG-012: HTTP/2 ALPN info check on HTTPS
    if artifacts.target.scheme == "https" and tls_meta.get("connected"):
        alpn = tls_meta.get("alpn")
        if alpn != "h2":
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-012",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Dukungan Protokol Modern HTTP/2 (ALPN h2) Tidak Terdeteksi",
                    severity=Severity.INFO,
                    confidence=Confidence.FIRM,
                    cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                    standards=StandardsMapping(owasp_asvs=["V9.2"], cwe=["CWE-299"]),
                    description="Server menegosiasikan HTTP/1.1 alih-alih HTTP/2 melalui ekstensi TLS ALPN.",
                    business_impact="HTTP/2 + OCSP Stapling meningkatkan efisiensi dan ketahanan koneksi TLS modern.",
                    evidence=FindingEvidence(url=origin, observed=f"ALPN={alpn or 'none'}"),
                    remediation_id="REM-TLS-MODERN",
                    affected_url=origin,
                )
            )

    # VS315-HYG-013 & 014: Passive redirect param inventory & login rate-limit header awareness
    redirect_links: list[str] = []
    login_without_ratelimit: str | None = None
    for page in artifacts.pages:
        if not page.is_html:
            continue
        resp = page.response
        if 'type="password"' in resp.text.lower() or "type='password'" in resp.text.lower():
            has_rl = any(h.startswith("ratelimit") or h.startswith("x-ratelimit") for h in resp.headers)
            if not has_rl and login_without_ratelimit is None:
                login_without_ratelimit = resp.final_url
        try:
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                q = parse_qs(urlsplit(str(a["href"])).query)
                if any(k.lower() in _REDIRECT_PARAM_NAMES for k in q):
                    redirect_links.append(str(a["href"])[:160])
        except Exception:
            pass

    if redirect_links:
        findings.append(
            RawFinding(
                rule_id="VS315-HYG-013",
                domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                title=f"Terdeteksi Parameter Pengalihan URL ({len(redirect_links)} tautan) — Verifikasi Validasi Redirect",
                severity=Severity.INFO,
                confidence=Confidence.FIRM,
                cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                standards=StandardsMapping(owasp_top_10=["A01:2021-Broken Access Control"], owasp_wstg=["WSTG-CLNT-04"], cwe=["CWE-601"]),
                description="Ditemukan tautan dengan parameter redirect (next/redirect/returnUrl). Pastikan backend hanya mengizinkan path relatif atau domain allowlist.",
                business_impact="Redirect yang tidak divalidasi dapat dimanfaatkan untuk serangan phishing Open Redirect.",
                evidence=FindingEvidence(url=origin, observed=", ".join(redirect_links[:4])),
                remediation_id="REM-HYG-HTTP-CACHE",
                affected_url=origin,
            )
        )

    if login_without_ratelimit:
        findings.append(
            RawFinding(
                rule_id="VS315-HYG-014",
                domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                title="Halaman Login Tanpa Indikator Header Rate-Limit (Pengingat Anti-Brute-Force)",
                severity=Severity.INFO,
                confidence=Confidence.TENTATIVE,
                cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                standards=StandardsMapping(owasp_top_10=["A07:2021-Identification and Authentication Failures"], owasp_asvs=["V2.2.1"], cwe=["CWE-307"]),
                description="Halaman login terdeteksi tanpa header RateLimit standar (pemindai tidak menguji login/brute-force). Pastikan rate-limiting & lockout aktif di sisi server.",
                business_impact="Tanpa pembatasan percobaan login, akun rentan terhadap credential stuffing.",
                evidence=FindingEvidence(url=login_without_ratelimit, observed="Form password terdeteksi tanpa header RateLimit-*."),
                remediation_id="REM-HYG-HTTP-CACHE",
                affected_url=login_without_ratelimit,
            )
        )

    if not enabled:
        return findings

    # ---------- Safe Active Hygiene Fixed Allowlist Probes (Standard / Deep) ----------

    # Step 1: Soft-404 Baseline + Verbose 404 Check (VS315-HYG-008)
    baseline_status = 404
    baseline_len = 0
    baseline_ct = ""
    nonexistent_url = f"{origin}/vs315-nonexistent-{uuid.uuid4().hex[:10]}"
    try:
        base_resp = await transport.request("GET", nonexistent_url, follow_redirects=False, max_bytes=65536, timeout=probe_timeout)
        baseline_status = base_resp.status_code
        baseline_len = len(base_resp.body)
        baseline_ct = base_resp.content_type.split(";")[0].strip().lower()
        m_err = _VERBOSE_ERR_RE.search(base_resp.text[:32768])
        if m_err:
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-008",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Halaman Error 404 Membocorkan Detail Teknis / Mode Debug",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=3.7, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.3.2"],
                        cwe=["CWE-209"],
                    ),
                    description="Halaman 404 menampilkan informasi framework/debugger internal.",
                    business_impact="Memberikan petunjuk stack teknologi dan struktur kode internal kepada pihak luar.",
                    evidence=FindingEvidence(
                        url=nonexistent_url,
                        http_status=base_resp.status_code,
                        observed=f"Pola debug ditemukan: {m_err.group(0)[:100]}",
                    ),
                    remediation_id="REM-HYG-HTTP-CACHE",
                    affected_url=origin,
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # Step 2: VS315-HYG-001 (/.git/HEAD) — Zero Secret Extraction, max 512 bytes
    try:
        r = await transport.request("GET", f"{origin}/.git/HEAD", follow_redirects=False, max_bytes=512, timeout=probe_timeout)
        if not _is_soft_404(r, baseline_status, baseline_len, baseline_ct) and r.text.strip().startswith("ref: refs/"):
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-001",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Eksposur Repositori Git Publik (/.git/HEAD)",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=9.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.3.3"],
                        owasp_wstg=["WSTG-CONF-05"],
                        cwe=["CWE-538"],
                        iso_27001_2022=["A.8.9"],
                    ),
                    description="Direktori .git dapat diakses secara publik melalui web server.",
                    business_impact="Seluruh riwayat kode sumber aplikasi dan potensi rahasia di dalam commit dapat diunduh oleh pihak tidak berwenang.",
                    evidence=FindingEvidence(
                        url=f"{origin}/.git/HEAD",
                        http_status=r.status_code,
                        observed="Signature valid Git HEAD ('ref: refs/...') terdeteksi (isi objek Git tidak diunduh).",
                    ),
                    remediation_id="REM-HYG-EXPOSURE",
                    affected_url=f"{origin}/.git/HEAD",
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # Step 3: VS315-HYG-002 (/.env) — ZERO SECRET EXTRACTION (inspect pattern in memory, discard body!)
    try:
        r = await transport.request("GET", f"{origin}/.env", follow_redirects=False, max_bytes=2048, timeout=probe_timeout)
        if (
            not _is_soft_404(r, baseline_status, baseline_len, baseline_ct)
            and "html" not in r.content_type.lower()
            and len(_ENV_LINE_RE.findall(r.text)) >= 2
        ):
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-002",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Eksposur Berkas Environment (/.env) ke Publik",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=9.8, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.3.3"],
                        owasp_wstg=["WSTG-CONF-05"],
                        cwe=["CWE-200"],
                        iso_27001_2022=["A.8.9", "A.8.12"],
                    ),
                    description="Berkas konfigurasi /.env dapat diakses langsung melalui HTTP. Demi keamanan & privasi, VulnSc4nn315 tidak menyimpan atau menampilkan isi rahasia berkas tersebut.",
                    business_impact="Kebocoran kredensial basis data, API key, dan kunci enkripsi aplikasi secara total.",
                    evidence=FindingEvidence(
                        url=f"{origin}/.env",
                        http_status=r.status_code,
                        observed="Struktur pasangan KEY=VALUE environment terdeteksi (ZERO SECRET EXTRACTION: konten dibuang).",
                    ),
                    remediation_id="REM-HYG-EXPOSURE",
                    affected_url=f"{origin}/.env",
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # Step 4: VS315-HYG-003 (/.DS_Store)
    try:
        r = await transport.request("GET", f"{origin}/.DS_Store", follow_redirects=False, max_bytes=256, timeout=probe_timeout)
        if not _is_soft_404(r, baseline_status, baseline_len, baseline_ct) and b"Bud1" in r.body[:32]:
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-003",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Eksposur Metadata Direktori macOS (/.DS_Store)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(owasp_top_10=["A05:2021-Security Misconfiguration"], cwe=["CWE-538"]),
                    description="Berkas metadata /.DS_Store dapat diakses publik dan dapat mengungkapkan daftar file tersembunyi.",
                    business_impact="Kebocoran daftar berkas dan struktur direktori aplikasi.",
                    evidence=FindingEvidence(url=f"{origin}/.DS_Store", http_status=r.status_code, observed="Magic bytes 'Bud1' terdeteksi."),
                    remediation_id="REM-HYG-EXPOSURE",
                    affected_url=f"{origin}/.DS_Store",
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # Step 5: VS315-HYG-004 (Micro diagnostic endpoints — fixed 3 paths)
    for diag_path, marker in (
        ("/phpinfo.php", "PHP Version"),
        ("/server-status", "Apache Server Status"),
        ("/actuator/env", "propertySources"),
    ):
        try:
            r = await transport.request("GET", f"{origin}{diag_path}", follow_redirects=False, max_bytes=8192, timeout=probe_timeout)
            if not _is_soft_404(r, baseline_status, baseline_len, baseline_ct) and marker in r.text:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HYG-004",
                        domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                        title=f"Endpoint Diagnostik / Debug Terekspos Publik ({diag_path})",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=7.5, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A05:2021-Security Misconfiguration"],
                            owasp_asvs=["V14.3.2"],
                            cwe=["CWE-489"],
                            iso_27001_2022=["A.8.9"],
                        ),
                        description=f"Endpoint diagnostik '{diag_path}' aktif dan dapat diakses publik tanpa autentikasi.",
                        business_impact="Membocorkan konfigurasi lingkungan server, modul aktif, hingga variabel sensitif.",
                        evidence=FindingEvidence(url=f"{origin}{diag_path}", http_status=r.status_code, observed=f"Penanda '{marker}' terdeteksi."),
                        remediation_id="REM-HYG-EXPOSURE",
                        affected_url=f"{origin}{diag_path}",
                    )
                )
        except CircuitBreakerTrippedError:
            raise
        except Exception:
            pass

    # Step 6: VS315-HYG-005 (Public OpenAPI / Swagger docs — fixed 2 paths)
    for doc_path in ("/openapi.json", "/swagger.json"):
        try:
            r = await transport.request("GET", f"{origin}{doc_path}", follow_redirects=False, max_bytes=16384, timeout=probe_timeout)
            if (
                not _is_soft_404(r, baseline_status, baseline_len, baseline_ct)
                and ('"openapi"' in r.text or '"swagger"' in r.text)
            ):
                findings.append(
                    RawFinding(
                        rule_id="VS315-HYG-005",
                        domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                        title=f"Spesifikasi API Publik (OpenAPI/Swagger) Terbuka di {doc_path}",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=4.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A05:2021-Security Misconfiguration"],
                            owasp_wstg=["WSTG-INFO"],
                            cwe=["CWE-200"],
                        ),
                        description=f"Spesifikasi OpenAPI/Swagger di '{doc_path}' dapat dibaca publik tanpa autentikasi.",
                        business_impact="Memetakan seluruh endpoint internal, skema parameter, dan model data API.",
                        evidence=FindingEvidence(url=f"{origin}{doc_path}", http_status=r.status_code, observed="JSON OpenAPI/Swagger valid terdeteksi."),
                        remediation_id="REM-HYG-EXPOSURE",
                        affected_url=f"{origin}{doc_path}",
                    )
                )
                break
        except CircuitBreakerTrippedError:
            raise
        except Exception:
            pass

    # Step 7: VS315-HYG-007 (HTTP OPTIONS Allow risky methods check)
    try:
        opt_resp = await transport.request("OPTIONS", f"{origin}/", follow_redirects=False, max_bytes=4096, timeout=probe_timeout)
        allow_hdr = opt_resp.headers.get("allow", "") or opt_resp.headers.get("access-control-allow-methods", "")
        methods = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}
        risky = sorted(methods.intersection(_RISKY_HTTP_METHODS))
        if risky:
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-007",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title=f"Metode HTTP Berisiko Diumumkan pada Header Allow ({', '.join(risky)})",
                    severity=Severity.MEDIUM if "TRACE" in risky or "PUT" in risky else Severity.LOW,
                    confidence=Confidence.FIRM,
                    cvss=CVSSInfo(score=4.3, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.5.1"],
                        cwe=["CWE-749"],
                    ),
                    description=f"Respons OPTIONS mengumumkan dukungan metode: {', '.join(risky)}. Pastikan metode mutatif/diagnostik dinonaktifkan jika tidak dibutuhkan.",
                    business_impact="Metode tidak perlu (seperti TRACE/PUT/DELETE) memperbesar permukaan serangan aplikasi.",
                    evidence=FindingEvidence(url=f"{origin}/", http_status=opt_resp.status_code, observed=f"Allow: {allow_hdr}"),
                    remediation_id="REM-HYG-HTTP-CACHE",
                    affected_url=f"{origin}/",
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # Step 8: VS315-HYG-009 (Safe X-Forwarded-Host reflection check with RFC 2606 .invalid host)
    try:
        fh_resp = await transport.request(
            "HEAD",
            f"{origin}/",
            extra_headers={"X-Forwarded-Host": "host-check.invalid"},
            follow_redirects=False,
            max_bytes=4096,
            timeout=probe_timeout,
        )
        loc = fh_resp.headers.get("location", "")
        if "host-check.invalid" in loc.lower():
            findings.append(
                RawFinding(
                    rule_id="VS315-HYG-009",
                    domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                    title="Indikasi Refleksi X-Forwarded-Host Tidak Tervalidasi pada Header Location",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=6.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        cwe=["CWE-644"],
                        iso_27001_2022=["A.8.26"],
                    ),
                    description="Server memantulkan nilai header X-Forwarded-Host tak dikenal ke header Location tanpa validasi whitelist.",
                    business_impact="Berisiko Password Reset Poisoning atau Web Cache Poisoning.",
                    evidence=FindingEvidence(url=f"{origin}/", http_status=fh_resp.status_code, observed=f"Location: {loc}"),
                    remediation_id="REM-HYG-HTTP-CACHE",
                    affected_url=f"{origin}/",
                )
            )
    except CircuitBreakerTrippedError:
        raise
    except Exception:
        pass

    # Step 9: VS315-HYG-015 (Tech-aware config backup check — strictly contextual, zero secret extraction)
    if "wordpress" in detected_tech:
        try:
            r = await transport.request("GET", f"{origin}/wp-config.php.bak", follow_redirects=False, max_bytes=1024, timeout=probe_timeout)
            if not _is_soft_404(r, baseline_status, baseline_len, baseline_ct) and "DB_NAME" in r.text:
                findings.append(
                    RawFinding(
                        rule_id="VS315-HYG-015",
                        domain=AuditDomain.SAFE_ACTIVE_HYGIENE,
                        title="Eksposur Berkas Backup Konfigurasi WordPress (/wp-config.php.bak)",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=9.8, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                        standards=StandardsMapping(owasp_top_10=["A05:2021-Security Misconfiguration"], cwe=["CWE-530"]),
                        description="Berkas backup wp-config.php.bak dapat diunduh sebagai teks mentah (konten rahasia tidak disimpan).",
                        business_impact="Kebocoran total kredensial basis data dan salt autentikasi WordPress.",
                        evidence=FindingEvidence(url=f"{origin}/wp-config.php.bak", http_status=r.status_code, observed="Penanda definisi konfigurasi WP terdeteksi."),
                        remediation_id="REM-HYG-EXPOSURE",
                        affected_url=f"{origin}/wp-config.php.bak",
                    )
                )
        except CircuitBreakerTrippedError:
            raise
        except Exception:
            pass

    return findings
