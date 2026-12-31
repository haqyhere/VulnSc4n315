"""Domain 1: Transport Layer & Cryptography Auditor (VS315-TLS-001 .. VS315-TLS-007)."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

from vulnsc4nn315.crawler.safe_crawler import CollectedArtifacts
from vulnsc4nn315.models import (
    AuditDomain,
    CVSSInfo,
    Confidence,
    FindingEvidence,
    RawFinding,
    Severity,
    StandardsMapping,
    TargetTier,
)
from vulnsc4nn315.transport.safe_http import SafeHTTPTransport

_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "MD5", "NULL", "EXPORT", "ADH", "AECDH")


def _inspect_tls_sync(host: str, pinned_ip: str, port: int, timeout: float) -> dict:
    """Perform read-only TLS handshakes to inspect protocol version, cipher, and X.509 cert."""
    result: dict = {
        "connected": False,
        "protocol": None,
        "cipher": None,
        "alpn": None,
        "cert_verified": False,
        "verify_error": None,
        "cert_der": None,
        "legacy_protocols": [],
    }

    # 1. Verified handshake (standard CA store)
    try:
        ctx_verify = ssl.create_default_context()
        ctx_verify.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((pinned_ip, port), timeout=timeout) as sock:
            with ctx_verify.wrap_socket(sock, server_hostname=host) as ssock:
                result["connected"] = True
                result["cert_verified"] = True
                result["protocol"] = ssock.version()
                result["cipher"] = ssock.cipher()
                result["alpn"] = ssock.selected_alpn_protocol()
                result["cert_der"] = ssock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        result["verify_error"] = str(exc)
    except Exception as exc:
        result["verify_error"] = str(exc)

    # 2. If verified handshake failed (e.g. self-signed / expired), inspect cert metadata safely
    if not result["connected"]:
        try:
            ctx_inspect = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_inspect.check_hostname = False
            ctx_inspect.verify_mode = ssl.CERT_NONE
            ctx_inspect.set_alpn_protocols(["h2", "http/1.1"])
            with socket.create_connection((pinned_ip, port), timeout=timeout) as sock:
                with ctx_inspect.wrap_socket(sock, server_hostname=host) as ssock:
                    result["connected"] = True
                    result["protocol"] = ssock.version()
                    result["cipher"] = ssock.cipher()
                    result["alpn"] = ssock.selected_alpn_protocol()
                    result["cert_der"] = ssock.getpeercert(binary_form=True)
        except Exception:
            return result

    # 3. Check deprecated TLS 1.0 / TLS 1.1 acceptance (read-only ClientHello)
    for label, tls_ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx_old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_old.check_hostname = False
            ctx_old.verify_mode = ssl.CERT_NONE
            ctx_old.minimum_version = tls_ver
            ctx_old.maximum_version = tls_ver
            with socket.create_connection((pinned_ip, port), timeout=min(timeout, 4.0)) as sock:
                with ctx_old.wrap_socket(sock, server_hostname=host):
                    result["legacy_protocols"].append(label)
        except Exception:
            pass

    return result


async def run_tls_crypto_audit(
    artifacts: CollectedArtifacts,
    transport: SafeHTTPTransport,
    sink: list[RawFinding] | None = None,
) -> tuple[list[RawFinding], dict]:
    findings: list[RawFinding] = sink if sink is not None else []
    target = artifacts.target
    tls_meta: dict = {}
    probe_timeout = min(transport.policy.request_timeout_seconds, 5.0)

    # VS315-TLS-001: Cleartext HTTP Only
    if target.scheme == "http":
        is_local = target.tier == TargetTier.TIER1_LOCAL
        root_resp = artifacts.root_response
        redirected_to_https = bool(root_resp and root_resp.final_url.startswith("https://"))
        if not redirected_to_https:
            findings.append(
                RawFinding(
                    rule_id="VS315-TLS-001",
                    domain=AuditDomain.TLS_CRYPTO,
                    title="Aplikasi Diakses Melalui HTTP Tanpa Enkripsi (Cleartext HTTP)",
                    severity=Severity.LOW if is_local else Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(
                        score=3.7 if is_local else 7.4,
                        vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    ),
                    standards=StandardsMapping(
                        owasp_top_10=["A02:2021-Cryptographic Failures"],
                        owasp_asvs=["V9.1.1"],
                        owasp_wstg=["WSTG-CRYP-01"],
                        cwe=["CWE-319"],
                        iso_27001_2022=["A.8.24"],
                        nist_csf_2_0=["PR.DS-02"],
                    ),
                    description="Target diakses menggunakan protokol HTTP polos tanpa enkripsi TLS dan tidak mengalihkan otomatis ke HTTPS.",
                    business_impact="Lalu lintas pengguna (termasuk cookie sesi dan kredensial) dapat disadap atau dimodifikasi di jaringan publik (MITM).",
                    evidence=FindingEvidence(
                        url=target.canonical_url,
                        http_status=root_resp.status_code if root_resp else None,
                        observed="URL menggunakan http:// dan tidak ada pengalihan otomatis ke https://.",
                        details={"tier": target.tier.value},
                    ),
                    remediation_id="REM-TLS-HTTPS",
                    affected_url=target.canonical_url,
                )
            )
        return findings, tls_meta

    # HTTPS Target: check HTTP->HTTPS redirect (VS315-TLS-002) if default port 443
    if target.port == 443:
        try:
            http_resp = await transport.request(
                "HEAD",
                f"http://{target.host}/",
                follow_redirects=False,
                allow_cross_host_redirect=False,
                timeout=probe_timeout,
            )
            loc = http_resp.headers.get("location", "")
            if not (http_resp.status_code in {301, 302, 307, 308} and loc.lower().startswith("https://")):
                findings.append(
                    RawFinding(
                        rule_id="VS315-TLS-002",
                        domain=AuditDomain.TLS_CRYPTO,
                        title="HTTP (Port 80) Tidak Mengalihkan Otomatis ke HTTPS",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A02:2021-Cryptographic Failures"],
                            owasp_asvs=["V9.1.1"],
                            owasp_wstg=["WSTG-CRYP-01"],
                            cwe=["CWE-319"],
                            iso_27001_2022=["A.8.24"],
                        ),
                        description="Port 80 melayani respons tanpa pengalihan otomatis ke HTTPS.",
                        business_impact="Pengguna yang mengetik domain tanpa 'https://' berisiko mengakses versi tidak terenkripsi.",
                        evidence=FindingEvidence(
                            url=f"http://{target.host}/",
                            http_status=http_resp.status_code,
                            observed=f"HTTP {http_resp.status_code}, Location='{loc or '(kosong)'}'",
                        ),
                        remediation_id="REM-TLS-HTTPS",
                        affected_url=f"http://{target.host}/",
                    )
                )
        except Exception:
            pass

    # Perform TLS Handshake Inspection in threadpool
    tls_meta = await asyncio.to_thread(
        _inspect_tls_sync, target.host, target.pinned_ip, target.port, probe_timeout
    )

    if tls_meta.get("connected"):
        # VS315-TLS-003: Legacy TLS 1.0 / 1.1
        legacy = tls_meta.get("legacy_protocols", [])
        if legacy:
            findings.append(
                RawFinding(
                    rule_id="VS315-TLS-003",
                    domain=AuditDomain.TLS_CRYPTO,
                    title=f"Protokol TLS Kedaluwarsa Aktif ({', '.join(legacy)})",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=7.4, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A02:2021-Cryptographic Failures"],
                        owasp_asvs=["V9.1.2"],
                        owasp_wstg=["WSTG-CRYP-01"],
                        cwe=["CWE-327"],
                        iso_27001_2022=["A.8.24"],
                    ),
                    description="Server masih menerima negosiasi protokol TLS 1.0/1.1 yang telah resmi dideprekasi (RFC 8996).",
                    business_impact="Rentan terhadap serangan downgrade kriptografi dan tidak patuh standar PCI-DSS/ISO 27001.",
                    evidence=FindingEvidence(
                        url=target.canonical_origin,
                        observed=f"Protokol usang diterima: {', '.join(legacy)}",
                        details={"negotiated_default": tls_meta.get("protocol")},
                    ),
                    remediation_id="REM-TLS-MODERN",
                    affected_url=target.canonical_origin,
                )
            )

        # VS315-TLS-004: Weak cipher suite
        cipher_tuple = tls_meta.get("cipher")
        if cipher_tuple:
            cipher_name = str(cipher_tuple[0])
            if any(tok in cipher_name.upper() for tok in _WEAK_CIPHER_TOKENS):
                findings.append(
                    RawFinding(
                        rule_id="VS315-TLS-004",
                        domain=AuditDomain.TLS_CRYPTO,
                        title=f"Cipher Suite Lemah Ternegosiasi ({cipher_name})",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=5.9, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A02:2021-Cryptographic Failures"],
                            owasp_asvs=["V9.1.2"],
                            owasp_wstg=["WSTG-CRYP-01"],
                            cwe=["CWE-326"],
                            iso_27001_2022=["A.8.24"],
                        ),
                        description=f"Cipher suite ternegosiasi '{cipher_name}' tergolong lemah atau usang.",
                        business_impact="Melemahkan kerahasiaan sesi terenkripsi terhadap kriptoanalisis modern.",
                        evidence=FindingEvidence(
                            url=target.canonical_origin,
                            observed=f"Cipher={cipher_name}, Protocol={tls_meta.get('protocol')}",
                        ),
                        remediation_id="REM-TLS-MODERN",
                        affected_url=target.canonical_origin,
                    )
                )

        # VS315-TLS-005 & VS315-TLS-006: X.509 Certificate Verification & Strength
        cert_der = tls_meta.get("cert_der")
        if not tls_meta.get("cert_verified") and target.tier != TargetTier.TIER1_LOCAL:
            findings.append(
                RawFinding(
                    rule_id="VS315-TLS-005",
                    domain=AuditDomain.TLS_CRYPTO,
                    title="Sertifikat TLS/X.509 Tidak Valid, Kedaluwarsa, atau Hostname Tidak Cocok",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=9.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A02:2021-Cryptographic Failures"],
                        owasp_asvs=["V9.2.1"],
                        owasp_wstg=["WSTG-CRYP-01"],
                        cwe=["CWE-295"],
                        iso_27001_2022=["A.8.24"],
                    ),
                    description="Verifikasi rantai kepercayaan atau kecocokan hostname sertifikat X.509 gagal.",
                    business_impact="Browser akan memblokir pengguna dengan peringatan keamanan berat dan koneksi rentan MITM.",
                    evidence=FindingEvidence(
                        url=target.canonical_origin,
                        observed=str(tls_meta.get("verify_error") or "Certificate verification failed"),
                    ),
                    remediation_id="REM-TLS-CERT",
                    affected_url=target.canonical_origin,
                )
            )

        if cert_der:
            try:
                cert = x509.load_der_x509_certificate(cert_der)
                now_utc = datetime.now(timezone.utc)
                not_after = cert.not_valid_after_utc
                days_left = (not_after - now_utc).days
                pub_key = cert.public_key()
                key_size = getattr(pub_key, "key_size", 0)
                weak_key = (isinstance(pub_key, (rsa.RSAPublicKey, dsa.DSAPublicKey)) and key_size < 2048) or (
                    isinstance(pub_key, ec.EllipticCurvePublicKey) and key_size < 224
                )
                sig_alg = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else ""
                weak_sig = sig_alg in {"md5", "sha1"}

                if days_left < 0:
                    findings.append(
                        RawFinding(
                            rule_id="VS315-TLS-005",
                            domain=AuditDomain.TLS_CRYPTO,
                            title="Sertifikat TLS/X.509 Sudah Kedaluwarsa",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.CONFIRMED,
                            cvss=CVSSInfo(score=9.1, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                            standards=StandardsMapping(
                                owasp_top_10=["A02:2021-Cryptographic Failures"],
                                owasp_asvs=["V9.2.1"],
                                cwe=["CWE-298"],
                                iso_27001_2022=["A.8.24"],
                            ),
                            description=f"Sertifikat kedaluwarsa sejak {not_after.isoformat()}.",
                            business_impact="Layanan HTTPS tidak dapat dipercaya oleh browser dan integrasi API.",
                            evidence=FindingEvidence(
                                url=target.canonical_origin,
                                observed=f"notAfter={not_after.isoformat()} ({days_left} hari)",
                            ),
                            remediation_id="REM-TLS-CERT",
                            affected_url=target.canonical_origin,
                        )
                    )
                elif days_left < 30 or weak_key or weak_sig:
                    reasons = []
                    if days_left < 30:
                        reasons.append(f"sisa masa berlaku {days_left} hari")
                    if weak_key:
                        reasons.append(f"ukuran kunci lemah ({key_size}-bit)")
                    if weak_sig:
                        reasons.append(f"algoritma hash usang ({sig_alg})")
                    findings.append(
                        RawFinding(
                            rule_id="VS315-TLS-006",
                            domain=AuditDomain.TLS_CRYPTO,
                            title="Sertifikat TLS Akan Kedaluwarsa (< 30 Hari) atau Parameter Kunci Lemah",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                            standards=StandardsMapping(
                                owasp_top_10=["A02:2021-Cryptographic Failures"],
                                owasp_asvs=["V9.2.1"],
                                cwe=["CWE-298", "CWE-326"],
                                iso_27001_2022=["A.8.24"],
                            ),
                            description=f"Terdeteksi kelemahan pada sertifikat X.509: {', '.join(reasons)}.",
                            business_impact="Risiko downtime mendadak akibat kedaluwarsa atau pelemahan jaminan kriptografi.",
                            evidence=FindingEvidence(
                                url=target.canonical_origin,
                                observed="; ".join(reasons),
                                details={"days_left": days_left, "key_size": key_size, "signature_hash": sig_alg},
                            ),
                            remediation_id="REM-TLS-CERT",
                            affected_url=target.canonical_origin,
                        )
                    )
            except Exception:
                pass

    # VS315-TLS-007: HSTS Header Check
    root_resp = artifacts.root_response
    if root_resp:
        hsts = root_resp.headers.get("strict-transport-security", "")
        if not hsts:
            findings.append(
                RawFinding(
                    rule_id="VS315-TLS-007",
                    domain=AuditDomain.TLS_CRYPTO,
                    title="Header Strict-Transport-Security (HSTS) Tidak Ditemukan",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    standards=StandardsMapping(
                        owasp_top_10=["A05:2021-Security Misconfiguration"],
                        owasp_asvs=["V14.4.5"],
                        owasp_wstg=["WSTG-CONF-07"],
                        cwe=["CWE-523"],
                        iso_27001_2022=["A.8.24"],
                    ),
                    description="Respons HTTPS tidak menyertakan header HSTS untuk memaksa koneksi terenkripsi.",
                    business_impact="Pengguna tetap rentan terhadap serangan SSL stripping saat kunjungan awal.",
                    evidence=FindingEvidence(
                        url=root_resp.final_url,
                        http_status=root_resp.status_code,
                        observed="Header 'Strict-Transport-Security' tidak ditemukan.",
                    ),
                    remediation_id="REM-TLS-HSTS",
                    affected_url=root_resp.final_url,
                )
            )
        else:
            max_age = 0
            for part in hsts.split(";"):
                p = part.strip().lower()
                if p.startswith("max-age="):
                    try:
                        max_age = int(p.split("=", 1)[1].strip('"'))
                    except ValueError:
                        max_age = 0
            if max_age < 15768000:
                findings.append(
                    RawFinding(
                        rule_id="VS315-TLS-007",
                        domain=AuditDomain.TLS_CRYPTO,
                        title=f"Konfigurasi HSTS Lemah (max-age={max_age} < 15768000 detik)",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=3.7, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                        standards=StandardsMapping(
                            owasp_top_10=["A05:2021-Security Misconfiguration"],
                            owasp_asvs=["V14.4.5"],
                            owasp_wstg=["WSTG-CONF-07"],
                            cwe=["CWE-523"],
                            iso_27001_2022=["A.8.24"],
                        ),
                        description="Nilai max-age HSTS di bawah standar minimum 6 bulan (15768000 detik).",
                        business_impact="Perlindungan anti-downgrade HTTPS terlalu singkat.",
                        evidence=FindingEvidence(
                            url=root_resp.final_url,
                            http_status=root_resp.status_code,
                            observed=f"Strict-Transport-Security: {hsts}",
                        ),
                        remediation_id="REM-TLS-HSTS",
                        affected_url=root_resp.final_url,
                    )
                )
            else:
                findings.append(
                    RawFinding(
                        rule_id="VS315-TLS-007",
                        domain=AuditDomain.TLS_CRYPTO,
                        title="Strict-Transport-Security (HSTS) Terkonfigurasi Baik",
                        status="PASS",
                        severity=Severity.INFO,
                        confidence=Confidence.CONFIRMED,
                        cvss=CVSSInfo(score=0.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                        standards=StandardsMapping(owasp_asvs=["V14.4.5"], owasp_wstg=["WSTG-CONF-07"]),
                        description="Header HSTS aktif dengan durasi memadai.",
                        business_impact="Meminimalkan risiko serangan SSL stripping.",
                        evidence=FindingEvidence(url=root_resp.final_url, observed=hsts),
                        remediation_id="REM-TLS-HSTS",
                        affected_url=root_resp.final_url,
                    )
                )

    return findings, tls_meta
