# 03 — Kerangka Pemetaan Standar Keamanan Internasional

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.0.0  
> **Standar Acuan:** OWASP Top 10:2021 · OWASP ASVS 4.0.3 · OWASP WSTG v4.2 · MITRE CWE v4.x · FIRST CVSS v3.1 & v4.0 · NIST SP 800-115 · NIST CSF 2.0 · ISO/IEC 27001:2022 · RFC 9116 · OASIS SARIF 2.1.0

---

## 1. Filosofi Integrasi Standar Internasional

Agar hasil pemindaian **VulnSc4nn315** diakui secara profesional oleh tim pengembang, manajer risiko, hingga auditor eksternal, setiap aturan deteksi (*Rule ID*) dan setiap temuan (*Finding*) wajib memiliki **jejak keterlacakan standar (*Standards Traceability*)** yang konsisten. Tidak ada temuan yang sekadar berlabel "berbahaya" secara subjektif; setiap temuan harus menjelaskan **apa kelemahannya (CWE)**, **bagaimana kategori risikonya (OWASP)**, **bagaimana skornya dihitung secara matematis (CVSS)**, **persyaratan apa yang dilanggar (ASVS / ISO 27001)**, dan **bagaimana perbaikannya**.

---

## 2. Matriks Standar Internasional yang Diterapkan

| Standar | Penerbit | Peran dalam VulnSc4nn315 | Contoh Penerapan Konkret |
| :--- | :--- | :--- | :--- |
| **OWASP Top 10:2021** | OWASP Foundation | Klasifikasi risiko tingkat tinggi untuk ringkasan eksekutif (*Executive Dashboard*). | `A01:2021` (CORS/Access Control), `A02:2021` (TLS/Crypto), `A05:2021` (Security Headers/Misconfig), `A06:2021` (Outdated CVE), `A08:2021` (Missing SRI). |
| **OWASP ASVS v4.0.3** *(Application Security Verification Standard)* | OWASP Foundation | Basis *checklist* persyaratan keamanan aplikasi (Level 1, Level 2, Level 3) untuk menilai kematangan aplikasi web. | `V3.4.1`–`V3.4.5` (Cookie Security), `V9.1.1`–`V9.1.3` (TLS Configuration), `V14.4.1`–`V14.4.7` (HTTP Security Headers). |
| **OWASP WSTG v4.2** *(Web Security Testing Guide)* | OWASP Foundation | Metodologi uji verifikasi pasif dan konfigurasi yang terdokumentasi & dapat diaudit. | `WSTG-INFO-02` (Fingerprint Web Server), `WSTG-CONF-07` (HSTS), `WSTG-CRYP-01` (Weak TLS), `WSTG-SESS-02` (Cookie Attributes), `WSTG-CLNT-07` (CORS). |
| **MITRE CWE** *(Common Weakness Enumeration)* | MITRE | Identifikasi akar kelemahan teknis secara presisi (*root-cause taxonomy*). | `CWE-693` (Protection Mechanism Failure), `CWE-319` (Cleartext Transmission), `CWE-614` (Cookie without Secure), `CWE-942` (Permissive CORS), `CWE-1021` (Clickjacking). |
| **FIRST CVSS v3.1 & v4.0** | FIRST.org | Kalkulasi skor keparahan (*severity*) yang objektif, transparan, dan terstandar global. | Menyimpan *Vector String* lengkap (misal `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`) dan skor numerik `0.0`–`10.0`. |
| **NIST SP 800-115** | NIST (AS) | Pedoman tata kelola pengujian keamanan (*Planning, Discovery, Analysis, Reporting*) & keamanan operasional pemindai. | Struktur fase *Scan Pipeline*, *Rules of Engagement (RoE)*, dan *Audit Trail*. |
| **ISO/IEC 27001:2022 Annex A** | ISO / IEC | Pemetaan ke kontrol sistem manajemen keamanan informasi (*ISMS*) untuk kebutuhan audit kepatuhan organisasi. | `A.8.8` (Technical Vulnerabilities), `A.8.9` (Configuration Management), `A.8.24` (Use of Cryptography), `A.8.26` (Application Security Requirements). |
| **OASIS SARIF 2.1.0** | OASIS | Format pertukaran hasil analisis statis/keamanan standar industri untuk integrasi CI/CD & GitHub Security / VS Code. | Ekspor `.sarif.json` lengkap dengan `rules[]`, `results[]`, `locations[]`, dan `properties.tags`. |
| **RFC 9116 (`security.txt`)** | IETF | Standar publikasi kebijakan pengungkapan kerentanan (*Vulnerability Disclosure Policy*). | Deteksi & validasi format `/.well-known/security.txt` (bidang `Contact`, `Expires`, tanda tangan PGP opsional). |
| **ISO/IEC/IEEE 29148 & 42010** | ISO / IEEE | Standar rekayasa spesifikasi kebutuhan sistem (SRS) dan deskripsi arsitektur perangkat lunak (SAD). | Digunakan langsung sebagai struktur dokumentasi teknis VulnSc4nn315 ini. |

---

## 3. Model Penilaian Risiko & Tingkat Keparahan

### 3.1 Skala Tingkat Keparahan (*Severity Classification*)
Mengacu langsung pada rentang skor kualitatif **FIRST CVSS v3.1 / v4.0**:

| Tingkat Keparahan | Rentang Skor CVSS | Kode Warna UI | Makna Operasional & SLA Remediasi yang Disarankan |
| :--- | :---: | :--- | :--- |
| **CRITICAL** | `9.0 – 10.0` | `#DC2626` (Crimson) | Risiko langsung terhadap kerahasiaan/integritas (misal: CVE aktif dalam daftar CISA KEV, sertifikat kedaluwarsa/TLS rusak total, CORS wildcard + credentials pada respons sensitif). **SLA Rekomendasi: <= 24–48 jam.** |
| **HIGH** | `7.0 – 8.9` | `#EA580C` (Orange) | Kelemahan serius yang memperbesar permukaan serangan secara signifikan (misal: protokol TLS 1.0/1.1 aktif, form login/sensitif dikirim via HTTP polos, CVE berisiko tinggi pada komponen publik). **SLA Rekomendasi: <= 7 hari.** |
| **MEDIUM** | `4.0 – 6.9` | `#D97706` (Amber) | Miskonfigurasi pertahanan berlapis (*defense-in-depth*) yang memungkinkan serangan lanjutan seperti *Clickjacking*, *Session Hijacking*, atau *XSS amplification* (misal: tanpa CSP / CSP `unsafe-inline`, tanpa HSTS, cookie tanpa `HttpOnly`/`Secure`, tanpa SRI). **SLA Rekomendasi: <= 30 hari.** |
| **LOW** | `0.1 – 3.9` | `#2563EB` (Blue) | Kelemahan minor atau kebocoran informasi terbatas (misal: `Server` / `X-Powered-By` header versi terbuka, `Referrer-Policy` kurang ketat, `Permissions-Policy` tidak diatur, DMARC masih `p=none`). **SLA Rekomendasi: <= 90 hari / siklus rilis berikut.** |
| **INFO** | `0.0` | `#475569` (Slate) | Informasi postur keamanan, teknologi terdeteksi, status `security.txt`, dan hasil kontrol yang lulus (*PASS*). |

### 3.2 Skor Postur Keamanan Agregat (*Security Posture Score — 0 hingga 100*)
Selain daftar temuan individual, **VulnSc4nn315** menghitung **Security Posture Score** secara deterministik dan transparan (terinspirasi dari metodologi *Mozilla Observatory* dan *OWASP ASVS weighted scoring*) agar pemilik situs dapat memantau progres perbaikan dari waktu ke waktu:

```text
Base Score = 100
Deduction  = min(100,
               Σ (Critical_Findings × 25) +
               Σ (High_Findings     × 15) +
               Σ (Medium_Findings   × 7)  +
               Σ (Low_Findings      × 2)
             )
Note: Pengurangan per kategori domain dibatasi oleh Domain Cap agar satu
      halaman dengan 10 tag <script> tanpa SRI tidak langsung meniadakan
      penilaian domain lain (deduplikasi per Rule ID + faktor skala logaritmik).

Final Posture Score = max(0, Base Score - Weighted_Deduction)
```

#### Skala Predikat (*Posture Grade*)
| Skor | Grade | Status Kepatuhan Baseline |
| :---: | :---: | :--- |
| `95 – 100` | **A+** | Sangat Baik — Memenuhi seluruh baseline *hardening* modern tanpa temuan Critical/High/Medium. |
| `85 – 94` | **A** | Baik — Konfigurasi kuat, hanya terdapat catatan minor (`Low`/`Info`). |
| `70 – 84` | **B** | Memadai — Terdapat beberapa celah *defense-in-depth* (`Medium`) yang perlu segera diperbaiki. |
| `50 – 69` | **C** | Perlu Perhatian — Ditemukan miskonfigurasi signifikan atau temuan `High`. |
| `30 – 49` | **D** | Rentan — Celah keamanan serius pada lapisan transport, kebijakan browser, atau komponen usang. |
| `0 – 29` | **F** | Kritis — Risiko tinggi terekspos secara publik; memerlukan tindakan remediasi segera. |

> **Aturan Cap Grade (*Severity Gate*):** Meskipun skor numerik >= 85, apabila masih terdapat **1 temuan `CRITICAL`**, Grade maksimal dibatasi menjadi **C**; apabila terdapat **1 temuan `HIGH`**, Grade maksimal dibatasi menjadi **B**. Hal ini mencegah *score masking* atas risiko fatal.

---

## 4. Tingkat Keyakinan Temuan (*Confidence Level*)

Untuk menjaga akurasi tinggi dan menghindari kebingungan pengguna akibat *false positive*, setiap temuan wajib disertai label **Confidence**:

| Level | Definisi | Contoh |
| :--- | :--- | :--- |
| **CONFIRMED (95–100%)** | Bukti protokol/header/sertifikat deterministik langsung dari respons *server*. | Header `Strict-Transport-Security` tidak ada pada respons HTTPS; sertifikat X.509 kedaluwarsa; `Set-Cookie` tidak memiliki atribut `HttpOnly`. |
| **FIRM (75–94%)** | Bukti struktural kuat namun bergantung pada konteks aplikasi atau *reverse proxy*. | Kebijakan CSP mengandung `'unsafe-inline'`; CORS memantulkan *Origin* tak dikenal; formulir `<form action="http://...">` terdeteksi di HTML. |
| **TENTATIVE (50–74%)** | Indikasi berbasis *passive fingerprint* atau korelasi versi yang dapat dipengaruhi *backporting* distro OS (misal Debian/Ubuntu security backports). | Header `Server: nginx/1.18.0` cocok dengan rentang versi CVE di NVD, namun perlu dikonfirmasi apakah paket OS telah menerima *backport patch*. |

---

## 5. Kontrak Skema Pemetaan Standar pada Setiap Temuan (JSON)

Setiap temuan yang dihasilkan mesin deteksi wajib mematuhi struktur metadata standar berikut:

```json
{
  "finding_id": "fnd_01JXYZ9A2B3C",
  "rule_id": "VS315-HDR-001",
  "domain": "HTTP_SECURITY_HEADERS",
  "title": "Missing Content-Security-Policy (CSP) Header",
  "status": "FAIL",
  "severity": "MEDIUM",
  "confidence": "CONFIRMED",
  "cvss": {
    "version": "3.1",
    "score": 5.4,
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N"
  },
  "standards": {
    "owasp_top_10": ["A05:2021-Security Misconfiguration"],
    "owasp_asvs": ["V14.4.3"],
    "owasp_wstg": ["WSTG-CONF-12"],
    "cwe": ["CWE-693", "CWE-79"],
    "iso_27001_2022": ["A.8.9", "A.8.26"],
    "nist_csf_2_0": ["PR.PS-01"]
  },
  "evidence": {
    "url": "https://app.contoh-organisasi.id/",
    "http_status": 200,
    "observed": "Header 'Content-Security-Policy' tidak ditemukan pada respons HTTP.",
    "redacted_headers": {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store"
    }
  },
  "remediation_id": "REM-HDR-CSP-001"
}
```
