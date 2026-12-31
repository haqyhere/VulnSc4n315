# 08 — Roadmap Implementasi, Threat Model Internal (STRIDE), & Strategi QA

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Hybrid Defense-in-Depth — Opsi B)  
> **Standar Acuan:** Microsoft STRIDE · OWASP SAMM · ISO/IEC/IEEE 29119 (Software Testing)

---

## 1. Struktur Direktori Proyek Target (Fase Implementasi)

Ketika tahap implementasi dimulai (setelah rancangan ini disetujui), repositori `vulnsc4nn315/` akan disusun dengan pemisahan tanggung jawab (*Clean Architecture*) sebagai berikut:

```text
VULNS4N315/
├── README.md
├── docs/                                # 9 Dokumen Cetak Biru Standar Internasional (v1.1.0)
├── config/
│   └── policy.default.yaml              # Batas keras keselamatan, rate-limit, dan kebijakan otorisasi
├── knowledge_base/
│   ├── rules/                           # Definisi metadata 57 aturan URL + aturan SAST/SCA & pemetaan OWASP/CWE/CVSS
│   ├── remediations/                    # File YAML solusi perbaikan per stack (Nginx, Apache, Express, Python, PHP, dll.)
│   └── schemas/                         # JSON Schema validator untuk rules, remediations, SARIF, dan laporan
├── backend/
│   ├── pyproject.toml                   # Dependensi Python 3.11+ terpin (pinned hashes)
│   └── src/vulnsc4nn315/
│       ├── main.py                      # Entrypoint FastAPI (bind 127.0.0.1:8315 + serve static UI)
│       ├── api/                         # REST routes, SSE streamer, CSRF & CSP middleware
│       ├── compliance/                  # Tier classifier, Ownership Verifier, RoE, Hash-Chain Audit Log
│       ├── transport/                   # Hardened HTTP client, DNS Pinning, Anti-SSRF, Rate Limiter, Circuit Breaker
│       ├── crawler/                     # Bounded Safe Crawler (robots.txt aware, depth/page cap)
│       ├── plugins/                     # 9 Domain URL Audit Plugins (tls, headers, cookies, cors, dns, html, cve, metadata, hygiene)
│       ├── sast_engine/                 # (v1.1) Workspace Path Jail, Tree-sitter AST SAST, Secret Entropy Scanner, IaC Audit
│       ├── sca_engine/                  # (v1.1) Lockfile Parsers + Local OSV/KEV Matcher + CycloneDX SBOM Builder
│       ├── scoring/                     # CVSS v3.1/v4.0 calculator, Posture Score, Standards Mapper, Redactor
│       ├── feeds/                       # Passive local cache sync (OSV.dev & CISA KEV)
│       ├── reporting/                   # Exporters: HTML, PDF, Markdown, JSON, SARIF 2.1.0, Unified Report
│       └── storage/                     # SQLite WAL models, repositories, Alembic migrations
├── frontend/
│   ├── package.json                     # React 19 + TypeScript + Vite + Tailwind CSS
│   └── src/
│       ├── pages/                       # Dashboard, VerifyWizard, LiveScan, FindingInspector, ScanDiff, AuditLogs
│       ├── components/                  # PostureGauge, OwaspMatrix, RemediationStudio, EvidenceViewer
│       └── api/                         # Typed API client + SSE hook + CSRF token handler
└── tests/
    ├── unit/                            # Unit test per aturan deteksi, CSP parser, CVSS calc, SSRF guard
    ├── integration/                     # End-to-end API, Auth Gate, Hash Chain, dan SARIF schema validation
    └── safe_lab_benchmark/              # Aplikasi target lokal (vulnerable-hardened fixtures) untuk ukur akurasi
```

---

## 2. Roadmap Pengembangan Bertahap (v1.0 URL Auditor + v1.1 Local SAST/SCA)

### Fase 1 (v1.0) — Fondasi Aman, Kepatuhan, & Core Transport (MVP Core)
- **Target:** Membangun fondasi hukum & keamanan internal terlebih dahulu sebelum menulis 1 baris pun kode pemindai.
- **Deliverables:**
  - *Hardened Safe Transport Layer*: URL canonicalizer, DNS Resolution Pinning, Anti-SSRF (blokir `169.254.0.0/16` dll.), *Read-Only Method Enforcer*, *Token Bucket Rate Limiter*, dan *Auto Circuit Breaker*.
  - *Authorization Gate*: Klasifikasi Tier 1/2/3, generator & validator token verifikasi (`DNS TXT`, `well-known`, `meta`), *RoE Enforcement*.
  - *SQLite Storage & Hash-Chained Audit Log* + *PII Redaction Middleware*.
  - Pengujian keamanan unit penuh pada seluruh mekanisme anti-SSRF dan otorisasi.

### Fase 2 (v1.0) — Mesin Deteksi 9 Domain URL (57 Aturan) & Remediation Knowledge Base
- **Target:** Membangun seluruh 9 *plugin* audit URL aman (42 aturan pasif/protokol + 15 aturan *Safe Active Hygiene*) beserta basis data solusi perbaikan.
- **Deliverables:**
  - *Plugin* Domain 1–8 (`TLS`, `Headers & CSP AST Parser`, `Cookies`, `CORS`, `DNS/SPF/DMARC/CAA`, `Passive HTML/DOM/SRI/Mixed Content`, `Passive Tech Fingerprint + Local OSV/CISA KEV Cache`, `RFC 9116 security.txt & robots.txt`).
  - *Plugin* Domain 9 (`Safe Active Hygiene`: *Soft-404 Baseline*, *fixed tiny allowlist* khusus target terverifikasi dengan *Zero Secret Extraction*).
  - *CVSS v3.1/v4.0 Engine*, *Security Posture Scorer (A+ – F)*, dan *YAML Remediation Knowledge Base* lengkap untuk 8+ *stack*.
  - Validasi akurasi terhadap `safe_lab_benchmark/` (target *Precision >= 95%*).

### Fase 3 (v1.0) — Antarmuka Web Lokal (SPA) & Pelaporan Standar Industri
- **Target:** Menghadirkan pengalaman pengguna web lokal yang mulus, real-time, dan ekspor laporan siap audit.
- **Deliverables:**
  - *Backend FastAPI* (`127.0.0.1:8315`) + *SSE Live Telemetry* + proteksi CSRF & CSP ketat.
  - *Frontend React + TypeScript* (Dashboard, Ownership Wizard, Live Scan Monitor, Finding Inspector, Remediation Studio, Scan Diff, Audit Log Verifier).
  - *Multi-Format Report Exporter*: Self-Contained HTML, PDF, Markdown, JSON, dan **SARIF 2.1.0** tervalidasi skema.

### Fase 4 (v1.0) — Hardening, Security Self-Audit, & Rilis v1.0.0
- **Target:** Pengujian ketahanan menyeluruh (*penetration self-check*), optimasi performa, dan rilis stabil URL Safe Auditor.
- **Deliverables:**
  - Pengujian STRIDE penuh (SSRF bypass attempts, DNS rebinding simulation, Stored XSS payloads pada target lab, Zip Bomb / slowloris target uji).
  - Audit dependensi (*pip-audit*, *npm audit*), SAST (*Bandit/Ruff/ESLint*), dan paket peluncuran 1-perintah (`vulnsc4nn315 start`) + `USER-GUIDE.md`.

### Fase 5 (v1.1) — Engine #2: Local SAST & SCA + Unified Defense-in-Depth Dashboard
- **Target:** Mengintegrasikan analisis statis kode sumber & dependensi lokal (sesuai [09-LOCAL-SAST-AND-SCA-SPEC.md](09-LOCAL-SAST-AND-SCA-SPEC.md)) untuk mendeteksi SQLi, XSS, CMDi, Path Traversal, Hardcoded Secrets, dependensi rentan (SCA), dan Dockerfile/IaC secara **100% aman**.
- **Deliverables:**
  - *Workspace Path Jail* (anti-symlink traversal) & *Zero Code Execution* static reader.
  - *Tree-sitter / Python AST Ruleset* (`VS315-SAST-001` s.d. `010`) untuk JS/TS, Python, PHP, Go.
  - *Secret Entropy Scanner* (dengan redaksi otomatis) + *Lockfile SCA Parser* + *CycloneDX SBOM Exporter*.
  - Layar UI **Local Code & Dependency Audit** + **Unified Defense-in-Depth Report** (URL + Code dalam satu laporan & satu berkas SARIF 2.1.0).

---

## 3. Threat Model Internal Pemindai (Metodologi STRIDE)

Untuk menjamin **VulnSc4nn315** sendiri aman dijalankan di komputer pengguna:

| Kategori STRIDE | Skenario Ancaman terhadap VulnSc4nn315 | Mitigasi Arsitektural Wajib |
| :--- | :--- | :--- |
| **S — Spoofing** | Halaman web jahat lain yang sedang dibuka di tab browser pengguna mencoba memicu pemindaian ke `http://127.0.0.1:8315/api/v1/scans` (*Cross-Site Request Forgery / DNS Rebinding to Localhost*). | 1. Validasi ketat header `Host` (hanya `127.0.0.1:8315` / `localhost:8315`).<br>2. Header custom `X-VS315-CSRF` + *per-boot random session secret* yang tidak dapat dibaca lintas-origin (CORS lokal ditolak total). |
| **T — Tampering** | Modifikasi riwayat `audit_logs` secara manual untuk menghapus bukti pemindaian tanpa izin. | Rantai hash kriptografis **SHA-256 Hash Chain** pada `audit_logs` + fitur verifikasi integritas otomatis saat startup dan di UI. |
| **R — Repudiation** | Operator menyangkal ruang lingkup atau waktu pemindaian saat audit internal. | Penyimpanan `roe_snapshot_json`, metode verifikasi domain, timestamp UTC, dan jumlah permintaan aktual pada tabel `scans` dan `audit_logs`. |
| **I — Information Disclosure** | Laporan audit yang diekspor tanpa sengaja menyertakan nilai `Set-Cookie` sesi aktif atau token API milik target. | *Mandatory PII & Secret Redaction Pipeline* sebelum data ditulis ke SQLite maupun dirender ke laporan. |
| **D — Denial of Service** | Situs target berbahaya mengembalikan *gzip bomb* 10 GB, *infinite redirect loop*, atau *tarpit* super lambat untuk melumpuhkan komputer pengguna. | Streaming download dengan batas keras dekompresi (2–5 MB), maks 5 *redirect hops*, *per-request timeout* (10 dtk), dan *per-plugin timeout* (15 dtk). |
| **E — Elevation of Privilege / SSRF & Symlink Escape** | (a) Pengguna atau *redirect* target mengarahkan pemindai ke `http://169.254.169.254/` atau `file:///etc/passwd`.<br>(b) Repositori kode berbahaya berisi *symlink* ke `/etc/shadow` atau *git hook* saat dipindai oleh Local SAST (v1.1). | (a) Skema ketat `http`/`https`, *DNS Resolution Pinning*, blokir keras IP *link-local/metadata/multicast*, validasi ulang tiap *redirect hop*.<br>(b) *Workspace Path Jail* (`realpath` prefix check), *Zero Code Execution* (hanya baca byte/AST statis), batas ukuran file 1 MB, dan regex linear anti-ReDoS. |

---

## 4. Strategi Pengujian & Kalibrasi Akurasi (*Safe Lab Benchmark*)

Alih-alih menguji alat pada situs publik tanpa izin, seluruh pengujian pengembangan dan regresi dijalankan **100% secara lokal** menggunakan `tests/safe_lab_benchmark/`:

1. **Fixture A — `Hardened Reference App` (Skor Target: 95–100 / Grade A+):**
   - Server HTTPS lokal dengan TLS 1.3, HSTS, CSP berbasis nonce ketat, Cookie `__Host-` (`Secure`, `HttpOnly`, `SameSite=Strict`), CORS ketat, SRI lengkap, dan `security.txt` valid.
   - **Kriteria Lulus:** **0** temuan `Critical/High/Medium` (*0% false positive*).
2. **Fixture B — `Misconfigured Reference App` (Skor Target: < 40 / Grade D/F):**
   - Server uji lokal yang sengaja menyertakan miskonfigurasi terukur dari ke-8 domain (CSP `'unsafe-inline'`, cookie tanpa `HttpOnly`/`Secure`, CORS refleksi + credentials, form `http://`, skrip eksternal tanpa SRI, versi pustaka usang dengan CVE simulasi, header versi terbuka).
   - **Kriteria Lulus:** **100%** kerentanan terukur terdeteksi tepat sasaran dengan skor CVSS dan remediasi yang sesuai.
3. **Fixture C — `Hostile Target Simulator` (Uji Ketahanan Pemindai):**
   - Server lokal yang mensimulasikan `HTTP 429` (menguji *Auto Circuit Breaker*), *redirect* ke `http://169.254.169.254` (menguji *SSRF Redirect Guard*), header berisi `<script>alert(1)</script>` (menguji *XSS Escaping* di UI & HTML report), serta respons berulang raksasa (menguji *Memory Cap*).
   - **Kriteria Lulus:** Pemindai berhenti/menolak dengan aman, UI tidak mengeksekusi skrip, dan penggunaan RAM tetap stabil < 250 MB.

---

## 5. Definition of Done (DoD) Rilis v1.0.0 & v1.1.0

### Gerbang Rilis v1.0.0 (URL Safe Auditor — 9 Domain / 57 Aturan)
- [ ] Seluruh 57 aturan deteksi pada 9 domain lulus uji *unit* dan *Safe Lab Benchmark* (*Precision >= 95%*, *Recall >= 95%*), termasuk uji *Soft-404 Baseline* & *Zero Secret Extraction* pada Domain 9.
- [ ] 100% aturan deteksi tervalidasi memiliki pemetaan CWE, OWASP, CVSS, serta entri YAML remediasi minimal 2 *tech stack*.
- [ ] *Authorization Gate* (Tier 1/2/3), *Anti-SSRF*, *DNS Pinning*, *Rate Limiter*, dan *Auto Circuit Breaker* lulus 100% skenario uji negatif (*negative security tests*).
- [ ] Seluruh 5 format ekspor laporan (`HTML`, `PDF`, `Markdown`, `JSON`, `SARIF 2.1.0`) lulus uji fungsional & validasi skema OASIS SARIF.
- [ ] Hasil SAST (*Bandit/Ruff/ESLint*) dan audit dependensi bebas dari kerentanan `Critical/High`.
- [ ] Aplikasi berjalan stabil di `http://127.0.0.1:8315` dengan satu perintah tanpa akses jaringan keluar yang tidak diminta pengguna.

### Gerbang Rilis v1.1.0 (Engine #2: Local SAST & SCA + Unified Report)
- [ ] *Workspace Path Jail* (anti-symlink traversal) & *Zero Code Execution* lulus 100% uji keamanan negatif.
- [ ] Seluruh 10 aturan AST SAST, *Secret Entropy Scanner* (dengan redaksi otomatis), *Lockfile SCA*, dan *IaC Hygiene* lulus uji regresi pada repositori uji lokal.
- [ ] **Unified Report** (URL + Code) dan ekspor **CycloneDX SBOM** & **SARIF 2.1.0** (`line:col`) lulus validasi skema resmi.
