# 01 — Latar Belakang Masalah, Tujuan, Ruang Lingkup, dan Hasil yang Diharapkan

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Hybrid Defense-in-Depth — Opsi B)  
> **Referensi:** ISO/IEC/IEEE 29148 (Concept of Operations & Stakeholder Needs), NIST SP 800-115, OWASP SAMM

---

## 1. Latar Belakang Masalah

### 1.1 Realitas Keamanan Aplikasi Web Modern
Aplikasi web saat ini menjadi tulang punggung layanan publik, perdagangan elektronik, pendidikan, perbankan, hingga infrastruktur organisasi skala kecil dan menengah (UMKM). Namun, percepatan siklus rilis perangkat lunak (*rapid deployment*, *CI/CD*, penggunaan pustaka pihak ketiga, dan *cloud configuration*) kerap tidak diimbangi dengan verifikasi keamanan dasar sebelum dan sesudah aplikasi dipublikasikan.

Berdasarkan laporan keamanan industri global (OWASP Top 10:2021, Verizon DBIR, dan CISA Known Exploited Vulnerabilities):
1. **Security Misconfiguration (OWASP A05:2021)** dan **Cryptographic Failures (OWASP A02:2021)** secara konsisten menjadi akar masalah paling luas dan paling mudah dicegah—seperti kebijakan *Content Security Policy (CSP)* yang lemah atau tidak ada, konfigurasi TLS kedaluwarsa, *cookie* sesi tanpa atribut `HttpOnly`/`Secure`/`SameSite`, kebijakan *CORS* terlalu permisif, hingga kebocoran informasi versi *server/framework*.
2. **Vulnerable and Outdated Components (OWASP A06:2021)** terus menyumbang persentase besar insiden keamanan akibat pengelola aplikasi tidak menyadari bahwa komponen yang terekspos secara publik memiliki CVE aktif yang telah diketahui.
3. **Kesenjangan Alat Audit yang Aman dan Mudah Dipakai:**
   - Di satu sisi, alat *enterprise* (DAST komersial) berbiaya sangat tinggi, rumit dikonfigurasi, dan sering bergantung pada *cloud* pihak ketiga sehingga menimbulkan kekhawatiran privasi data audit.
   - Di sisi lain, alat *open-source* berbasis CLI atau *offensive scanner* sering kali bersifat terlalu agresif (mengirimkan ribuan *payload* destruktif yang dapat mengganggu operasional situs/memicu blokir WAF/berpotensi melanggar hukum), memiliki antarmuka yang sulit dipahami oleh *developer* non-sekuriti, serta hanya memuntahkan daftar temuan mentah tanpa panduan perbaikan (*remediation*) yang terstruktur dan kontekstual.
   - Selain itu, banyak alat pemindai gratis tidak memiliki **mekanisme pengaman kepatuhan hukum** (*authorization gate*, *rate-limiting*, *audit logging*), sehingga rawan disalahgunakan atau menyebabkan risiko hukum bagi penggunanya sendiri.

### 1.2 Analisis Kesenjangan (*Problem Gap Analysis*)

| Dimensi | Pemindai Agresif / CLI Umum | Layanan Scan Cloud Publik | Kebutuhan Nyata Pengguna (Target VulnSc4nn315) |
| :--- | :--- | :--- | :--- |
| **Keamanan terhadap Target** | Berisiko menimbulkan gangguan (*DoS*, korupsi data, log *flooding*). | Bervariasi; tidak selalu transparan terhadap metode *probing*. | **100% Non-Intrusif & Aman**, berbasis inspeksi pasif & *protocol handshake* baca-saja (*read-only*). |
| **Kepatuhan Hukum & Etika** | Tidak memverifikasi izin kepemilikan target. | Sering hanya mengandalkan *checkbox* formalitas. | **Verifikasi kepemilikan teknis wajib** (*DNS TXT* / *well-known*) + *immutable audit trail*. |
| **Privasi Data Audit** | Lokal, namun keluaran mentah sulit dikelola. | Hasil kerentanan tersimpan di *server* pihak ketiga. | **Berjalan 100% di Web Lokal (`127.0.0.1`)**, data audit sepenuhnya milik pengguna. |
| **Kualitas Solusi & Standar** | Minim konteks perbaikan; pemetaan standar tidak konsisten. | Ringkasan terbatas pada paket gratis (*paywalled*). | Pemetaan lengkap **OWASP, CWE, CVSS v3.1/v4.0, ISO 27001** + **kode/konfigurasi perbaikan siap salin**. |
| **Aksesibilitas Pengguna** | Kurva belajar tinggi (CLI kompleks). | Membutuhkan akun, kuota, dan internet terus-menerus. | Antarmuka web lokal modern, intuitif, visual, dan menghasilkan laporan profesional siap presentasi. |

---

## 2. Rumusan Masalah

Berdasarkan latar belakang di atas, perancangan **VulnSc4nn315** menjawab lima rumusan masalah utama:

1. **Bagaimana merancang mekanisme deteksi kerentanan web berbasis URL yang benar-benar mendalam dan akurat tanpa melakukan eksploitasi aktif atau membahayakan stabilitas sistem target?**
2. **Bagaimana menerapkan standar keamanan siber internasional (OWASP Top 10, OWASP ASVS, OWASP WSTG, CWE, CVSS, NIST SP 800-115, ISO/IEC 27001) secara sistematis ke dalam setiap temuan dan perhitungan skor risiko?**
3. **Bagaimana menjamin kepatuhan terhadap peraturan perundang-undangan yang berlaku secara teknis (bukan hanya administratif) agar program tidak dapat digunakan secara sembarangan terhadap target tanpa otorisasi?**
4. **Bagaimana menyajikan hasil pemeriksaan kerentanan melalui antarmuka web lokal yang mudah dipahami, dilengkapi bukti teknis yang dapat diverifikasi, serta solusi perbaikan (*remediation*) yang konkret dan aplikatif?**
5. **Bagaimana memastikan aplikasi pemindai web lokal itu sendiri aman dari kerentanan kritis (seperti SSRF, DNS Rebinding, XSS pada laporan, dan eksposur jaringan lokal)?**

---

## 3. Tujuan Perancangan dan Pengembangan

### 3.1 Tujuan Umum
Membangun rancangan dan fondasi rekayasa yang matang, komprehensif, dan berstandar internasional untuk **VulnSc4nn315**, sebuah aplikasi web lokal pemeriksa kerentanan web via URL yang aman (*safe-by-design*), patuh hukum, akurat, dan berorientasi pada perbaikan (*remediation-first*).

### 3.2 Tujuan Khusus
1. **Menyediakan Mesin Audit URL Multi-Domain yang Aman & Mendalam (v1.0):** Mendeteksi **57 pola kerentanan dan miskonfigurasi nyata** lintas **9 domain** keamanan web (TLS/Kriptografi, HTTP Security Headers & CSP AST, Cookie & Session, CORS, DNS & Email Security, Passive Attack Surface & HTML Hygiene, Passive Technology & CVE Advisory, Compliance Metadata, serta **Safe Active Hygiene** khusus target terverifikasi).
2. **Menyediakan Mesin Analisis Kode & Dependensi Lokal — Local SAST & SCA (v1.1):** Menutup celah yang tidak boleh diuji dengan *exploit payload* via URL (seperti **SQL Injection, XSS, Command Injection, Path Traversal, SSRF, Hardcoded Secrets**, dan paket rentan *SCA*) melalui analisis AST statis 100% lokal dan aman terhadap folder kode proyek pengguna.
2. **Menegakkan Kepatuhan Hukum Secara Arsitektural:** Mewajibkan gerbang otorisasi target (*Target Ownership Verification Gate*), mode lab lokal eksplisit, pembatasan laju (*rate-limiting*), dan *audit log* terintegrasi.
3. **Menghadirkan Sistem Penilaian Risiko Berstandar Global:** Menghitung tingkat keparahan berbasis vektor **CVSS v3.1 & v4.0**, memetakan setiap temuan ke **CWE ID**, **OWASP Top 10:2021**, **OWASP ASVS 4.0.3**, **OWASP WSTG v4.2**, dan **ISO/IEC 27001:2022 Annex A**, serta menyediakan skor agregat postur keamanan (*Security Posture Grade A+ hingga F*).
4. **Menyediakan Panduan Remediasi Siap Terap:** Menghubungkan setiap aturan deteksi dengan *Remediation Knowledge Base* yang menyediakan contoh konfigurasi/kode perbaikan terverifikasi untuk *stack* populer (Nginx, Apache, Cloudflare, Express.js, Laravel, Django, Next.js, Go, IIS).
5. **Menghasilkan Pelaporan Multi-Format Standar Industri:** Memungkinkan ekspor hasil audit dalam format **Executive PDF/HTML**, **Technical Markdown**, **Structured JSON**, serta **SARIF 2.1.0** agar dapat diintegrasikan ke dalam *workflow* GitHub/GitLab/CI-CD.

---

## 4. Ruang Lingkup (*Scope Definition*)

### 4.1 Termasuk dalam Ruang Lingkup (*In-Scope*)
- Pemindaian berbasis URL (`http://` dan `https://`) terhadap target terotorisasi atau lingkungan lokal/lab.
- Inspeksi pasif & *read-only protocol analysis* (HTTP `GET`/`HEAD`/`OPTIONS`, TLS handshake, analisis sertifikat X.509, kueri DNS publik).
- *Bounded Safe Crawling* (kedalaman dan jumlah halaman terbatas secara ketat, menghormati `robots.txt` dan *rate limit*) untuk mendeteksi *mixed content*, formulir tidak aman, *missing SRI*, dan kebocoran metadata pada halaman publik.
- Analisis *header*, *cookie*, *CSP AST parsing*, konfigurasi *CORS* defensif, *Safe Active Hygiene* terbatas (daftar mikro berkas/endpoint konfigurasi standar pada target terverifikasi tanpa ekstraksi isi rahasia), dan korelasi versi teknologi pasif terhadap basis data CVE publik (*OSV / NVD / CISA KEV*).
- **Local SAST & SCA (v1.1):** Pemindaian statis direktori kode sumber lokal (AST security rules, *secret hygiene*, *lockfile SCA + CycloneDX SBOM*, *Dockerfile/IaC hygiene*) tanpa mengeksekusi kode proyek.
- Antarmuka web lokal interaktif (berjalan di `127.0.0.1`), manajemen riwayat pemindaian, perbandingan antar-pemindaian (*diff / regression tracking*), laporan terpadu (*Unified URL + Code Report*), dan ekspor laporan.

### 4.2 Di Luar Ruang Lingkup (*Out-of-Scope — Hard Architectural Red Lines*)
Untuk menjamin keselamatan target dan kepatuhan hukum, fitur-fitur berikut **secara eksplisit DILARANG dan TIDAK AKAN DIBANGUN** dalam VulnSc4nn315:
- Pengiriman *payload* eksploitasi aktif (SQL Injection, Active XSS payload injection, RCE, Command Injection, XXE, SSRF exploitation, Deserialization exploit).
- *Brute-force* autentikasi, *credential stuffing*, atau *password spraying*.
- *Directory/file/parameter brute-force fuzzing* berskala besar yang menyerupai serangan *reconnaissance* agresif atau membebani *server*.
- *Stress testing*, *load flooding*, atau pengujian *Denial of Service (DoS)*.
- Pembuatan *Proof-of-Concept (PoC)* eksploitasi yang dapat dipersenjatai (*weaponizable exploit generation*).

---

## 5. Hasil yang Diharapkan (*Expected Outcomes & Success Metrics*)

### 5.1 Keluaran Sistem (*Deliverables*)
1. **Paket Spesifikasi & Arsitektur Standar Internasional (Fase Saat Ini):** 10 dokumen Markdown terstruktur (`README.md` + `docs/01` hingga `docs/09`) yang menjadi cetak biru tunggal (*Single Source of Truth*) arsitektur *Hybrid Defense-in-Depth* (v1.0 & v1.1).
2. **Aplikasi Web Lokal VulnSc4nn315 v1.0 (URL Safe Auditor):** Sistem *full-stack* lokal terikat `127.0.0.1` dengan 9 domain (57 aturan URL aman), *dashboard* real-time, *Remediation Studio*, dan penyimpanan SQLite.
3. **Ekstensi VulnSc4nn315 v1.1 (Local SAST & SCA Engine):** Modul analisis kode & dependensi statis terintegrasi pada antarmuka lokal yang sama untuk deteksi SQLi, XSS, CMDi, Secrets, dan SCA tanpa risiko terhadap server.
4. **Suite Laporan Profesional Terpadu:** Laporan eksekutif dan teknis (*HTML, PDF, Markdown, JSON, SARIF 2.1.0, CycloneDX SBOM*) yang dapat langsung dijadikan bukti audit internal maupun tiket perbaikan pengembang.

### 5.2 Indikator Kinerja Utama (*Key Performance Indicators / KPIs*)

| ID | Metrik | Target Keberhasilan | Metode Verifikasi |
| :-: | :--- | :--- | :--- |
| **KPI-01** | **Keamanan terhadap Target** | **0** insiden modifikasi data / *downtime* pada target uji. | Uji beban & audit log permintaan (100% metode baca-saja, <= 2 req/detik default). |
| **KPI-02** | **Kepatuhan Otorisasi** | **100%** target publik tidak terverifikasi ditolak oleh *Authorization Gate*. | Pengujian integrasi otomatis terhadap berbagai skenario bypass otorisasi. |
| **KPI-03** | **Akurasi Deteksi (*Precision*)** | **>= 95%** *precision* (*false-positive rate* <= 5%) pada *testbed* terkontrol. | Pengujian terhadap *Safe Benchmark Suite* (aplikasi lokal dengan miskonfigurasi terkontrol). |
| **KPI-04** | **Cakupan Standar Internasional** | **100%** temuan terpetakan ke CWE, OWASP, dan skor CVSS yang valid. | Validasi skema JSON & *automated unit test* pada seluruh katalog aturan. |
| **KPI-05** | **Kelengkapan Remediasi** | **100%** temuan memiliki panduan perbaikan konkret + minimal 2 contoh *stack*. | Audit otomatis *Remediation Knowledge Base* dalam CI. |
| **KPI-06** | **Kinerja Pemindaian** | Selesai dalam **<= 30 detik** untuk *Quick Posture Scan* (1 URL) dan **<= 3 menit** untuk *Standard Bounded Scan* (hingga 25 halaman). | *Benchmark* waktu eksekusi pada target uji lokal & *staging*. |
| **KPI-07** | **Keamanan Internal Pemindai** | **0** temuan *Critical/High* (SSRF, XSS, Path Traversal, Command Injection) pada kode VulnSc4nn315 sendiri. | Pengujian STRIDE, SAST, *dependency audit*, dan uji *SSRF/DNS Rebinding*. |

---

## 6. Profil Pemangku Kepentingan (*Target Users*)

1. **Web Developer & Tech Lead:** Memeriksa hasil *hardening* aplikasi di *localhost*, *staging*, atau produksi milik sendiri sebelum rilis, lalu langsung menyalin potongan perbaikan konfigurasi.
2. **Tim DevSecOps / AppSec Internal:** Melakukan penilaian cepat postur keamanan web organisasi secara berkala dan mengekspor laporan **SARIF 2.1.0** untuk integrasi pelacakan isu.
3. **Auditor Keamanan & Kepatuhan (GRC):** Mendapatkan bukti pemetaan terstruktur terhadap **OWASP ASVS**, **ISO/IEC 27001:2022**, serta jejak audit (*audit log*) bahwa pemeriksaan dilakukan secara legal dan aman.
4. **Mahasiswa / Praktisi Keamanan Defensif:** Mempelajari kerentanan konfigurasi web dan praktik perbaikan standar internasional secara aman di lingkungan laboratorium lokal.
