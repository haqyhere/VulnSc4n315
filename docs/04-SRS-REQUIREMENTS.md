# 04 — Software Requirements Specification (SRS)

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Hybrid Defense-in-Depth — Opsi B)  
> **Standar Acuan:** ISO/IEC/IEEE 29148:2018 (Systems and Software Engineering — Requirements Engineering)

---

## 1. Pendahuluan & Konvensi Prioritas

Dokumen ini menetapkan seluruh kebutuhan fungsional, non-fungsional, keamanan internal pemindai, dan antarmuka sistem **VulnSc4nn315**. Prioritas menggunakan metode **MoSCoW**:
- **MUST (M):** Wajib hadir pada rilis MVP v1.0 agar sistem aman, sah secara hukum, dan bermanfaat.
- **SHOULD (S):** Sangat disarankan pada v1.0/v1.1 untuk kelengkapan kualitas profesional.
- **COULD (C):** Fitur peningkatan lanjutan (*v1.2+*).

---

## 2. Kebutuhan Fungsional (*Functional Requirements*)

### 2.1 Manajemen Target & Gerbang Otorisasi (`FR-AUTH`)
| ID | Prioritas | Deskripsi Kebutuhan | Kriteria Penerimaan (*Acceptance Criteria*) |
| :--- | :-: | :--- | :--- |
| **FR-AUTH-01** | **M** | Sistem harus menerima input URL (`http://` atau `https://`), melakukan normalisasi (*canonicalization*), serta memvalidasi sintaks RFC 3986. | URL non-HTTP(S) (misal `file://`, `ftp://`, `javascript:`, `gopher://`) ditolak seketika dengan pesan kesalahan terstruktur. |
| **FR-AUTH-02** | **M** | Sistem harus mengklasifikasikan target ke dalam Tier 1 (*Loopback/Local*), Tier 2 (*Private RFC1918/LAN*), atau Tier 3 (*Public Domain*). | Klasifikasi didasarkan pada hasil resolusi IP aktual, bukan sekadar nama *hostname* (mencegah *bypass* via DNS yang mengarah ke `127.0.0.1`). |
| **FR-AUTH-03** | **M** | Untuk Tier 3 (target publik), sistem wajib memblokir pemindaian hingga kepemilikan/otorisasi terverifikasi melalui DNS TXT (`_vulnsc4nn315-verify`), file `/.well-known/vulnsc4nn315-verify.txt`, atau HTML `<meta name="vulnsc4nn315-verify">`. | Pemindaian publik tanpa token tervalidasi menghasilkan status `403 AUTHORIZATION_REQUIRED` dan tidak mengirim permintaan inspeksi apa pun. |
| **FR-AUTH-04** | **M** | Sistem harus menyajikan dialog *Rules of Engagement (RoE)* singkat (cakupan, batas permintaan, pernyataan otorisasi) yang harus disetujui sebelum setiap sesi pemindaian dimulai. | Sesi pemindaian menyimpan `roe_accepted_at`, `verification_method`, dan `scope_lock_host` di *audit log*. |
| **FR-AUTH-05** | **S** | Sistem mendukung mode *Signed Offline Authorization* yang nonaktif secara default (hanya aktif lewat `policy.yaml` lokal) untuk auditor yang memiliki surat izin tertulis. | Sistem mencatat nomor surat izin, identitas auditor, dan hash SHA-256 dokumen izin pada *audit log*. |

### 2.2 Mesin Pemindaian Aman (*Safe Scanning Engine* — `FR-SCAN`)
| ID | Prioritas | Deskripsi Kebutuhan | Kriteria Penerimaan (*Acceptance Criteria*) |
| :--- | :-: | :--- | :--- |
| **FR-SCAN-01** | **M** | Sistem menyediakan 3 profil pemindaian: **Quick Posture** (1 URL, <= 15 permintaan), **Standard Safe Audit** (hingga 20 halaman same-origin, kedalaman 2), dan **Deep Compliance Audit** (hingga 50 halaman, kedalaman 3, termasuk korelasi CVE & DNS lengkap). | Pengguna dapat memilih profil sebelum memulai; seluruh batas (*caps*) ditegakkan secara keras di *backend*. |
| **FR-SCAN-02** | **M** | Sistem menjalankan 9 domain deteksi URL aman (TLS/Crypto, Security Headers & CSP, Cookies & Session, CORS, DNS & Email, Passive HTML/DOM & Surface, Passive Tech Fingerprint & CVE Advisory, Compliance/Metadata, serta **Safe Active Hygiene** khusus target terverifikasi). | Setiap modul dapat diaktifkan/dinonaktifkan secara modular; Domain 9 menerapkan *Soft-404 Baseline* & *Zero Secret Extraction*; kegagalan 1 modul tidak menjatuhkan keseluruhan pemindaian (*fault isolation*). |
| **FR-SCAN-03** | **M** | Sistem mengalirkan progres pemindaian secara *real-time* ke antarmuka web lokal melalui *Server-Sent Events (SSE)*, termasuk modul aktif, jumlah permintaan terkirim, dan temuan sementara. | Antarmuka menampilkan progres *live* dengan latensi < 1 detik tanpa perlu *refresh* halaman. |
| **FR-SCAN-04** | **M** | Pengguna dapat membatalkan (*Cancel / Graceful Stop*) pemindaian yang sedang berjalan kapan saja. | Pembatalan menghentikan seluruh *worker* dalam <= 2 detik dan tetap menyimpan hasil parsial berstatus `CANCELLED`. |
| **FR-SCAN-05** | **M** | Sistem menerapkan *Auto Circuit Breaker*: menghentikan pemindaian otomatis jika menerima 2x HTTP `429`/`503`, tantangan CAPTCHA/WAF block, atau 5 *timeout* beruntun. | Pemindaian berhenti dengan status `HALTED_SAFELY` beserta alasan teknis yang jelas. |
| **FR-SCAN-06** | **S** | Sistem mendukung sinkronisasi basis data CVE/OSV lokal (via feed resmi OSV.dev / CISA KEV / NVD API opsional) dan dapat beroperasi penuh dalam mode *offline* menggunakan *cache* lokal. | Jika tidak ada koneksi internet saat memindai `localhost`, sistem tetap menjalankan korelasi CVE dari *cache* lokal tanpa gagal. |

### 2.3 Analisis Temuan, Standar, & Remediasi (`FR-FIND`)
| ID | Prioritas | Deskripsi Kebutuhan | Kriteria Penerimaan (*Acceptance Criteria*) |
| :--- | :-: | :--- | :--- |
| **FR-FIND-01** | **M** | Setiap temuan menampilkan: Judul, Rule ID, Severity, Skor & Vektor CVSS, Confidence, Bukti Teknis (*redacted*), Dampak Risiko, Pemetaan Standar (OWASP Top 10, ASVS, WSTG, CWE, ISO 27001), dan Panduan Remediasi. | Validasi skema otomatis memastikan tidak ada kolom wajib yang kosong. |
| **FR-FIND-02** | **M** | Sistem menyediakan **Remediation Studio**: cuplikan kode/konfigurasi perbaikan defensif siap salin yang dapat difilter menurut *stack* (Nginx, Apache, Cloudflare, Express.js, Laravel, Django, Next.js, Go). | Setiap aturan memiliki minimal 2 contoh *stack* relevan + daftar periksa verifikasi ulang (*How to Verify Fix*). |
| **FR-FIND-03** | **M** | Sistem menghitung **Security Posture Score (0–100)** dan **Grade (A+ hingga F)** serta ringkasan kepatuhan terhadap OWASP Top 10 & ASVS. | Perhitungan bersifat deterministik dan sesuai rumus pada `03-INTERNATIONAL-STANDARDS-FRAMEWORK.md`. |
| **FR-FIND-04** | **S** | Sistem menyediakan fitur **Scan Diff / Regression Comparison** untuk membandingkan 2 hasil pemindaian pada target yang sama (*Fixed*, *New*, *Persisting*, *Score Delta*). | Pengguna dapat langsung melihat kerentanan apa yang sudah berhasil diperbaiki setelah *hardening*. |

### 2.4 Pelaporan & Audit Trail (`FR-REP`)
| ID | Prioritas | Deskripsi Kebutuhan | Kriteria Penerimaan (*Acceptance Criteria*) |
| :--- | :-: | :--- | :--- |
| **FR-REP-01** | **M** | Ekspor laporan dalam format **HTML mandiri (*self-contained*)**, **PDF (via Print/Headless rendering)**, **Markdown (`.md`)**, **JSON (`.json`)**, dan **SARIF 2.1.0 (`.sarif.json`)**. | File SARIF 2.1.0 lulus validasi skema resmi OASIS SARIF; HTML/PDF bebas dari injeksi skrip. |
| **FR-REP-02** | **M** | Seluruh aktivitas otorisasi dan pemindaian dicatat dalam *Immutable Audit Log* lokal dengan rantai hash SHA-256 yang dapat diverifikasi integritasnya. | Tombol "Verify Audit Integrity" memvalidasi seluruh rantai hash dan melaporkan jika ada manipulasi. |
| **FR-REP-03** | **S** | Manajemen riwayat pemindaian: pencarian, penyaringan berdasarkan domain/grade/tanggal, serta penghapusan permanen (*secure delete*) untuk kepatuhan retensi data. | Penghapusan pemindaian menghapus seluruh temuan & bukti terkait secara tuntas (*cascading delete*). |

### 2.5 Modul Local SAST & SCA (Engine #2 — Rilis v1.1 — `FR-SAST`)
| ID | Prioritas | Deskripsi Kebutuhan | Kriteria Penerimaan (*Acceptance Criteria*) |
| :--- | :-: | :--- | :--- |
| **FR-SAST-01** | **S** | Pengguna dapat memilih direktori proyek kode lokal untuk dipindai secara statis terhadap kerentanan kode (SQLi, XSS, CMDi, Path Traversal, SSRF, Unsafe Deserialization, Weak Crypto, JWT, Debug Config) menggunakan *AST parser*. | Setiap temuan menyertakan path relatif, nomor baris (`line:col`), cuplikan kode ter-sanitasi, CWE/OWASP/CVSS, dan rekomendasi perbaikan. |
| **FR-SAST-02** | **S** | Sistem memindai *hardcoded secrets/credentials* (API Key, Private Key, DB URI) dengan validasi entropi & pengecualian *placeholder*. | Nilai rahasia otomatis di-*redact* sebelum disimpan ke SQLite atau laporan. |
| **FR-SAST-03** | **S** | Sistem memindai *lockfile/manifest* (`package-lock.json`, `requirements.txt`, `composer.lock`, `go.sum`, dll.) terhadap *local OSV/CISA KEV cache* dan menghasilkan rekomendasi versi aman serta opsi ekspor **CycloneDX SBOM**. | Berfungsi penuh dalam mode *offline* menggunakan *local cache*. |
| **FR-SAST-04** | **S** | Sistem mendukung **Unified Report** yang menggabungkan temuan URL Audit (v1.0) dan Local SAST/SCA (v1.1) untuk satu aplikasi ke dalam satu dasbor dan satu berkas **SARIF 2.1.0**. | File SARIF memuat hasil URL dan lokasi baris kode secara valid sesuai skema OASIS SARIF 2.1.0. |

---

## 3. Kebutuhan Keamanan Internal Pemindai (*Scanner Self-Security Requirements* — `SEC`)

Karena **VulnSc4nn315** adalah aplikasi web lokal yang memproses URL dan HTML dari sistem eksternal, pemindai **wajib terlindungi secara ketat dari serangan balik**:

| ID | Ancaman Target | Kontrol Keamanan Wajib (`MUST`) |
| :--- | :--- | :--- |
| **SEC-01** | **Eksposur ke Jaringan Publik** | *Web server* lokal **hanya mengikat (*bind*) ke `127.0.0.1`** secara default (tidak pernah `0.0.0.0`). Ditambah *local session token* / *CSRF token* untuk seluruh endpoint mutatif (`POST`/`DELETE`). |
| **SEC-02** | **SSRF ke Cloud Metadata & Link-Local** | Blokir keras (*hard block*, tidak dapat dioverride) terhadap rentang IP *link-local* & *cloud metadata*: `169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), dan alamat multicast/broadcast. |
| **SEC-03** | **DNS Rebinding Attack** | *Transport Layer* wajib melakukan **DNS Resolution Pinning**: IP hasil resolusi divalidasi terhadap kebijakan Tier & anti-SSRF terlebih dahulu, lalu soket TCP dibuka langsung ke alamat IP tervalidasi tersebut (bukan *re-resolve* ulang saat koneksi). Validasi diulang pada **setiap** *HTTP Redirect hop*. |
| **SEC-04** | **Stored XSS di Dashboard / Laporan** | Seluruh data dari target (judul halaman, nilai *header*, teks *script*, URL, nama sertifikat) diperlakukan sebagai **untrusted data**: *auto-escaped* di React/templating, dilarang `dangerouslySetInnerHTML`, dan *Local Web UI* menerapkan header keamanan ketat (`Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'`). |
| **SEC-05** | **Resource Exhaustion / Zip Bomb** | Pembatasan ukuran respons terkompresi maupun pasca-dekompresi (*gzip/brotli streaming cap* maks 2–5 MB), batas kedalaman parsing DOM, serta batas waktu *regex* (*linear-time regex* / tanpa *catastrophic backtracking ReDoS*). |
| **SEC-06** | **Path Traversal saat Ekspor Laporan** | Nama berkas laporan disanitasi ketat (`^[a-zA-Z0-9._-]+$`) dan hanya ditulis di direktori ekspor terisolasi milik aplikasi. |
| **SEC-07** | **SQL Injection Lokal** | Seluruh kueri basis data SQLite wajib menggunakan *parameterized queries / prepared statements* melalui ORM/query builder tervalidasi. |
| **SEC-08** | **Kebocoran Rahasia Target (*PII/Secrets*)** | *Redaction middleware* wajib menyamarkan nilai *cookie*, *Authorization header*, isi berkas eksposur Domain 9, dan *hardcoded secret* SAST sebelum penyimpanan atau ekspor. |
| **SEC-09** | **Symlink / Path Traversal saat Local SAST** | *Workspace Path Jail*: setiap berkas kode yang dibaca Engine #2 wajib diverifikasi via `realpath()` berada di dalam direktori target yang dipilih; *symlink* keluar direktori ditolak otomatis. |
| **SEC-10** | **Code Execution via Malicious Repo (SAST)** | *Zero Code Execution Guarantee*: Engine #2 hanya melakukan pembacaan teks/AST statis — dilarang keras mengeksekusi `import`, `eval`, *git hooks*, atau *package scripts* dari repositori yang dipindai. |

---

## 4. Kebutuhan Non-Fungsional (*Non-Functional Requirements* — `NFR`)

| ID | Kategori | Target Spesifikasi |
| :--- | :--- | :--- |
| **NFR-01** | **Performa** | *Quick Scan* <= 30 detik; *Standard Scan* (20 halaman) <= 3 menit; *UI First Contentful Paint* <= 1 detik di mesin lokal standar (4 GB RAM, 2 vCPU). |
| **NFR-02** | **Keandalan (*Reliability*)** | *Plugin timeout isolation*: setiap modul memiliki *timeout* independen (15 detik) sehingga kegagalan DNS/TLS parsial tidak menggagalkan laporan akhir. |
| **NFR-03** | **Portabilitas** | Berjalan mulus pada Linux (Debian/Kali/Ubuntu), macOS, dan Windows 10/11 dengan ketergantungan minimal (Python 3.11+ / SQLite bawaan + frontend terkompilasi statis atau Docker opsional). |
| **NFR-04** | **Ekstensibilitas (*Maintainability*)** | Penambahan aturan deteksi baru cukup menambahkan 1 berkas *plugin* standar + 1 entri YAML *remediation* tanpa mengubah inti mesin (*Open/Closed Principle*). |
| **NFR-05** | **Aksesibilitas & Keterbacaan** | Antarmuka web mematuhi rasio kontras **WCAG 2.1 AA**, mendukung *dark/light mode*, navigasi *keyboard*, dan bahasa Indonesia/Inggris yang jelas. |
| **NFR-06** | **Observabilitas Lokal** | Log terstruktur (*JSON structured logging*) tersimpan secara lokal dengan rotasi berkas otomatis, tanpa mengirim telemetri ke luar. |
