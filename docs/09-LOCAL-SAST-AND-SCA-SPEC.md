# 09 — Spesifikasi Modul Local SAST & SCA (Hybrid Defense-in-Depth v1.1)

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0  
> **Standar Acuan:** OWASP Top 10:2021 · OWASP ASVS 4.0.3 · OWASP SAMM · MITRE CWE Top 25 · OSV Schema · CycloneDX SBOM · OASIS SARIF 2.1.0

---

## 1. Rasional Arsitektural: Mengapa Local SAST & SCA?

Pemindai berbasis URL yang **100% aman (*safe-by-design*)** sangat unggul untuk menilai keamanan *runtime*, kriptografi TLS, kebijakan *browser* (CSP/CORS/Cookie), DNS, dan eksposur konfigurasi — **namun secara prinsip tidak boleh menembakkan *payload* eksploitasi** (SQL Injection, XSS, Command Injection, Path Traversal, Deserialization) ke *server* target.

Untuk tetap mampu menemukan kerentanan aplikasi tingkat kode secara **presisi, legal, dan 0% risiko terhadap *server* produksi**, **VulnSc4nn315 v1.1** menyediakan **Engine #2: Local SAST & SCA Auditor** yang berjalan 100% *offline/local* langsung pada direktori kode sumber proyek milik pengguna.

| Dimensi | URL Safe Auditor (Engine #1 — v1.0) | Local SAST & SCA Auditor (Engine #2 — v1.1) |
| :--- | :--- | :--- |
| **Input** | URL terotorisasi (`https://...` / `localhost`) | Direktori repositori kode lokal milik pengguna |
| **Jenis Celah yang Ditemukan** | TLS/Crypto, Headers/CSP, Cookies, CORS, DNS, DOM/SRI, Safe Active Hygiene, Runtime CVE | **SQLi, XSS, Command Injection, Path Traversal, SSRF, Unsafe Deserialization, Hardcoded Secrets, Vulnerable Dependencies (SCA), IaC/Dockerfile Misconfig** |
| **Risiko ke Server Target** | **0% (Read-Only / Non-Destructive)** | **0% (Static Parsing Only — Tanpa Eksekusi Kode)** |
| **Presisi Remediasi** | Konfigurasi *Web Server / Framework / DNS* | **Nama File, Nomor Baris (`line:col`), & Diff Kode Perbaikan** |

---

## 2. Empat Pilar Analisis Statis Lokal

### 2.1 Pilar 1 — Static Application Security Testing (SAST / AST Code Analysis)
Menggunakan *parser* **Abstract Syntax Tree (AST)** (berbasis `tree-sitter` / Python `ast` / aturan deklaratif YAML kompatibel pola Semgrep) — **bukan sekadar *regex* mentah** — agar meminimalkan *false positive* (misalnya mengabaikan komentar kode atau *string literal* di file test).

#### Cakupan Bahasa Target (v1.1)
- **JavaScript / TypeScript** (Node.js, Express, Next.js, React, Vue)
- **Python** (Django, FastAPI, Flask)
- **PHP** (Laravel, CodeIgniter, Native PHP)
- **Go** (`net/http`, Gin, Fiber)

#### Katalog Aturan Inti SAST (`VS315-SAST-*`)
| Rule ID | Kategori Kerentanan | Severity | CWE | OWASP Top 10 | Pola AST yang Dideteksi |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-SAST-001` | SQL Injection (String Concatenation / Interpolation ke Query) | **CRITICAL** | CWE-89 | A03:2021 | Variabel input pengguna digabung langsung ke `execute()`, `query()`, `raw()`, alih-alih *parameterized query / prepared statement*. |
| `VS315-SAST-002` | Cross-Site Scripting (Unsafe DOM Sink / Unescaped Template) | **HIGH** | CWE-79 | A03:2021 | Penggunaan `innerHTML`, `dangerouslySetInnerHTML`, `document.write`, `mark_safe()`, atau `{!! $var !!}` tanpa sanitasi (*DOMPurify/escaping*). |
| `VS315-SAST-003` | OS Command Injection | **CRITICAL** | CWE-78 | A03:2021 | `subprocess.*(..., shell=True)`, `os.system()`, `child_process.exec()`, `shell_exec()` menerima argumen dinamis. |
| `VS315-SAST-004` | Path Traversal / Arbitrary File Read-Write | **HIGH** | CWE-22 | A01:2021 | `open()`, `fs.readFile()`, `os.path.join()` menggunakan input eksternal tanpa kanonikalisasi & pengecekan batas direktori (*realpath prefix check*). |
| `VS315-SAST-005` | Server-Side Request Forgery (SSRF Sink) | **HIGH** | CWE-918 | A10:2021 | Pemanggilan HTTP klien (`requests.get`, `fetch`, `axios`, `curl_exec`) ke URL dinamis tanpa *allowlist* atau validasi IP privat. |
| `VS315-SAST-006` | Unsafe Deserialization & Dynamic Code Eval | **CRITICAL** | CWE-502 / CWE-94 | A08:2021 | `pickle.loads()`, `yaml.load()` tanpa `SafeLoader`, PHP `unserialize()`, JS `eval()`/`new Function()` dengan data tak tepercaya. |
| `VS315-SAST-007` | Weak Cryptography & Insecure Randomness | **MEDIUM** | CWE-327 / CWE-338 | A02:2021 | Hashing kata sandi dengan `MD5`/`SHA1` (tanpa `Argon2`/`bcrypt`), cipher `DES`/`RC4`/`ECB`, atau `Math.random()`/`random` untuk token keamanan. |
| `VS315-SAST-008` | Insecure JWT Verification | **HIGH** | CWE-347 | A07:2021 | `jwt.decode(..., options={"verify_signature": False})`, mengizinkan algoritma `none`, atau *hardcoded weak JWT secret*. |
| `VS315-SAST-009` | Production Debug Mode & Permissive Framework Config | **MEDIUM** | CWE-489 | A05:2021 | `DEBUG = True` (Django), `app.run(debug=True)` (Flask), `APP_DEBUG=true` (Laravel), `verify=False` / `rejectUnauthorized: false` pada klien TLS. |
| `VS315-SAST-010` | Missing CSRF / Permissive CORS in Application Code | **MEDIUM** | CWE-352 / CWE-942 | A01:2021 | `@csrf_exempt` berlebih, atau konfigurasi CORS `allow_origins=["*"]` bersama `allow_credentials=True` di kode *backend*. |

---

### 2.2 Pilar 2 — Secret & Credential Hygiene Scanner (`VS315-SEC-*`)
Mendeteksi rahasia yang tidak sengaja tertinggal di kode sumber menggunakan kombinasi **pola tervalidasi (*verified regex prefix*) + perhitungan *Shannon Entropy*** + daftar pengecualian *placeholder* (`YOUR_API_KEY`, `example`, `dummy`, `test_`):
- Kunci privat kriptografi (`-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----`).
- Kredensial penyedia cloud (AWS Access Key `AKIA...`, GCP Service Account JSON, GitHub PAT `ghp_`/`github_pat_`, Stripe Live Key `sk_live_`).
- *Database connection URI* yang mengandung kata sandi eksplisit (`postgres://user:pass@host`, `mongodb+srv://...`).
- **Aturan Wajib Privasi:** Nilai rahasia **TIDAK PERNAH disimpan utuh** di basis data atau laporan — otomatis disamarkan menjadi format `ghp_****...**** (len=40, line 18)`.

---

### 2.3 Pilar 3 — Software Composition Analysis (`VS315-SCA-*`)
Memindai berkas *manifest* & *lockfile* proyek untuk mengidentifikasi pustaka pihak ketiga yang rentan tanpa perlu menjalankan `npm install` atau `pip install`:
- **Format Didukung:** `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `pyproject.toml`, `composer.lock`, `go.mod`/`go.sum`.
- **Sumber Data Lokal:** Dicocokkan terhadap *local SQLite cache* **OSV.dev** (Open Source Vulnerabilities) + penandaan prioritas **CISA KEV** (*Known Exploited Vulnerabilities*).
- **Keluaran Tambahan:**
  - Rekomendasi **Fixed Version** tepat sasaran (misal: `Upgrade lodash 4.17.19 -> >= 4.17.21`).
  - Opsi ekspor **SBOM (Software Bill of Materials)** ringkas dalam format **CycloneDX JSON**.

---

### 2.4 Pilar 4 — Infrastructure & Container Config Hygiene (`VS315-IAC-*`)
Analisis statis ringan untuk berkas konfigurasi *deployment* di dalam repositori:
- `Dockerfile`: berjalan sebagai `USER root`, base image `:latest` tanpa *pinning*, penyalinan file `.env`, atau `ENV` berisi rahasia.
- `docker-compose.yml`: pemetaan port sensitif ke `0.0.0.0`, mode `privileged: true`.
- `nginx.conf` / `.htaccess`: pengecekan *header* keamanan & blokir akses berkas tersembunyi (`location ~ /\.`).

---

## 3. Keamanan Internal Modul SAST & SCA (*Static Engine Hardening*)

Karena pengguna dapat memindai repositori kode yang berasal dari pihak ketiga atau proyek lama yang tidak sepenuhnya tepercaya:
1. **Zero Code Execution Guarantee:** Mesin SAST/SCA **HANYA membaca berkas sebagai teks/byte statis**. Dilarang keras mengeksekusi `import`, `eval`, *build script*, `npm postinstall`, atau *git hook* dari direktori proyek yang dipindai.
2. **Workspace Path Jail & Anti-Symlink Traversal:** Setiap berkas yang dibaca wajib melalui validasi `os.path.realpath()` agar tetap berada di dalam direktori akar (*root workspace*) yang dipilih pengguna. *Symlink* yang keluar dari direktori target otomatis diabaikan dan dicatat sebagai peringatan.
3. **File Size, Binary, & Ignore Guards:**
   - Menghormati `.gitignore` serta otomatis mengecualikan direktori dependensi/aset besar (`node_modules/`, `.git/`, `venv/`, `vendor/`, `dist/`, `build/`).
   - Batas ukuran berkas sumber tunggal maks **1 MB**; berkas biner dilewati otomatis.
   - Seluruh pola *regex* wajib berkinerja linear (*ReDoS-safe*).

---

## 4. Integrasi Unified Defense-in-Depth Reporting

Pada antarmuka web lokal dan ekspor laporan (**HTML, PDF, Markdown, JSON, SARIF 2.1.0**), pengguna dapat memilih:
1. **URL Security Report** (hanya Engine #1),
2. **Code & Dependency Security Report** (hanya Engine #2), atau
3. **Unified Application Security Report** — menggabungkan temuan *runtime* URL dan temuan kode sumber/dependensi proyek yang sama dalam satu *Executive Dashboard*, satu **OWASP Top 10 & ASVS Coverage Matrix**, dan satu berkas **SARIF 2.1.0** (lengkap dengan `artifactLocation.uri` dan `region.startLine` agar langsung menyorot baris kode bermasalah di VS Code atau GitHub Code Scanning).
