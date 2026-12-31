# 06 — Katalog Modul Deteksi Aman & Basis Pengetahuan Remediasi

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Diperluas: 9 Domain / 57 Aturan URL Aman)  
> **Standar Acuan:** OWASP WSTG v4.2 · OWASP ASVS 4.0.3 · OWASP Top 10:2021 · MITRE CWE · FIRST CVSS v3.1/v4.0

---

## 1. Ikhtisar 9 Domain Deteksi URL Aman (57 Aturan Inti)

Seluruh 57 aturan berikut dirancang agar **benar-benar mampu menemukan kerentanan dan celah keamanan berdampak nyata** pada aplikasi web modern, dengan **0% risiko eksploitasi/perusakan** terhadap target karena hanya menggunakan inspeksi protokol baca-saja (*TLS handshake*, *HTTP GET/HEAD/OPTIONS*, *DNS query*, *DOM/Header AST parsing*, *Safe Active Hygiene Allowlist* khusus target terverifikasi, dan *passive CVE correlation*).

> **Catatan Hybrid Defense-in-Depth (v1.1):** Untuk kerentanan tingkat kode sumber (SQL Injection, XSS, Command Injection, Path Traversal, Hardcoded Secrets, dan dependensi rentan), deteksi dilakukan secara **100% aman** melalui **Engine #2: Local SAST & SCA** — lihat [09-LOCAL-SAST-AND-SCA-SPEC.md](09-LOCAL-SAST-AND-SCA-SPEC.md).

| # | Kode Domain | Nama Domain Audit | Jumlah Aturan | Fokus Risiko Utama |
| :-: | :--- | :--- | :-: | :--- |
| 1 | `TLS` | Transport Layer & Cryptography | 7 | Enkripsi lemah, sertifikat bermasalah, downgrade HTTP/HTTPS |
| 2 | `HDR` | HTTP Security Headers & CSP AST | 9 | XSS amplification, Clickjacking, MIME sniffing, Spectre/side-channel |
| 3 | `CKI` | Cookie & Session Hygiene | 6 | Session hijacking, CSRF, kebocoran cookie lintas domain |
| 4 | `COR` | CORS & Cross-Origin Policy | 4 | Pencurian data terautentikasi lintas origin |
| 5 | `DNS` | DNS & Domain/Email Security | 5 | Email spoofing/phishing, hijacking sertifikat CA, dangling DNS |
| 6 | `HTM` | Passive HTML/DOM & Attack Surface | 6 | Mixed content, supply-chain script tampering (SRI), insecure forms, leak |
| 7 | `CVE` | Passive Tech Fingerprint & CVE Advisory | 3 | Komponen/server usang dengan CVE aktif atau status CISA KEV |
| 8 | `CMP` | Security Governance & RFC Metadata | 2 | Kepatuhan `security.txt` (RFC 9116), `robots.txt` sensitive path disclosure |
| 9 | `HYG` | **Safe Active Hygiene & Exposure Verification** *(Baru — v1.1)* | **15** | Eksposur tak sengaja berkas sensitif (`/.git/HEAD`, `/.env`), dokumentasi API publik (*Swagger/GraphQL*), metode HTTP berlebih, *debug/verbose error*, *cache/CDN & Host Header hygiene* |

---

## 2. Katalog Lengkap Aturan Deteksi

### Domain 1: Transport Layer & Cryptography (`VS315-TLS-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-TLS-001` | Situs Tidak Menggunakan HTTPS (Cleartext HTTP Only) | **HIGH** | CWE-319 | A02:2021 / V9.1.1 | URL diakses via `http://` dan tidak mengalihkan ke `https://` (atau port 443 tidak tersedia). Pengecualian informasi pada `localhost` dev mode. |
| `VS315-TLS-002` | HTTP Tidak Mengalihkan Otomatis ke HTTPS (Missing HTTPS Redirect) | **MEDIUM** | CWE-319 | A02:2021 / V9.1.1 | Permintaan `HEAD http://<host>` mengembalikan `200 OK` alih-alih `301`/`308` ke `https://<host>`. |
| `VS315-TLS-003` | Protokol TLS Kedaluwarsa Aktif (TLS 1.0 / TLS 1.1) | **HIGH** | CWE-327 | A02:2021 / V9.1.2 | *Handshake* eksplisit menegosiasikan TLS 1.0/1.1 berhasil diterima oleh *server*. |
| `VS315-TLS-004` | Cipher Suite Lemah atau Tanpa Forward Secrecy (RC4, 3DES, CBC-SHA1, RSA-KEX) | **MEDIUM** | CWE-326 | A02:2021 / V9.1.2 | Inspeksi *cipher* ternegosiasi & daftar dukungan standar terhadap profil *Mozilla SSL Intermediate/Modern*. |
| `VS315-TLS-005` | Sertifikat X.509 Kedaluwarsa, Belum Berlaku, atau Hostname Mismatch | **CRITICAL** | CWE-295 | A02:2021 / V9.2.1 | Validasi `notBefore`, `notAfter`, `Subject Alternative Name (SAN)`, dan rantai kepercayaan (*chain validation*). |
| `VS315-TLS-006` | Sertifikat Akan Kedaluwarsa (< 30 Hari) atau Kunci Lemah (RSA < 2048-bit / SHA-1) | **MEDIUM** | CWE-298 | A02:2021 / V9.2.1 | Analisis metadata sertifikat X.509 (`key_size`, `signature_hash_algorithm`, sisa masa berlaku). |
| `VS315-TLS-007` | Missing / Weak `Strict-Transport-Security` (HSTS) | **MEDIUM** | CWE-523 | A05:2021 / V14.4.5 | Tidak ada header HSTS di respons HTTPS, atau `max-age < 15768000` (6 bulan), atau tanpa `includeSubDomains`. |

### Domain 2: HTTP Security Headers & Deep CSP AST (`VS315-HDR-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-HDR-001` | Tidak Ada Header `Content-Security-Policy` (CSP) | **MEDIUM** | CWE-693 | A05:2021 / V14.4.3 | Respons `text/html` tidak memiliki header `Content-Security-Policy` maupun `<meta http-equiv="Content-Security-Policy">`. (Tidak memicu pada respons JSON/gambar murni). |
| `VS315-HDR-002` | Kebijakan CSP Lemah (`'unsafe-inline'`, `'unsafe-eval'`, atau Wildcard `*` pada `script-src`) | **MEDIUM** | CWE-79 | A05:2021 / V14.4.3 | *Parser AST CSP* menganalisis direktif `script-src` / `default-src` (mengenali `'strict-dynamic'` & *nonce/hash* agar tidak salah menandai CSP modern yang valid!). |
| `VS315-HDR-003` | CSP Tidak Membatasi `object-src` / `base-uri` | **LOW** | CWE-693 | A05:2021 / V14.4.3 | `object-src 'none'` dan `base-uri 'self'` tidak didefinisikan dalam kebijakan CSP aktif. |
| `VS315-HDR-004` | Rentan Clickjacking (Tanpa `CSP frame-ancestors` & Tanpa `X-Frame-Options`) | **MEDIUM** | CWE-1021 | A05:2021 / V14.4.7 | Baik direktif CSP `frame-ancestors` maupun header `X-Frame-Options` (`DENY`/`SAMEORIGIN`) tidak ditemukan pada dokumen HTML. |
| `VS315-HDR-005` | Missing `X-Content-Type-Options: nosniff` | **LOW** | CWE-16 | A05:2021 / V14.4.4 | Header tidak ada atau nilainya bukan `nosniff` (memungkinkan MIME-sniffing attack di browser lama/ekstensi). |
| `VS315-HDR-006` | Missing atau Weak `Referrer-Policy` | **LOW** | CWE-200 | A05:2021 / V14.4.6 | Header hilang atau menggunakan `unsafe-url` / `no-referrer-when-downgrade` yang berisiko membocorkan token pada URL ke pihak ketiga. |
| `VS315-HDR-007` | Missing `Permissions-Policy` (Kontrol Akses Kamera, Mikrofon, Geolokasi) | **LOW** | CWE-693 | A05:2021 / V14.4 | Header `Permissions-Policy` belum ditetapkan untuk membatasi fitur browser berisiko. |
| `VS315-HDR-008` | Isolasi Cross-Origin Tidak Dikonfigurasi (`COOP` / `COEP` / `CORP`) | **INFO** | CWE-693 | A05:2021 / V14.4 | Memeriksa keberadaan `Cross-Origin-Opener-Policy` dan `Cross-Origin-Resource-Policy` sebagai pertahanan modern terhadap XS-Leaks. |
| `VS315-HDR-009` | Kebocoran Versi Teknologi pada Response Headers (`Server`, `X-Powered-By`, `X-AspNet-Version`) | **LOW** | CWE-200 | A05:2021 / V14.3.3 | Mendeteksi pengungkapan nomor versi eksplisit (misal `Apache/2.4.49`, `PHP/7.4.3`, `Express`) yang mempermudah pemetaan serangan. |

### Domain 3: Cookie & Session Hygiene (`VS315-CKI-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-CKI-001` | Cookie Tanpa Atribut `Secure` pada Situs HTTPS | **MEDIUM** | CWE-614 | A02:2021 / V3.4.1 | Header `Set-Cookie` pada respons HTTPS tidak mencantumkan flag `Secure`. (Nilai cookie tetap di-*redact*). |
| `VS315-CKI-002` | Cookie Sesi/Autentikasi Tanpa Atribut `HttpOnly` | **MEDIUM** | CWE-1004 | A07:2021 / V3.4.2 | `Set-Cookie` dengan pola nama sesi (`session`, `sid`, `token`, `auth`, `jwt`, `PHPSESSID`, `JSESSIONID`, `connect.sid`, `laravel_session`) tidak memiliki `HttpOnly`. (Mengurangi *false positive* untuk cookie preferensi UI non-sensitif seperti `theme` atau `lang`, yang diturunkan ke `INFO/LOW`). |
| `VS315-CKI-003` | Cookie Tanpa Atribut `SameSite` atau `SameSite=None` Tanpa `Secure` | **MEDIUM** | CWE-1275 | A01:2021 / V3.4.3 | `SameSite` tidak didefinisikan (rentan CSRF) atau `SameSite=None` tanpa `Secure` (ditolak browser modern). |
| `VS315-CKI-004` | Cakupan `Domain` Cookie Terlalu Luas (Wildcard Parent Domain) | **LOW** | CWE-565 | A07:2021 / V3.4.5 | Atribut `Domain=.example.com` pada cookie sensitif membuka risiko paparan lintas subdomain. |
| `VS315-CKI-005` | Cookie Sesi Tanpa Prefiks Keamanan (`__Host-` / `__Secure-`) | **INFO** | CWE-565 | A07:2021 / V3.4.4 | Rekomendasi praktik terbaik ASVS Level 2/3 untuk mengikat cookie ke *origin* secara ketat. |
| `VS315-CKI-006` | Halaman Respons Sensitif Tanpa `Cache-Control: no-store` | **LOW** | CWE-525 | A04:2021 / V8.2.1 | Respons yang mengatur cookie sesi atau mengandung form login/password tidak menetapkan `Cache-Control: no-store`. |

### Domain 4: CORS & Cross-Origin Policy (`VS315-COR-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-COR-001` | Refleksi Origin Sembarangan + `Access-Control-Allow-Credentials: true` | **CRITICAL** | CWE-942 | A01:2021 / V14.5.3 | Mengirim 1 permintaan baca-saja aman dengan header `Origin: https://cors-check.invalid` (domain RFC 2606 non-routable). Jika server memantulkan `Access-Control-Allow-Origin: https://cors-check.invalid` sekaligus `ACAC: true`, ini celah pencurian data lintas-origin serius. |
| `VS315-COR-002` | `Access-Control-Allow-Origin: null` dengan `Allow-Credentials: true` | **HIGH** | CWE-942 | A01:2021 / V14.5.3 | Memeriksa apakah server memercayai `Origin: null` (yang dapat dipicu dari *sandboxed iframe*) bersama kredensial. |
| `VS315-COR-003` | Wildcard `Access-Control-Allow-Origin: *` pada Endpoint Dinamis/API | **LOW** | CWE-942 | A05:2021 / V14.5.3 | Memberi peringatan terukur apabila wildcard digunakan pada halaman non-aset-publik (dengan klarifikasi apakah memang API publik terbuka). |
| `VS315-COR-004` | Missing `Vary: Origin` saat ACAO Dinamis | **LOW** | CWE-444 | A05:2021 / V14.5 | Jika `Access-Control-Allow-Origin` bukan `*` melainkan berubah sesuai origin, ketiadaan `Vary: Origin` berisiko menyebabkan *cache poisoning* pada CDN/proxy. |

### Domain 5: DNS & Domain/Email Security (`VS315-DNS-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-DNS-001` | Tidak Ada Record `DMARC` atau Kebijakan `p=none` | **MEDIUM** | CWE-290 | A07:2021 / ISO A.8.20 | Kueri pasif TXT `_dmarc.<root-domain>`: jika hilang atau `p=none`, domain rentan pemalsuan email (*domain spoofing / phishing*). |
| `VS315-DNS-002` | Tidak Ada Record `SPF` atau Menggunakan `+all` (Permisif Total) | **MEDIUM** | CWE-290 | A07:2021 / ISO A.8.20 | Kueri pasif TXT `<root-domain>`: validasi sintaks `v=spf1`, jumlah DNS lookup (>10 melanggar RFC 7208), dan penolakan `+all`. |
| `VS315-DNS-003` | Tidak Ada Record `CAA` (Certification Authority Authorization) | **LOW** | CWE-295 | A02:2021 / ISO A.8.24 | Kueri pasif `CAA` (RFC 8659): ketiadaan CAA memungkinkan CA mana pun menerbitkan sertifikat tanpa pembatasan domain. |
| `VS315-DNS-004` | Status `DNSSEC` Tidak Aktif pada Domain | **INFO** | CWE-350 | A02:2021 / ISO A.8.20 | Memeriksa keberadaan flag AD / record `DS` & `DNSKEY` secara pasif. |
| `VS315-DNS-005` | Indikasi Potensi Dangling CNAME (Pasif) | **HIGH** | CWE-350 | A05:2021 / ISO A.8.9 | Kueri pasif `CNAME` pada *host* target: apabila CNAME menunjuk ke layanan eksternal yang mengembalikan `NXDOMAIN`, beri peringatan risiko *subdomain takeover* (tanpa melakukan registrasi/klaim apa pun). |

### Domain 6: Passive HTML/DOM & Attack Surface (`VS315-HTM-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-HTM-001` | Formulir Sensitif (`password`/login) Mengirim Data ke `http://` (Insecure Form Action) | **HIGH** | CWE-319 | A02:2021 / V9.1.1 | Analisis DOM pasif: `<form action="http://...">` ditemukan pada halaman HTTPS atau halaman yang mengandung `<input type="password">`. |
| `VS315-HTM-002` | Mixed Content Aktif (Skrip/Stylesheet/Iframe `http://` di Halaman `https://`) | **MEDIUM** | CWE-311 | A02:2021 / V14.4.1 | Analisis DOM pasif pada atribut `src`/`href` dari `<script>`, `<link rel="stylesheet">`, dan `<iframe>`. |
| `VS315-HTM-003` | Skrip/Stylesheet Pihak Ketiga Tanpa Subresource Integrity (`integrity` / SRI) | **MEDIUM** | CWE-353 | A08:2021 / V14.2.3 | Tag `<script src="https://cdn-pihak-ketiga/...">` tidak memiliki atribut `integrity="sha384-..."` dan `crossorigin`. |
| `VS315-HTM-004` | Tautan Eksternal `target="_blank"` Tanpa `rel="noopener noreferrer"` | **LOW** | CWE-1022 | A05:2021 / WSTG-CLNT | Analisis DOM pasif atas tautan eksternal untuk mencegah *reverse tabnabbing* pada klien lama dan kebocoran *referrer*. |
| `VS315-HTM-005` | Indikasi Open Directory Listing pada Halaman Terindeks | **MEDIUM** | CWE-548 | A05:2021 / WSTG-CONF-04 | Hanya memeriksa halaman yang memang dikembalikan oleh crawl normal (tanpa *brute-force* direktori): mendeteksi judul khas `Index of /` + pola tabel listing server. |
| `VS315-HTM-006` | Eksposur Source Map (`.js.map`) atau Komentar HTML Sensitif (Stack Trace / Debug Info) | **LOW** | CWE-209 | A05:2021 / V14.3.2 | Inspeksi pasif respons halaman & header `SourceMap` / `//# sourceMappingURL=` serta pola *stack trace* kesalahan (`Traceback (most recent call last)`, `Fatal error: ... on line`). |

### Domain 7: Passive Tech Fingerprint & CVE Advisory (`VS315-CVE-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-CVE-001` | Komponen Terdeteksi Memiliki CVE dalam Daftar **CISA KEV** (Known Exploited) | **CRITICAL** | CWE-1104 | A06:2021 / V14.2.1 | Mencocokkan versi pasif (dari header/meta/JS library filename seperti jQuery/Bootstrap/WordPress/Nginx) ke *local cache* **OSV.dev + CISA KEV**. Confidence ditetapkan `TENTATIVE` jika bersumber dari *server header* (karena potensi *OS backport*), dan `FIRM` jika berasal dari pustaka *client-side JS* yang diunduh langsung. |
| `VS315-CVE-002` | Komponen Terdeteksi Memiliki CVE Berisiko Tinggi (`CVSS >= 7.0`) | **HIGH** | CWE-1104 | A06:2021 / V14.2.1 | Korelasi pasif rentang versi *semver* terhadap basis data lokal OSV/NVD tanpa mengirim probe eksploitasi apa pun. |
| `VS315-CVE-003` | Komponen / Pustaka Client-Side Berstatus End-of-Life (EOL) | **MEDIUM** | CWE-1104 | A06:2021 / V14.2.1 | Mendeteksi pustaka usang yang tak lagi menerima pembaruan keamanan (misal jQuery < 3.5.0, AngularJS 1.x, Bootstrap 3.x). |

### Domain 8: Security Governance & RFC Metadata (`VS315-CMP-*`)
| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-CMP-001` | Tidak Ada atau Tidak Valid `/.well-known/security.txt` (RFC 9116) | **INFO** | — | ISO 29147 / RFC 9116 | Memeriksa ketersediaan file, bidang wajib `Contact:` dan `Expires:` (apakah sudah lewat tanggal kedaluwarsa). |
| `VS315-CMP-002` | `robots.txt` Mengungkapkan Path Administratif / Sensitif | **INFO** | CWE-200 | WSTG-INFO-03 | Membaca `robots.txt` secara pasif dan menyoroti entri `Disallow:` yang menyebutkan jalur sensitif (misal `/admin`, `/backup`, `/staging`) sebagai pengingat untuk melindungi jalur tersebut dengan kontrol akses server (bukan sekadar `robots.txt`). **Pemindai TIDAK mengunjungi jalur Disallow tersebut.** |

### Domain 9: Safe Active Hygiene & Exposure Verification (`VS315-HYG-*`)
> **Kebijakan Keselamatan Ketat Domain 9:** Domain ini **bukan** *directory brute-force* berbasis *wordlist*. Seluruh pemeriksaan menggunakan **daftar tetap (*fixed tiny allowlist*) maksimal 12 permintaan `HEAD`/`GET` baca-saja**, hanya aktif pada profil **Standard/Deep** untuk **target milik sendiri yang telah terverifikasi (Tier 1/2/3 Verified)**, **tidak pernah menyimpan atau menampilkan isi rahasia** (cukup memvalidasi tanda eksposur lalu membuang *body* respons di memori), dan menerapkan *Soft-404 Baseline Check* agar bebas *false positive*.

| Rule ID | Judul Kerentanan | Severity | CWE | OWASP / ASVS | Logika Deteksi Aman & Anti-False-Positive |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `VS315-HYG-001` | Eksposur Repositori Git Publik (`/.git/HEAD`) | **CRITICAL** | CWE-538 | A05:2021 / V14.3.3 | Memeriksa `GET /.git/HEAD` (maks 64 byte pertama): memvalidasi format `ref: refs/heads/` dan memastikan berbeda dari halaman *Soft-404 baseline*. Tidak mengunduh objek Git apa pun. |
| `VS315-HYG-002` | Eksposur Berkas Environment (`.env`) ke Publik | **CRITICAL** | CWE-200 | A05:2021 / V14.3.3 | Memeriksa status & pola kunci umum (misal keberadaan struktur `KEY=` pada byte awal `/.env` tanpa `text/html` Soft-404). **Isi nilai rahasia langsung dibuang di memori dan tidak pernah disimpan/ditampilkan.** |
| `VS315-HYG-003` | Eksposur Metadata Sistem / VCS Lain (`/.svn/entries`, `/.hg/`, `/.DS_Store`) | **HIGH** | CWE-538 | A05:2021 / V14.3.3 | Pengecekan header & *magic bytes* tetap (misal `Bud1` pada `.DS_Store`) dengan perbandingan *Soft-404 baseline*. |
| `VS315-HYG-004` | Eksposur Endpoint Debug / Diagnostics Framework Publik (`/phpinfo.php`, `/server-status`, `/actuator/env`, `/__debug__/`) | **HIGH** | CWE-489 | A05:2021 / V14.3.2 | Daftar mikro 4–5 path diagnostik baku (hanya jika tidak mengembalikan *Soft-404*), mendeteksi tanda khas halaman diagnostik aktif di produksi. |
| `VS315-HYG-005` | Dokumentasi API Publik Terbuka di Produksi (`/swagger.json`, `/openapi.json`, `/swagger-ui/`, `/docs`) | **MEDIUM** | CWE-200 | A05:2021 / WSTG-INFO | Memeriksa apakah spesifikasi OpenAPI/Swagger dapat diakses tanpa autentikasi (validasi kunci JSON `"openapi":` atau `"swagger":`) sehingga memetakan seluruh endpoint internal. |
| `VS315-HYG-006` | GraphQL Introspection Aktif di Produksi | **MEDIUM** | CWE-200 | A05:2021 / WSTG-APIT | Hanya dijalankan jika endpoint `/graphql` ditemukan secara pasif di HTML/JS: mengirim 1 kueri baca-saja ringan `{__typename}` / pengecekan header intropeksi aman untuk mendeteksi skema terbuka publik. |
| `VS315-HYG-007` | Metode HTTP Berisiko Diizinkan pada Header `Allow` (`PUT`, `DELETE`, `TRACE`, `CONNECT`) | **MEDIUM** | CWE-749 | A05:2021 / V14.5.1 | Mengirim 1 permintaan `OPTIONS /` baca-saja dan menganalisis header `Allow` / `Access-Control-Allow-Methods` tanpa mengeksekusi metode mutatif tersebut. |
| `VS315-HYG-008` | Verbose Error / Stack Trace pada Halaman `404` Acak | **LOW** | CWE-209 | A05:2021 / V14.3.2 | Meminta 1 URL acak non-eksisten (`/vs315-nonexistent-<uuid>`) yang sekaligus menjadi *Soft-404 baseline*: mendeteksi jika halaman error membocorkan *stack trace*, *path* server internal, atau versi framework. |
| `VS315-HYG-009` | Indikasi `Host` Header Reflection Tidak Tervalidasi (Safe Check) | **MEDIUM** | CWE-644 | A05:2021 / WSTG-INPV | Mengirim 1 permintaan `HEAD /` dengan header `X-Forwarded-Host: host-check.invalid` (RFC 2606 non-routable): memeriksa apakah server memantulkan host tak sah tersebut ke header `Location` / link absolut. |
| `VS315-HYG-010` | Missing `X-Permitted-Cross-Domain-Policies` / Kebijakan `crossdomain.xml` Terlalu Permisif | **LOW** | CWE-942 | A05:2021 / WSTG-CONF-08 | Memeriksa header `X-Permitted-Cross-Domain-Policies` dan eksistensi `crossdomain.xml` permisif (`allow-access-from domain="*"`). |
| `VS315-HYG-011` | Konfigurasi Cache Publik pada Respons Berisi Cookie / Data Dinamis (`Cache-Control: public`) | **MEDIUM** | CWE-524 | A04:2021 / V8.2.1 | Mendeteksi konflik berbahaya antara `Set-Cookie` / konten dinamis dengan header `Cache-Control: public` atau `s-maxage` yang berisiko *Web Cache Deception / Leakage*. |
| `VS315-HYG-012` | Tidak Ada `OCSP Stapling` & Dukungan HTTP/2+ | **INFO** | CWE-299 | A02:2021 / V9.2 | Inspeksi *TLS handshake extension* (`status_request` / ALPN `h2`) untuk menilai kematangan pencabutan sertifikat & performa transport aman. |
| `VS315-HYG-013` | Redirect Terbuka (*Unvalidated External Redirect*) pada Tautan Standar (Pasif) | **LOW** | CWE-601 | A01:2021 / WSTG-CLNT-04 | Analisis pasif parameter URL pada tautan yang ditemukan di HTML (`?next=`, `?redirect=`, `?returnUrl=`) — menandai potensi titik audit pengalihan tanpa mengirim *payload* pengalihan berbahaya. |
| `VS315-HYG-014` | Halaman Login / Autentikasi Tanpa Perlindungan Rate-Limit Header / Captcha Indicator | **INFO** | CWE-307 | A07:2021 / V2.2.1 | Inspeksi pasif respons halaman login (keberadaan header standar `RateLimit-*` / `Retry-After` atau proteksi *anti-automation*) sebagai pengingat pengerasan *brute-force defense* — **tanpa mencoba login**. |
| `VS315-HYG-015` | Eksposur File Backup / Arsip Konfigurasi Umum (`web.config`, `wp-config.php.bak`) pada Domain Terverifikasi | **HIGH** | CWE-530 | A05:2021 / WSTG-CONF-04 | Pengecekan terbatas 2–3 berkas konfigurasi baku sesuai *tech fingerprint* yang terdeteksi (misal hanya cek `wp-config.php.bak` jika terdeteksi WordPress) dengan validasi *Soft-404* & tanpa menyimpan konten rahasia. |

---

## 3. Arsitektur Basis Pengetahuan Remediasi (*Remediation Knowledge Base*)

Salah satu keunggulan utama **VulnSc4nn315** adalah bahwa setiap `Rule ID` terikat pada satu dokumen YAML remediasi terstruktur di `remediations/<domain>/<rule_id>.yaml`.

### 3.1 Contoh Struktur YAML Remediasi (`REM-HDR-CSP-001`)

```yaml
remediation_id: REM-HDR-CSP-001
rule_ids: ["VS315-HDR-001", "VS315-HDR-002"]
title: "Terapkan Content-Security-Policy (CSP) Ketat Berbasis Nonce/Hash"
summary: >
  Content-Security-Policy membatasi sumber skrip, gaya, gambar, dan frame yang boleh
  dijalankan oleh browser. Kebijakan yang tepat secara drastis mengurangi dampak serangan
  Cross-Site Scripting (XSS) dan injeksi data.
risk_impact:
  technical: "Tanpa CSP, skrip berbahaya yang tersisip dapat dieksekusi penuh di konteks sesi pengguna."
  business: "Potensi pengambilalihan akun pengguna, pencurian data pelanggan, dan kerusakan reputasi."
rollout_strategy:
  - "Langkah 1: Mulai dengan header 'Content-Security-Policy-Report-Only' agar tidak memutus fungsi produksi."
  - "Langkah 2: Pantau laporan pelanggaran selama 7 hari dan perbaiki inline script/style."
  - "Langkah 3: Ubah menjadi header 'Content-Security-Policy' penegakan aktif."
stacks:
  nginx:
    label: "Nginx (nginx.conf / server block)"
    language: "nginx"
    snippet: |
      add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;" always;
  apache:
    label: "Apache HTTPD (.htaccess / VirtualHost)"
    language: "apache"
    snippet: |
      Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests;"
  express:
    label: "Node.js / Express (Helmet v7+)"
    language: "javascript"
    snippet: |
      import helmet from "helmet";
      app.use(helmet.contentSecurityPolicy({
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: []
        }
      }));
  nextjs:
    label: "Next.js (next.config.mjs / Middleware)"
    language: "javascript"
    snippet: |
      // Terapkan pada headers() di next.config.mjs atau gunakan nonce pada middleware.ts
      {
        key: "Content-Security-Policy",
        value: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
      }
verification_steps:
  - "Jalankan ulang pemindaian Quick Posture di VulnSc4nn315 dan pastikan VS315-HDR-001 berubah menjadi PASS."
  - "Buka DevTools Browser (Console) untuk memastikan tidak ada aset sah yang terblokir."
references:
  - "OWASP Content Security Policy Cheat Sheet"
  - "W3C Content Security Policy Level 3 Specification"
  - "MDN Web Docs: Content-Security-Policy"
```

Dengan struktur ini, pengguna tidak hanya mengetahui *apa* yang salah, tetapi juga **bagaimana menerapkan perbaikan dengan aman tanpa merusak aplikasi produksi** (*rollout strategy*), **kode spesifik untuk stack mereka**, dan **bagaimana memverifikasinya kembali**.
