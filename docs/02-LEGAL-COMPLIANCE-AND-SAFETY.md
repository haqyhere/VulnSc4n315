# 02 — Kepatuhan Hukum, Regulasi, Etika, dan Arsitektur Safe-by-Design

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Hybrid Defense-in-Depth — Opsi B)  
> **Acuan Hukum & Standar:** UU ITE (UU No. 11/2008 jo. UU No. 19/2016 jo. UU No. 1/2024), UU PDP (UU No. 27/2022), Konvensi Budapest (Cybercrime Convention), CFAA & UK CMA Principles, GDPR, ISO/IEC 27001:2022, NIST SP 800-115, RFC 9116 (`security.txt`)

---

## 1. Landasan Hukum dan Regulasi yang Diterapkan

Pemindaian keamanan web—meskipun bertujuan defensif—berinteraksi langsung dengan sistem elektronik milik pihak pengelola situs. Oleh karena itu, **VulnSc4nn315** menerapkan prinsip **Compliance-by-Design**: aturan hukum diterjemahkan menjadi kontrol teknis yang dieksekusi oleh perangkat lunak, bukan sekadar pernyataan syarat & ketentuan di halaman muka.

### 1.1 Pemetaan Regulasi Nasional (Indonesia) & Internasional

| Regulasi / Standar | Ketentuan Inti yang Relevan | Implementasi Teknis di VulnSc4nn315 |
| :--- | :--- | :--- |
| **UU ITE (Pasal 30, 32, 33)** *(UU No. 11/2008 & perubahannya UU No. 1/2024)* | Melarang akses sistem elektronik tanpa hak, perubahan/perusakan data, dan tindakan yang menyebabkan gangguan sistem elektronik. | 1. **Authorization Gate Wajib** sebelum memindai domain publik.<br>2. **Zero-Exploitation Engine** (hanya metode baca-saja `GET`/`HEAD`/`OPTIONS`, tanpa modifikasi data).<br>3. **Strict Rate Limiter & Circuit Breaker** agar tidak pernah mengganggu ketersediaan layanan. |
| **UU PDP (UU No. 27/2022)** & **EU GDPR** | Melindungi data pribadi, mewajibkan prinsip *data minimization*, keamanan pemrosesan, dan larangan pengumpulan data pribadi tanpa dasar hukum. | 1. **Local-First Architecture:** data audit tidak dikirim ke *cloud* pihak ketiga.<br>2. **Automated PII Redaction:** *cookie value*, token sesi, alamat email pribadi, dan *Authorization header* disamarkan (*redacted/masked*) otomatis sebelum disimpan di basis data atau laporan.<br>3. **Retention Policy Control:** pengguna dapat menghapus seluruh riwayat pemindaian secara permanen (*secure purge*). |
| **CFAA (AS), Computer Misuse Act (UK), Konvensi Budapest** | Kriminalisasi *unauthorized access* dan melebihi batas otorisasi (*exceeding authorized access*). | Verifikasi kepemilikan kriptografis/teknis (*DNS TXT* atau `/.well-known/vulnsc4nn315-verify.txt`) dengan batas waktu kedaluwarsa (*TTL*) dan ruang lingkup *hostname* yang ketat (*strict scope locking*). |
| **NIST SP 800-115** *(Technical Guide to Information Security Testing and Assessment)* | Mewajibkan *Rules of Engagement (RoE)*, batasan ruang lingkup, teknik pengujian terukur, dan dokumentasi jejak audit. | Setiap pemindaian menghasilkan objek **Scan Scope & Rules of Engagement (RoE)** yang disetujui secara eksplisit dan dicatat dalam *Immutable Audit Log*. |
| **ISO/IEC 27001:2022 Annex A (A.8.8 & A.5.36)** | Pengelolaan kerentanan teknis secara terstruktur dan kepatuhan terhadap kebijakan/standar keamanan. | Menyediakan klasifikasi risiko konsisten, pelacakan remediasi (*re-scan verification*), serta jejak bukti audit (*compliance evidence export*). |
| **RFC 9116 (`security.txt`) & ISO/IEC 29147** | Standar internasional pengungkapan kerentanan secara bertanggung jawab (*Coordinated Vulnerability Disclosure / CVD*). | Pemindai secara otomatis mendeteksi `/.well-known/security.txt` dan menampilkan kebijakan *disclosure* serta kontak keamanan resmi pemilik target. |

---

## 2. Kebijakan Safe-by-Design (*Non-Intrusive Guarantee*)

Seluruh modul di dalam **VulnSc4nn315** tunduk pada **Kontrak Keamanan Eksekusi (*Safe Execution Contract*)** yang ditegakkan secara terpusat di lapisan *HTTP/Network Transport Layer* (sehingga *plugin* mana pun secara struktural tidak mungkin melanggarnya):

### 2.1 Daftar Aktivitas yang Diizinkan (*Strict Allowlist*)
1. **TLS/SSL Handshake Pasif:** Pembukaan koneksi TLS standar untuk membaca sertifikat X.509, rantai sertifikat (*certificate chain*), versi protokol yang didukung, dan *cipher suite* terpilih.
2. **Permintaan HTTP Baca-Saja (*Read-Only*):**
   - `GET` dan `HEAD` terhadap URL target dan tautan internal dalam batas *crawl* yang ditentukan.
   - `OPTIONS` terbatas (maksimal 2 permintaan per *endpoint* yang diuji) untuk memeriksa kebijakan *CORS preflight* tanpa mengubah status *server*.
3. **Kueri DNS Publik Terbatas:** Resolusi `A`, `AAAA`, `CNAME`, `TXT` (SPF/DMARC/Verifikasi), `CAA`, dan indikator `DNSSEC` melalui *resolver* standar.
4. **Inspeksi Statis Respons & Safe Active Hygiene Terbatas:**
   - Analisis lokal atas *HTTP response headers*, atribut `Set-Cookie`, struktur HTML/DOM, dan pencocokan pasif versi komponen terhadap basis data CVE lokal.
   - **Safe Active Hygiene (Domain 9 — Khusus Target Terverifikasi):** Daftar tetap (*fixed allowlist*, maksimal 12 permintaan `HEAD`/`GET` baca-saja, **bukan** *wordlist brute-forcing*) untuk mendeteksi eksposur tak sengaja berkas konfigurasi (`/.git/HEAD`, `/.env`, Swagger/OpenAPI) dengan aturan keras **Zero Secret Extraction** (cukup validasi tanda eksposur lalu buang isi respons di memori — nilai rahasia tidak pernah disimpan atau ditampilkan).
5. **Analisis Kode Sumber Lokal Statis (Engine #2 — v1.1):** Pembacaan berkas teks/AST baca-saja di dalam direktori proyek lokal yang dipilih secara eksplisit oleh pengguna (*Zero Code Execution* & *Workspace Path Jail*).

### 2.2 Garis Merah Arsitektural (*Hard Prohibited Actions*)
Lapisan *Transport Engine* secara keras **memblokir** dan **tidak mengimplementasikan**:
- Metode HTTP mutatif: `POST`, `PUT`, `PATCH`, `DELETE`, `CONNECT`, `TRACE` (kecuali pemeriksaan pasif apakah server salah mengaktifkan `TRACE` — bahkan untuk hal ini sebaiknya ditandai lewat konfigurasi/header atau dimatikan secara default demi keamanan maksimal; **keputusan desain: metode mutatif & non-standar diblokir 100% di lapisan transport**).
- Penyisipan *payload* berbahaya ke parameter kueri, *path*, *header*, atau *cookie* (tidak ada string uji SQLi, XSS, SSTI, Command Injection, Path Traversal, XXE, maupun SSRF).
- *Brute-forcing* jalur direktori tersembunyi (*wordlist directory busting*), *subdomain brute-forcing*, atau pengujian kata sandi.
- Manipulasi atau penghindaran mekanisme *WAF / Rate Limiter / CAPTCHA* (bila pemindai menerima HTTP `429 Too Many Requests`, `403 WAF Block`, atau tantangan CAPTCHA, pemindaian **langsung berhenti secara sopan / graceful halt** dan melaporkannya kepada pengguna).

---

## 3. Mekanisme Target Ownership Verification (*Authorization Gate*)

Untuk mencegah penggunaan ilegal terhadap situs pihak ketiga, **VulnSc4nn315** menerapkan sistem **3-Tier Target Authorization** sebelum satu pun modul pemindaian dijalankan:

```mermaid
flowchart TD
    A["Input URL Target"] --> B["URL Canonicalizer & SSRF Guard"]
    B --> C{"Apakah Host = Loopback / Local Lab?"}
    C -- "Ya (127.0.0.1 / ::1 / *.localhost)" --> D["Tier 1: Local Dev Mode\n(Consent Klik Lokal)"]
    C -- "Tidak" --> E{"Apakah IP Privat RFC1918?\n(10.x / 172.16-31.x / 192.168.x)"}
    E -- "Ya" --> F["Tier 2: Internal LAN / Staging Mode\n(Wajib Enable Flag + Attestation Otorisasi Internal)"]
    E -- "Tidak (Domain Publik)" --> G["Tier 3: Public Authorized Target\n(Wajib Verifikasi Kepemilikan Teknis)"]
    G --> H{"Metode Verifikasi Tervalidasi?"}
    H -- "1. DNS TXT Record:\nvulnsc4nn315-verify=<token>" --> I["Verifikasi Berhasil\n(Token Aktif 24 Jam)"]
    H -- "2. Well-Known File:\n/.well-known/vulnsc4nn315-verify.txt" --> I
    H -- "3. HTML Meta Tag:\n<meta name='vulnsc4nn315-verify' ...>" --> I
    H -- "Gagal / Tidak Ada" --> J["DITOLAK (HTTP 403)\nHanya Tampilkan Instruksi Verifikasi"]
    D --> K["Catat di Immutable Audit Log & Mulai Safe Scan"]
    F --> K
    I --> K
```

### Detail Verifikasi Domain Publik (Tier 3)
1. **Generasi Token Kriptografis:** Saat pengguna mendaftarkan domain publik baru (misal `app.contoh-organisasi.id`), VulnSc4nn315 menghasilkan token acak 256-bit berbasis CSPRNG (`vs315-<32-hex-chars>`).
2. **Tiga Opsi Pembuktian Kepemilikan:**
   - **Opsi A (Direkomendasikan — DNS TXT):** Pemilik menambahkan TXT record `_vulnsc4nn315-verify.app.contoh-organisasi.id` berisi `vulnsc4nn315-verify=vs315-...`.
   - **Opsi B (HTTP Well-Known File):** Pemilik menempatkan file teks biasa pada `https://app.contoh-organisasi.id/.well-known/vulnsc4nn315-verify.txt` berisi token tersebut.
   - **Opsi C (HTML Meta Tag):** Pemilik menyisipkan `<meta name="vulnsc4nn315-verify" content="vs315-...">` pada halaman indeks.
3. **Strict Scope Locking:** Verifikasi pada `app.contoh-organisasi.id` **tidak otomatis mengizinkan** pemindaian ke `other.contoh-organisasi.id` atau domain eksternal lain yang tertaut (*third-party scripts/links* hanya diinspeksi atribut HTML-nya secara lokal, **tidak** di-crawl).
4. **Masa Berlaku Verifikasi:** Status terverifikasi berlaku terbatas (default **24 jam**, dapat dikonfigurasi maksimal 7 hari) dan otomatis diverifikasi ulang sebelum *re-scan*.
5. **Pengecualian Transparan untuk Pembelajaran & Audit Tertulis:** Jika auditor memiliki *Written Authorization Letter* (misal untuk proyek *pentest* atau audit *staging* di mana pengelola belum bisa menaruh TXT/file), sistem menyediakan opsi **Signed Offline Authorization Token** yang menuntut pengisian identitas penanggung jawab, nomor dokumen izin, rentang waktu izin, dan pencatatan *hash* dokumen otorisasi pada *audit log* (fitur ini nonaktif secara default dan harus diaktifkan secara sadar melalui berkas konfigurasi lokal `policy.yaml`).

---

## 4. Kontrol Keselamatan Jaringan (*Polite Scanning Controls*)

Setiap sesi pemindaian menerapkan batasan keras (*hard caps*) untuk menjaga etika jaringan dan ketersediaan target:

| Parameter Kontrol | Nilai Default (*Safe Profile*) | Batas Maksimum Keras (*Hard Cap*) | Tujuan Pengamanan |
| :--- | :--- | :--- | :--- |
| **Rate Limit (RPS)** | `1.5` permintaan / detik | `5.0` permintaan / detik (hanya Tier 1/2) | Mencegah beban trafik berlebih pada *server* target. |
| **Concurrency** | `2` koneksi paralel | `4` koneksi paralel | Mencegah *connection pool exhaustion*. |
| **Max Pages Crawled** | `1` (Quick) / `20` (Standard) | `50` halaman | Membatasi cakupan agar tetap ringan & terprediksi. |
| **Max Crawl Depth** | `2` tingkat tautan | `3` tingkat tautan | Mencegah *infinite crawl trap* (kalender, paginasi tak terbatas). |
| **Request Timeout** | `10` detik | `15` detik | Menghindari *hanging socket*. |
| **Max Response Size** | `2 MB` per dokumen | `5 MB` per dokumen | Melindungi memori mesin lokal dari *zip bomb* / respons raksasa. |
| **Max Redirect Hops** | `5` lompatan | `5` lompatan | Mencegah *redirect loop* & memvalidasi setiap *hop* terhadap SSRF. |
| **User-Agent Transparan** | `VulnSc4nn315/1.0 (+local-defensive-auditor)` | Tidak dapat dipalsukan (*non-spoofable*) | Transparansi penuh di log *server* target; tidak menyamar sebagai bot lain. |
| **Auto Circuit Breaker** | Berhenti jika menerima `429` / `503` (2x) atau 5 *timeout* beruntun | Wajib aktif (tidak dapat dimatikan) | Penghentian otomatis demi melindungi stabilitas target. |
| **Kepatuhan `robots.txt`** | Dihormati (*Respected*) | Dihormati secara default | Menghormati kebijakan *crawling* pemilik situs. |

---

## 5. Perlindungan Data Pribadi & Immutable Audit Trail

### 5.1 Redaksi Otomatis Data Sensitif (*PII & Secret Redaction*)
Sebelum menyimpan bukti respons (*evidence snippet*) ke basis data SQLite lokal atau mengekspornya ke laporan:
- Nilai aktual `Set-Cookie` (misal `JSESSIONID=abc123...`) otomatis dipotong menjadi format aman `JSESSIONID=[REDACTED_LEN_32]; Path=/; HttpOnly; SameSite=Lax` — atribut keamanan tetap dianalisis penuh, sementara nilai rahasia sesi tidak pernah tersimpan.
- Token *Bearer*, *API key*, *JWT*, atau pola alamat email pribadi pada cuplikan bukti otomatis disamarkan (*masked*) sesuai kebijakan privasi UU PDP & GDPR.

### 5.2 Jejak Audit Tak Terubah (*Append-Only Audit Log*)
Setiap tindakan krusial (registrasi target, verifikasi kepemilikan, mulai/henti pemindaian, ekspor laporan, perubahan kebijakan) dicatat dalam tabel `audit_logs` lokal menggunakan **SHA-256 Hash Chaining** (`current_hash = SHA256(prev_hash || timestamp || action || target || operator_attestation)`):
- Menjamin akuntabilitas internal bagi auditor dan organisasi.
- Dapat diekspor sebagai lampiran **Bukti Kepatuhan Audit (*Compliance Execution Log*)** untuk memverifikasi kapan, siapa, terhadap target mana, dan dengan otorisasi apa pemeriksaan dilakukan.
