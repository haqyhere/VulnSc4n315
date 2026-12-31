# 07 — Desain Antarmuka Web Lokal (UI/UX) & Spesifikasi Pelaporan

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Hybrid Defense-in-Depth — Opsi B)  
> **Standar Acuan:** WCAG 2.1 Level AA · OASIS SARIF 2.1.0 · CycloneDX · Nielsen Usability Heuristics

---

## 1. Prinsip Desain Antarmuka Web Lokal

Antarmuka web lokal (`http://127.0.0.1:8315`) dirancang agar ramah digunakan oleh *developer* maupun auditor keamanan profesional:
1. **Clarity over Noise:** Temuan dikelompokkan berdasarkan tingkat keparahan (`Critical` -> `Info`) dan domain, dengan opsi menyembunyikan/menampilkan kontrol yang lulus (`PASS`) agar pengguna mendapat gambaran lengkap (bukan hanya kesalahan, tetapi juga kontrol yang sudah baik).
2. **Guided Legal Safety:** Proses otorisasi dan verifikasi domain (Tier 1/2/3) dibuat langkah demi langkah (*wizard*) sehingga tidak membingungkan namun tetap ketat.
3. **Side-by-Side Finding & Remediation:** Saat pengguna mengklik sebuah kerentanan, bukti teknis, pemetaan standar internasional, dan potongan kode perbaikan tampil berdampingan dalam satu layar yang rapi dengan tombol *One-Click Copy*.
4. **Zero-Trust Rendering:** Seluruh teks dari respons target dirender sebagai teks murni (*escaped*) dalam blok monospaced — tidak pernah dirender sebagai HTML aktif.

---

## 2. Peta Halaman & Alur Pengguna (*Information Architecture*)

```mermaid
flowchart LR
    NAV["Sidebar Navigasi Lokal"]
    NAV --> P1["1. Dashboard & New URL Scan\n(Posture Overview + Quick URL Bar)"]
    NAV --> P2["2. Target Authorization\n(Ownership Verification Wizard)"]
    NAV --> P3["3. Live Scan Monitor\n(SSE Real-Time Progress + Stop)"]
    NAV --> P4["4. Scan Report & Finding Inspector\n(Severity Filter + Remediation Studio)"]
    NAV --> P5["5. Scan History & Diff\n(Regression Comparison)"]
    NAV --> P6["6. Local Code & Dependency Audit (v1.1)\n(SAST AST · Secrets · SCA · Unified Report)"]
    NAV --> P7["7. Compliance & Audit Log\n(Hash Chain Verifier + Feeds Sync + Policy)"]
```

### 2.1 Layar 1 — Dashboard Utama & Scan Launcher
- **Header Status Bar:** Menunjukkan indikator `LOCAL ONLY (127.0.0.1:8315)`, status *CVE Local Cache* (tanggal sinkronisasi terakhir), dan status integritas *Audit Log* (`Verified`).
- **URL Input & Profile Selector:**
  - Kolom URL target (`https://...` atau `http://localhost:3000`).
  - Detektor Tier otomatis (menampilkan lencana langsung: `Tier 1: Local Dev`, `Tier 2: Internal LAN`, atau `Tier 3: Public Domain — Verification Required`).
  - Pilihan profil: **Quick Posture (1 URL)**, **Standard Safe Audit (<=20 halaman)**, **Deep Compliance (<=50 halaman)**.
  - Kotak persetujuan eksplisit **Rules of Engagement (RoE)** sebelum tombol **Start Safe Scan** aktif.
- **Ringkasan KPI Historis:** Total target teraudit, rata-rata *Security Posture Score*, tren penurunan kerentanan, dan daftar 5 pemindaian terbaru.

### 2.2 Layar 2 — Target Ownership Verification Wizard (Khusus Tier 3 Publik)
- Menampilkan token unik `vs315-<hex>` dengan 3 tab instruksi siap salin:
  1. **DNS TXT Record** (Direkomendasikan)
  2. **Well-Known File** (`/.well-known/vulnsc4nn315-verify.txt`)
  3. **HTML Meta Tag**
- Tombol **Verify Ownership Now** melakukan verifikasi seketika dan menampilkan waktu kedaluwarsa izin (`Valid for 24h`).

### 2.3 Layar 3 — Live Scan Telemetry (SSE Real-Time)
- Bilah progres 7 tahap (*Pre-Flight -> TLS -> DNS -> Safe Crawl -> Plugin Analysis -> Scoring -> Finalizing*).
- Penghitung langsung: *Requests Sent / Cap*, *Current RPS*, *Pages Inspected*, *Circuit Breaker Status* (`Healthy`), dan daftar temuan yang masuk secara bertahap.
- Tombol **Graceful Stop** yang selalu dapat diakses.

### 2.4 Layar 4 — Finding Inspector & Remediation Studio (Layar Inti)
Layout dua kolom responsif (*Master-Detail*):
- **Panel Atas (Executive Score Banner):**
  - *Security Posture Gauge* (`0–100`) & *Grade Badge* (`A+` sampai `F`).
  - Distribusi jumlah temuan (`Critical`, `High`, `Medium`, `Low`, `Info`, `Passed Controls`).
  - Matriks mini **OWASP Top 10:2021** & **OWASP ASVS** (*Pass / Fail / N/A*).
  - Tombol **Export Report** (`HTML`, `PDF`, `Markdown`, `JSON`, `SARIF 2.1.0`) & **Compare with Previous Scan**.
- **Panel Kiri (Daftar Temuan Terfilter):**
  - Filter berdasarkan *Severity*, *Domain*, *OWASP Category*, *Confidence*, dan kotak pencarian teks.
- **Panel Kanan (Detail Temuan & Solusi):**
  - **Tab 1 — Overview & Evidence:** Penjelasan risiko teknis & bisnis, bukti mentah teredaksi (*redacted HTTP headers / TLS cert / DOM snippet*), serta URL terdampak.
  - **Tab 2 — International Standards:** Kartu terstruktur menampilkan **CVSS v3.1 & v4.0 Vector + Breakdown**, **CWE**, **OWASP Top 10**, **OWASP ASVS**, **OWASP WSTG**, dan **ISO/IEC 27001:2022 Annex A**.
  - **Tab 3 — Remediation Studio (Solusi):** Strategi *safe rollout* (misal *Report-Only* dulu), pemilih *tech stack* (`Nginx`, `Apache`, `Cloudflare`, `Express`, `Laravel`, `Django`, `Next.js`), blok kode dengan *syntax highlighting* & tombol **Copy**, serta daftar periksa **How to Verify Fix**.

### 2.5 Layar 5 — Scan Diff & Regression Tracker
- Memilih 2 pemindaian (`Baseline` vs `Current`) untuk target yang sama.
- Menampilkan **Score Delta** (misal `62 (C) -> 91 (A) [+29]`), daftar temuan **Fixed (Hijau)**, **New Regression (Merah)**, dan **Unchanged (Abu-abu)**.

### 2.6 Layar 6 — Local Code & Dependency Audit Studio (Engine #2 — v1.1)
- **Workspace Picker & Safety Indicator:** Memilih folder repositori lokal dengan lencana `STATIC ONLY · ZERO EXECUTION · SYMLINK JAIL ACTIVE`.
- **Code Finding Inspector:** Menampilkan daftar kerentanan kode (SQLi, XSS, CMDi, Secrets, Dockerfile) beserta penyorotan baris kode (*syntax-highlighted code excerpt* di sekitar `line:col`) dan tab **Secure Fix Diff** (*Before / After*).
- **Dependency SCA Matrix:** Tabel paket rentan (*Package -> Current Version -> Fixed Version -> CVE / CISA KEV Badge*) dengan tombol ekspor **CycloneDX SBOM** dan **Combine into Unified Report** (menggabungkan dengan hasil URL Scan aplikasi yang sama).

### 2.7 Layar 7 — Compliance, Audit Log & Settings
- Tabel *Append-Only Audit Log* beserta tombol **Verify Hash Chain Integrity**.
- Manajemen sinkronisasi *CVE/OSV Local Cache* (manual/terjadwal) dan tombol **Secure Delete** untuk pembersihan data lokal.

---

## 3. Spesifikasi Multi-Format Pelaporan (*Reporting Standards*)

| Format | Tujuan Penggunaan | Isi Utama |
| :--- | :--- | :--- |
| **Self-Contained HTML** (`.html`) | Dibagikan ke tim internal atau arsip *offline* tanpa butuh server. | CSS tertanam (*inline*), grafik ringkasan SVG, tabel OWASP/ASVS, seluruh detail temuan + kode remediasi, tanpa ketergantungan CDN eksternal. |
| **Executive & Technical PDF** (`.pdf`) | Presentasi manajemen, lampiran audit GRC/ISO 27001, bukti kepatuhan. | Halaman sampul (*Cover*), Ringkasan Eksekutif, Ruang Lingkup & Bukti Otorisasi (*RoE Snapshot*), Matriks Standar, Detail Temuan & Solusi, serta Lampiran *Audit Log Hash*. |
| **Technical Markdown** (`.md`) | Dokumentasi repositori Git, Pull Request, atau tiket Jira/GitHub Issues. | Format GFM (*GitHub Flavored Markdown*) rapi dengan tabel ringkasan dan blok kode perbaikan siap salin. |
| **Structured JSON** (`.json`) | Otomasi skrip internal, *data pipeline*, atau penyimpanan terstruktur. | Skema berversi (`schema_version: "1.0.0"`) mencakup metadata sesi, artefak teredaksi, temuan, dan skor. |
| **OASIS SARIF 2.1.0** (`.sarif.json`) | Integrasi langsung ke **GitHub Code Scanning**, **GitLab**, **Azure DevOps**, atau ekstensi **VS Code SARIF Viewer**. | Mematuhi skema resmi `$schema: sarif-schema-2.1.0.json`, mendukung hasil URL Audit, hasil Local SAST/SCA (dengan `region.startLine`), maupun **Unified Report**. |
| **CycloneDX SBOM** (`.cdx.json`) *(v1.1)* | Inventaris dependensi perangkat lunak standar industri (*Supply Chain Security*). | Daftar komponen *lockfile*, versi, lisensi, dan kerentanan OSV/CVE terkait. |

### Contoh Cuplikan Struktur Keluaran SARIF 2.1.0
```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "VulnSc4nn315",
          "semanticVersion": "1.0.0",
          "informationUri": "http://127.0.0.1:8315",
          "rules": [
            {
              "id": "VS315-HDR-001",
              "name": "MissingContentSecurityPolicy",
              "shortDescription": { "text": "Missing Content-Security-Policy (CSP) Header" },
              "help": { "markdown": "Terapkan header Content-Security-Policy secara bertahap..." },
              "properties": {
                "tags": ["OWASP-A05:2021", "ASVS-V14.4.3", "CWE-693", "ISO27001-A.8.9"],
                "security-severity": "5.4"
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "VS315-HDR-001",
          "level": "warning",
          "message": { "text": "Header Content-Security-Policy tidak ditemukan pada https://app.contoh-organisasi.id/." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "https://app.contoh-organisasi.id/" }
              }
            }
          ]
        }
      ]
    }
  ]
}
```
