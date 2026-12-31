# 05 — Arsitektur Sistem (Software Architecture Document)

> **Proyek:** VulnSc4nn315  
> **Versi Dokumen:** 1.1.0 (Hybrid Defense-in-Depth — Opsi B)  
> **Standar Acuan:** ISO/IEC/IEEE 42010:2022 (Architecture Description) & C4 Model

---

## 1. Pilihan Arsitektur & Rasional Teknologi (*Tech Stack Rationale*)

Untuk menjamin **VulnSc4nn315** mudah dijalankan secara lokal di Linux/macOS/Windows, cepat, aman terhadap ancaman memori/SSRF, memiliki ekosistem analisis TLS/DNS/HTML yang matang, dan nyaman dipakai melalui peramban lokal:

| Lapisan | Teknologi Direkomendasikan | Alasan Teknis & Keamanan |
| :--- | :--- | :--- |
| **Backend API & Core Engine** | **Python 3.11+ + FastAPI + Uvicorn (`127.0.0.1`)** | Dukungan `asyncio` native untuk pemindaian paralel terkontrol; pustaka kriptografi/TLS/X.509 (`cryptography`), DNS (`dnspython`), HTTP asinkron aman (`httpx`), HTML parser (`beautifulsoup4`/`lxml`), dan validasi skema ketat (`Pydantic v2`) sangat matang dan teruji di industri keamanan siber. |
| **Frontend Web Lokal** | **React 19 + TypeScript + Vite + Tailwind CSS** *(di-build menjadi aset statis yang disajikan langsung oleh FastAPI)* | Pengguna cukup menjalankan **1 proses tunggal** (tanpa perlu mengelola 2 server terpisah saat produksi lokal); *type-safety* penuh mencegah bug UI; React *auto-escaping* melindungi dari Stored XSS. |
| **Penyimpanan Lokal** | **SQLite 3 (WAL Mode) + SQLAlchemy 2.0 / Alembic** | Nol konfigurasi (*zero-config*), 1 berkas lokal terenkripsi izin akses (`chmod 600`), mendukung *ACID transactions*, kueri cepat untuk riwayat & *scan diff*, serta mudah di-backup/dihapus (*UU PDP compliance*). |
| **Basis Data Aturan, AST & Remediasi** | **Declarative YAML/JSON Knowledge Base** (`rules/`, `remediations/`) + **Tree-sitter / Python AST** (v1.1 SAST) + **SQLite Local OSV/CISA KEV Cache** | Memisahkan logika deteksi dari konten edukasi/remediasi serta memungkinkan analisis AST statis lintas bahasa (*JS/TS/Python/PHP/Go*) secara 100% aman tanpa eksekusi kode. |
| **Pelaporan** | **Jinja2 (Auto-Escape ON)** untuk HTML/Markdown + **WeasyPrint / Browser Print CSS** untuk PDF + **SARIF 2.1.0 Generator** | Menghasilkan laporan eksekutif yang rapi, mandiri (*self-contained*), dan ramah integrasi DevSecOps. |

---

## 2. Diagram Arsitektur Sistem (C4 — Context & Container View)

### 2.1 Level 1 — System Context Diagram
```mermaid
flowchart LR
    OP["Operator Lokal\n(Developer / Auditor / DevSecOps)"]
    APP["VulnSc4nn315\nLocal Web Application\n(http://127.0.0.1:8315)"]
    TARGET["Target Web Terotorisasi\n(Localhost / Staging / Verified Domain)"]
    DNS["Public / System DNS Resolver"]
    FEEDS["Advisory Feeds (Opsional / Read-Only)\nOSV.dev & CISA KEV JSON"]

    OP -- "Browser Lokal (HTTPS/HTTP Loopback)" --> APP
    APP -- "Safe Read-Only HTTP(S) & TLS Handshake\n(Rate-Limited + Pinned IP)" --> TARGET
    APP -- "Passive DNS Lookup\n(TXT / CAA / SPF / DMARC / A-AAAA)" --> DNS
    APP -. "Sinkronisasi Berkala (Pull-Only)" .-> FEEDS
```

### 2.2 Level 2 — Container & Internal Pipeline Architecture
```mermaid
flowchart TB
    subgraph LOCAL["Mesin Lokal Pengguna (127.0.0.1 Only)"]
        UI["Web UI SPA (React + TypeScript)\nDashboard · Scan Wizard · Finding Inspector · Remediation Studio"]

        subgraph API["FastAPI Local Server (127.0.0.1:8315)"]
            CTRL["REST API + SSE Stream Controller\n(CSRF Guard + Local Token + Strict CSP)"]
            AUTH["Authorization & Compliance Gate\n(Tier Classifier + Ownership Verifier + RoE)"]
            ORCH["Scan Orchestrator & Job Queue\n(Async Worker Pool + Circuit Breaker)"]
            TRANS["Hardened Safe Transport Layer\n(DNS Pinning + Anti-SSRF + Rate Limiter + Read-Only Enforcer)"]
            PLUG["9 Modular URL Audit Plugins (v1.0)\n(TLS · Headers/CSP · Cookies · CORS · DNS · HTML · Tech/CVE · Metadata · Safe Hygiene)"]
            SAST["Local SAST & SCA Engine (v1.1)\n(Workspace Path Jail · Tree-sitter AST · Secret Hygiene · OSV Lockfile · Dockerfile)"]
            SCORE["Unified Scoring & Standards Engine\n(CVSS Calculator + OWASP/CWE/ISO Mapper + Posture Grade)"]
            REDACT["PII & Secret Redaction Filter"]
            REMED["Remediation Knowledge Base\n(Stack-Specific Config & Code Fix Snippets)"]
            REPORT["Multi-Format Report Exporter\n(HTML · PDF · Markdown · JSON · SARIF 2.1.0 · CycloneDX SBOM)"]
        end

        DB[("SQLite Local DB\n(targets, verifications, scans, code_scans,\nfindings, audit_logs, osv_kev_cache)")]
    end

    UI <-->|"REST JSON + SSE Live Progress"| CTRL
    CTRL --> AUTH
    CTRL --> SAST
    AUTH -->|"Verified Scope"| ORCH
    AUTH -->|"Hash-Chained Log"| DB
    ORCH --> PLUG
    PLUG --> TRANS
    PLUG --> REDACT
    SAST --> REDACT
    REDACT --> SCORE
    SCORE --> REMED
    REMED --> DB
    CTRL --> REPORT
    REPORT --> DB
```

---

## 3. Alur Eksekusi Pemindaian (*Deterministic 7-Stage Pipeline*)

Setiap sesi pemindaian dieksekusi melalui 7 tahapan terurut yang deterministik dan aman:

```mermaid
sequenceDiagram
    participant U as Operator (Browser)
    participant G as Auth & SSRF Gate
    participant O as Scan Orchestrator
    participant T as Hardened Transport
    participant P as 8 Audit Plugins
    participant S as Scorer & Redactor
    participant D as SQLite + Audit Log

    U->>G: POST /api/v1/scans (url, profile, roe_accepted=true)
    G->>G: Validate RFC3986 + Resolve & Pin IP + Block Metadata/SSRF
    G->>D: Check Domain Ownership Verification (Tier 3) / Policy
    alt Tidak Terverifikasi
        G-->>U: 403 AUTHORIZATION_REQUIRED + Verification Instructions
    else Terverifikasi
        G->>D: Append Hash-Chained Audit Log (SCAN_STARTED)
        G-->>U: 202 Accepted (scan_id) + Open SSE Stream
        O->>T: Stage 1: Fetch robots.txt & /.well-known/security.txt
        O->>T: Stage 2: TLS Handshake + Certificate & Cipher Inspection
        O->>T: Stage 3: DNS Security Queries (CAA, SPF, DMARC, DNSSEC)
        O->>T: Stage 4: Bounded Safe Crawl (GET/HEAD only, Rate-Limited)
        O->>P: Stage 5: Run All Enabled Audit Plugins on Collected Artifacts
        P->>S: Raw Findings -> PII Redaction -> Deduplication -> CVSS & Posture Score
        S->>D: Persist Findings + Mapped Remediations + Final Grade
        O->>D: Append Hash-Chained Audit Log (SCAN_COMPLETED)
        O-->>U: SSE Event: scan_complete (summary + score + grade)
    end
```

### Keunggulan Desain *Collect-Once, Analyze-Many*
Perhatikan Stage 4 dan Stage 5 di atas:
- Pemindai **tidak mengirim permintaan berulang-ulang** untuk setiap aturan deteksi (misal 40 aturan tidak berarti 40 permintaan HTTP!).
- *Hardened Transport* mengumpulkan artefak respons secara hemat (*response headers*, *cookies*, *HTML DOM*, *TLS session info*, *DNS records*, dan maksimal 1–2 `OPTIONS` CORS check), lalu ke-40+ aturan deteksi menganalisis artefak tersebut **sepenuhnya di memori lokal**.
- Dampaknya: **sangat cepat, sangat ramah terhadap server target (beban nyaris nol), dan deterministik**.

---

## 4. Arsitektur Plugin Modular (*Plugin Contract*)

Setiap domain deteksi mengimplementasikan antarmuka abstrak standar (`BaseAuditPlugin`) sehingga pengembangan dan pengujian bersifat terisolasi:

```python
class BaseAuditPlugin(Protocol):
    plugin_id: str          # contoh: "tls_crypto_auditor"
    domain: AuditDomain     # contoh: AuditDomain.TLS_CRYPTO
    version: str            # semver: "1.0.0"

    async def execute(
        self,
        context: ScanContext,          # Target terverifikasi, profil, RoE
        artifacts: CollectedArtifacts, # Respons HTTP, DOM, TLS, DNS yang sudah diambil
        transport: SafeTransportView   # Akses terbatas read-only jika perlu 1-2 probe aman
    ) -> list[RawFinding]:
        ...
```

Aturan keras untuk *Plugin*:
1. *Plugin* **tidak memiliki akses langsung** ke `socket`, `requests`, atau `subprocess`. Seluruh komunikasi jaringan wajib melewati `SafeTransportView` yang memaksa *pinned IP*, *rate limiter*, *read-only HTTP methods*, dan *circuit breaker*.
2. *Plugin* dibungkus *timeout guard* individual (15 detik) dan penangkap eksepsi sehingga satu *plugin* yang gagal tidak merusak laporan keseluruhan.

---

## 5. Rancangan Skema Basis Data Lokal (SQLite — ERD)

```mermaid
erDiagram
    TARGETS ||--o{ VERIFICATIONS : "has"
    TARGETS ||--o{ SCANS : "audited_by"
    SCANS ||--o{ FINDINGS : "produces"
    SCANS ||--o{ CRAWLED_PAGES : "inspects"
    AUDIT_LOGS {
        integer id PK
        text timestamp_utc
        text action
        text target_host
        text actor_label
        text details_json
        text prev_hash
        text entry_hash
    }
    TARGETS {
        text id PK
        text canonical_origin UK
        text host
        text tier
        text created_at
    }
    VERIFICATIONS {
        text id PK
        text target_id FK
        text method
        text token
        text status
        text verified_at
        text expires_at
    }
    SCANS {
        text id PK
        text target_id FK
        text profile
        text status
        integer posture_score
        text posture_grade
        integer requests_sent
        integer pages_inspected
        text started_at
        text finished_at
        text halt_reason
        text roe_snapshot_json
    }
    CRAWLED_PAGES {
        text id PK
        text scan_id FK
        text url
        integer status_code
        text content_type
        integer response_time_ms
        text redacted_headers_json
    }
    FINDINGS {
        text id PK
        text scan_id FK
        text rule_id
        text domain
        text title
        text severity
        text confidence
        real cvss_score
        text cvss_vector
        text standards_json
        text evidence_json
        text remediation_id
        text affected_url
    }
```

---

## 6. Spesifikasi REST API & SSE Lokal (`/api/v1`)

Seluruh endpoint hanya mendengarkan di `http://127.0.0.1:8315` dan dilindungi header `X-VS315-CSRF` untuk seluruh permintaan mutatif (`POST`, `DELETE`):

| Metode | Endpoint | Deskripsi |
| :---: | :--- | :--- |
| `GET` | `/api/v1/health` | Status layanan lokal, versi engine, status *CVE cache*, dan validitas integritas *audit log*. |
| `POST` | `/api/v1/targets/verify/init` | Mendaftarkan target publik dan membuat token verifikasi kepemilikan (`DNS TXT` / `well-known` / `meta`). |
| `POST` | `/api/v1/targets/verify/check` | Memvalidasi token kepemilikan secara langsung dan mengaktifkan izin selama 24 jam. |
| `GET` | `/api/v1/targets` | Daftar seluruh target yang pernah didaftarkan beserta status verifikasinya. |
| `POST` | `/api/v1/scans` | Memulai sesi pemindaian aman baru (memerlukan `url`, `profile`, `roe_accepted: true`). |
| `GET` | `/api/v1/scans/{scan_id}/stream` | **SSE Stream** progres pemindaian *real-time* (tahap, modul, jumlah permintaan, temuan awal). |
| `POST` | `/api/v1/scans/{scan_id}/cancel` | Menghentikan pemindaian yang sedang berjalan secara aman (*graceful cancellation*). |
| `GET` | `/api/v1/scans` | Riwayat seluruh pemindaian dengan filter domain, tanggal, dan grade. |
| `GET` | `/api/v1/scans/{scan_id}` | Detail lengkap pemindaian, skor postur, matriks OWASP/ASVS, dan daftar temuan terstruktur. |
| `GET` | `/api/v1/scans/diff?base={id1}&compare={id2}` | Perbandingan perubahan kerentanan antar-pemindaian (*Fixed*, *New*, *Persisting*). |
| `GET` | `/api/v1/remediations/{remediation_id}` | Mengambil panduan remediasi terperinci beserta cuplikan kode per *tech stack*. |
| `GET` | `/api/v1/scans/{scan_id}/export?format={html\|pdf\|md\|json\|sarif}` | Mengunduh laporan audit dalam format pilihan. |
| `DELETE` | `/api/v1/scans/{scan_id}` | Menghapus permanen data pemindaian beserta bukti terkait (*UU PDP right to erasure*). |
| `GET` | `/api/v1/audit-logs` | Menampilkan dan memverifikasi integritas rantai hash SHA-256 *audit log*. |
| `POST` | `/api/v1/feeds/sync` | Memperbarui *cache* lokal basis data kerentanan publik (*OSV.dev* / *CISA KEV*) secara eksplisit atas izin pengguna. |
| `POST` | `/api/v1/code-scans` *(v1.1)* | Memulai pemindaian statis **Local SAST & SCA** pada direktori kode sumber lokal (dilindungi *Workspace Path Jail*). |
| `GET` | `/api/v1/code-scans/{code_scan_id}` *(v1.1)* | Detail temuan kode (`file:line:col`), rahasia teredaksi, paket rentan SCA, serta opsi ekspor **SARIF 2.1.0 / CycloneDX SBOM**. |
| `GET` | `/api/v1/reports/unified?url_scan={id1}&code_scan={id2}` *(v1.1)* | Menggabungkan hasil URL Audit & Local SAST/SCA menjadi satu **Unified Defense-in-Depth Report**. |
