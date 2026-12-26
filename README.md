<div align="center">

<img src="docs/banner.svg" alt="Foresight — Digital Forensics Workbench Banner" width="100%" />

<br />

<p>
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Flask-3.x-0F172A?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/ExifTool-12.76-0F766E?style=for-the-badge&logo=exif&logoColor=white" alt="ExifTool" />
  <img src="https://img.shields.io/badge/Pandas-Analytics-150458?style=for-the-badge&logo=pandas&logoColor=white" alt="Pandas" />
  <img src="https://img.shields.io/badge/Plotly-Interactive%20Charts-3F4F75?style=for-the-badge&logo=plotly&logoColor=white" alt="Plotly" />
  <img src="https://img.shields.io/badge/ReportLab-PDF%20Reports-B91C1C?style=for-the-badge" alt="ReportLab PDF" />
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Ready" />
  <a href="https://github.com/Hemesh1211/foresight/actions"><img src="https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Tests-10%20Passing-047857?style=for-the-badge&logo=pytest&logoColor=white" alt="Tests Passing" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="MIT License" /></a>
</p>

<p>
  <a href="#-live-screenshots">Screenshots</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-key-features">Features</a> •
  <a href="#-adapter-roadmap">Adapters</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-rest-api">REST API</a> •
  <a href="#-testing">Tests</a> •
  <a href="#-license">License</a>
</p>

> **Authorised Use Only:** Foresight is engineered strictly for authorised digital forensics examination, incident response, lab exercises, and portfolio demonstrations using consented or synthetic evidence artefacts.

</div>

---

## 🌟 Why Foresight?

Modern digital investigations require correlating evidence from multiple heterogeneous sources without compromising integrity. **Foresight** unifies the full forensic lifecycle inside a single, clean, offline-capable workbench:

- **Cryptographically verifiable intake** — SHA-256 baseline hashing (with SHA-1 & MD5 cross-reference) and tamper-evident **hash-chained Chain of Custody**.
- **Deep multi-artefact parsing** — Real **ExifTool** JSON metadata & GPS extraction, PDF/DOCX document properties, ZIP container inspection, and read-only **Chromium & Firefox SQLite** history parsing.
- **Evidence-driven reasoning** — Interactive **Pandas + Plotly** UTC timeline correlation, side-by-side metadata & browser-domain diffing, severity-ranked findings, and **formal PDF / HTML / JSON reporting**.

---

## 📸 Live Screenshots

All screenshots below are captured directly from a running **Foresight** instance displaying the auto-seeded synthetic training case **`CASE-2026-001: Operation Cedar — Authorised Endpoint Review`**.

### 1. Executive Investigation Dashboard
KPI overview of active cases, vaulted evidence size, SHA-256 integrity health, flagged browser hits, timeline events, custody ledger status, and Plotly event distribution chart.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Foresight Investigation Dashboard" width="100%" />
</p>

### 2. Evidence Register & Unified Timeline

<table>
  <tr>
    <th width="50%">📦 Registered Evidence &amp; SHA-256 Verification</th>
    <th width="50%">⏱ Unified Investigation Timeline (Pandas + Plotly)</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/evidence_register.png" alt="Evidence Register Tab" width="100%" /></td>
    <td><img src="docs/screenshots/timeline.png" alt="Unified Investigation Timeline" width="100%" /></td>
  </tr>
  <tr>
    <td align="center"><sub>All 8 synthetic exhibits with UIDs, categories, sizes, truncated SHA-256 digests, analysis summaries, and one-click re-verification.</sub></td>
    <td align="center"><sub>Correlated UTC scatter timeline, artefact-source breakdown, and daily volume histogram across EXIF, documents, browser DBs, archives &amp; notes.</sub></td>
  </tr>
</table>

### 3. Browser Artefact Analysis & Side-by-Side Comparison

<table>
  <tr>
    <th width="50%">🌐 Browser History &amp; Flagged URL Triage</th>
    <th width="50%">⇄ Evidence Comparison &amp; Metadata Diff</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/browser_analysis.png" alt="Browser Artefacts Tab" width="100%" /></td>
    <td><img src="docs/screenshots/compare.png" alt="Side-by-Side Evidence Comparison" width="100%" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Read-only Chromium (WebKit epoch) &amp; Firefox (PRTime) parsing with Top Domains, Hourly Activity (UTC) Plotly charts, and keyword-flagged rows.</sub></td>
    <td align="center"><sub>Original vs edited whiteboard image diff highlighting altered <code>IFD0:Software</code>, stripped GPS tags, byte delta, and timestamp skew.</sub></td>
  </tr>
</table>

### 4. Deep Exhibit Inspection, Custody Ledger & Forensic Report

<table>
  <tr>
    <th width="50%">🔍 Exhibit Inspection &amp; GPS Extraction</th>
    <th width="50%">⛓ Hash-Chained Chain of Custody</th>
  </tr>
  <tr>
    <td><img src="docs/screenshots/evidence_detail.png" alt="Evidence Detail View" width="100%" /></td>
    <td><img src="docs/screenshots/custody.png" alt="Chain of Custody Audit Ledger" width="100%" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Full SHA-256/SHA-1/MD5 provenance, image preview, verification history, detected GPS coordinates, and searchable ExifTool metadata tags.</sub></td>
    <td align="center"><sub>Append-only SHA-256 hash-chained ledger showing <code>VALID</code> integrity status with <code>hash ← prev</code> links for every action.</sub></td>
  </tr>
</table>

### 5. Print-Ready Formal Forensic Examination Report
Structured report with case control metadata, executive summary, SHA-256 integrity matrix, findings, interactive Plotly timeline, browser summary, custody log, and examiner attestation — exportable to **PDF (ReportLab)**, **HTML**, or **JSON**.

<p align="center">
  <img src="docs/screenshots/report.png" alt="Print-Ready Forensic Examination Report" width="92%" />
</p>

---

## 🏗 Architecture

```mermaid
flowchart TD
    A["📥 Evidence Import<br/>(Upload / Vault)"] --> B["🔐 Integrity Verification<br/>(SHA-256 · SHA-1 · MD5)"]
    B --> C["🗂 Case Management<br/>(SQLite + Hash-Chained Custody)"]
    C --> D["🔎 Metadata Analysis<br/>(ExifTool · PDF · DOCX · ZIP)"]
    C --> E["🌐 Browser Artefacts<br/>(Chromium & Firefox SQLite)"]
    C --> F["🕒 File Timestamps<br/>(MACB · Archive Members · Logs)"]
    D --> G["📊 Investigation Timeline<br/>(Pandas DataFrame + Plotly)"]
    E --> G
    F --> G
    G --> H["📝 Investigator Findings<br/>(Notes · Severity · Evidence Links)"]
    H --> I["📄 Forensic Report<br/>(PDF · Print HTML · JSON Bundle)"]

    style A fill:#1e40af,stroke:#1e3a8a,color:#ffffff,stroke-width:2px
    style B fill:#047857,stroke:#065f46,color:#ffffff,stroke-width:2px
    style C fill:#0f172a,stroke:#334155,color:#ffffff,stroke-width:2px
    style D fill:#0284c7,stroke:#0369a1,color:#ffffff,stroke-width:2px
    style E fill:#7c3aed,stroke:#5b21b6,color:#ffffff,stroke-width:2px
    style F fill:#0d9488,stroke:#0f766e,color:#ffffff,stroke-width:2px
    style G fill:#2563eb,stroke:#1d4ed8,color:#ffffff,stroke-width:2px
    style H fill:#d97706,stroke:#b45309,color:#ffffff,stroke-width:2px
    style I fill:#be123c,stroke:#9f1239,color:#ffffff,stroke-width:2px
```

---

## 🧩 Adapter Roadmap

Foresight separates its core forensic engines into clean, replaceable adapter modules so standalone tools can plug straight in without changing route or UI code:

| Adapter Module | Responsibility | Future Package | Status |
| :--- | :--- | :--- | :---: |
| `foresight/evidence_hash.py` | Streaming SHA-256/SHA-1/MD5 hashing, MIME/magic detection & tamper checks | **EvidenceHash** | ![Ready](https://img.shields.io/badge/Adapter-Ready-047857?style=flat-square) |
| `foresight/meta_trace.py` | ExifTool JSON extraction, GPS decimal summary, PDF, DOCX, ZIP & text stats | **MetaTrace** | ![Ready](https://img.shields.io/badge/Adapter-Ready-047857?style=flat-square) |
| `foresight/browser_trace.py` | Read-only Chromium & Firefox SQLite parsing, CSV/JSON import & keyword flagging | **BrowserTrace** | ![Ready](https://img.shields.io/badge/Adapter-Ready-047857?style=flat-square) |

---

## ✨ Key Features

| Area | Capabilities |
| :--- | :--- |
| 🗂 **Case Management** | Create cases with case numbers, authorisation/consent references, lead examiner, priority, scope & status history. |
| 📦 **Evidence Vault** | Multi-file drag-and-drop upload into per-case vault directories with `EV-YYYY-XXXX` UIDs, **read-only locking (`0444`)**, and automatic category sniffing. |
| 🔐 **Integrity Verification** | Baseline SHA-256 (+ SHA-1/MD5), **duplicate SHA-256 detection**, one-click **Verify All / Re-Analyse All**, `Mismatch` & `Missing` alerts. |
| ⛓ **Chain of Custody** | Append-only ledger enforced by **SQLite `BEFORE UPDATE`/`DELETE` triggers** AND SHA-256 hash chaining (`prev_entry_hash` → `entry_hash`). |
| 🔎 **EXIF & Document Meta** | Real **ExifTool** extraction (`-j -G1 -n -s`), GPS coordinates, `pypdf` properties, `python-docx` core metadata, ZIP members & CSV export. |
| 🌐 **Browser Forensics** | Immutable read-only **Chromium `History`** (WebKit epoch) and **Firefox `places.sqlite`** (PRTime) parsing, **editable SQLite watchlists UI**, Plotly charts & CSV export. |
| 🚨 **Anomaly Detection** | Heuristic checks for timestamp reversals, EXIF/filesystem skew, scrubbing/editing software, stripped GPS, encrypted archives & flagged URL clusters. |
| ⏱ **Investigation Timeline** | Normalised UTC chronology merging all artefact sources in **Pandas** with interactive **Plotly** charts (loaded only on chart pages) & CSV export. |
| 📝 **Investigator Notes** | Severity-coded findings linked to cases or individual exhibits, with live **Include in Report** toggles. |
| ⇄ **Evidence Comparison** | Side-by-side hash match, byte delta, key-by-key metadata diff, timestamp delta, and shared browser domain/URL overlap. |
| 🔍 **Search & Filtering** | Cross-case **SQLite FTS5 + BM25** full-text search across evidence, anomalies, hashes, metadata, browser URLs, timeline events & analyst notes. |
| 📄 **Forensic Reporting** | Print-ready **HTML**, formal **PDF** (`ReportLab` with **embedded vector charts** & anomaly matrix), and **JSON** bundle exports — each logged in Chain of Custody. |

---

## 🚀 Quick Start

### Option A — Local Python Setup

```bash
# 1. Install ExifTool (Ubuntu / Debian)
sudo apt-get update && sudo apt-get install -y libimage-exiftool-perl

# 2. Set up Python environment & install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3. Launch Foresight (auto-seeds synthetic demo case CASE-2026-001)
python app.py
```

### Option B — Docker Compose (Production Gunicorn + ExifTool)

```bash
docker compose up --build -d
```

Open **`http://127.0.0.1:5000`** in your browser to explore the pre-seeded **`CASE-2026-001`** investigation immediately.

### Configuration (Optional Environment Variables)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FORESIGHT_DATA_DIR` | `./data` | Directory for SQLite database, vault copies, samples & exported reports |
| `FORESIGHT_HOST` | `127.0.0.1` | Flask bind interface |
| `FORESIGHT_PORT` | `5000` | Flask listen port |
| `FORESIGHT_AUTO_SEED` | `1` | Set to `0` to disable automatic synthetic demo seeding on fresh DB |
| `FORESIGHT_SECRET_KEY` | *(auto-generated)* | Persistent 256-bit key stored at `$FORESIGHT_DATA_DIR/.secret_key` (`0600`) when unset |
| `FORESIGHT_CSRF_ENABLED` | `1` | Enforce session-bound CSRF tokens on forms & cookie-authenticated API calls |
| `EXIFTOOL_PATH` | `exiftool` | Custom path to the ExifTool binary |

---

## 🔌 REST API

| Method | Endpoint | Description |
| :---: | :--- | :--- |
| `GET` | `/api/health` | Service health check, case count & evidence count |
| `GET` | `/api/cases` | List all cases with evidence & note counts |
| `POST` | `/api/cases/<id>/verify-all` | Batch SHA-256 integrity verification for all exhibits in a case |
| `POST` | `/api/cases/<id>/analyse-all` | Batch re-analysis across all exhibits in a case |
| `GET` | `/api/cases/<id>/anomalies` | List automated forensic anomalies detected in a case |
| `POST` | `/api/evidence/<id>/verify` | Re-verify SHA-256 integrity against baseline & log custody event |
| `POST` | `/api/evidence/<id>/analyse` | Re-run MetaTrace, BrowserTrace, anomaly & timeline rebuild |
| `GET` | `/api/custody/verify` | Verify hash-chain integrity for one or all cases |
| `GET` | `/api/timeline` | Filtered UTC timeline events + Plotly JSON specs |
| `GET` | `/api/browser/charts` | Browser domain & hourly activity Plotly JSON specs |
| `GET` | `/api/compare?a=<id>&b=<id>` | Structured comparison diff between two exhibits |
| `GET` | `/api/search?q=<term>` | Unified **SQLite FTS5 + BM25** search across all artefacts |
| `GET` / `POST` | `/api/watchlist` | List or add dynamic triage watchlist keywords |
| `POST` | `/api/watchlist/rescan` | Re-scan all browser artefacts against active watchlist keywords |
| `GET` | `/api/cases/<id>/report` | Structured forensic report JSON payload |
| `GET` | `/api/cases/<id>/report/pdf` | Generate & download formal PDF forensic report (with vector charts) |
| `GET` | `/api/cases/<id>/report/json` | Generate & download JSON case bundle |

---

## 🧪 Testing

```bash
pytest -v
```

Covers **10 automated test suites**:
- SHA-256 baseline hashing, read-only vault locking (`0444`), duplicate detection, tamper (`Mismatch`) & missing-file alerts
- Append-only SQLite custody triggers (`BEFORE UPDATE`/`DELETE`) + hash-chain defense-in-depth verification
- End-to-end demo case analysis (ExifTool GPS extraction, original vs edited image diff, Chrome vs Firefox domain overlap, Pandas/Plotly specs, PDF vector charts & JSON export)
- Automated anomaly rules (including `TIME_ORDER_REVERSAL`), dynamic watchlist re-scanning & SQLite FTS5 BM25 search
- Conditional Plotly asset loading, multi-file upload, batch verify/analyse & CSV formula-injection neutralization
- Persistent `SECRET_KEY` generation (`0600`), CSRF validation (HTML forms & cookie-bearing API calls) & HTTP security headers

---

## 📁 Project Structure

```text
foresight/
├── app.py                     # Flask app factory & CLI entrypoint
├── Dockerfile                 # Production Python 3.12 + ExifTool + Gunicorn image
├── docker-compose.yml         # One-command container launch with persistent volume
├── .github/workflows/tests.yml # GitHub Actions CI (pytest + compileall + Docker build)
├── LICENSE                    # MIT License (Copyright (c) 2026 Hemesh1211)
├── pyproject.toml             # Project metadata & pytest configuration
├── requirements.txt           # Runtime & test dependencies
├── docs/
│   ├── banner.svg             # Custom SVG README hero banner
│   └── screenshots/           # Real high-DPI app screenshots
├── foresight/
│   ├── config.py              # Paths, cookie defaults & file categories
│   ├── database.py            # SQLite schema, triggers, watchlist seed & FTS5 index
│   ├── security.py            # Persistent secret key, CSRF protection & security headers
│   ├── evidence_hash.py       # EvidenceHash adapter (SHA-256 / verify)
│   ├── custody.py             # Hash-chained Chain of Custody ledger
│   ├── meta_trace.py          # MetaTrace adapter (ExifTool / PDF / DOCX / ZIP)
│   ├── browser_trace.py       # BrowserTrace adapter (Chromium / Firefox / CSV / JSON)
│   ├── anomalies.py           # Automated forensic anomaly detector
│   ├── watchlist.py           # Editable triage watchlist manager & re-scanner
│   ├── file_timeline.py       # Artefact timestamp extractor
│   ├── timeline.py            # Pandas analytics & Plotly chart specs
│   ├── compare.py             # Evidence comparison & overlap engine
│   ├── search.py              # Unified SQLite FTS5 + BM25 search engine
│   ├── exports.py             # Safe CSV exports (formula-injection protected)
│   ├── reports.py             # Formal PDF (ReportLab vector charts) & JSON reports
│   ├── pipeline.py            # End-to-end intake, locking & batch analysis pipeline
│   ├── sample_generator.py    # Synthetic authorised demo case builder
│   └── routes/                # Web UI & REST API blueprints
├── templates/                 # Jinja2 workbench, watchlist & print-report templates
├── static/                    # Design-system CSS, client JS & local plotly.min.js
└── tests/                     # Pytest unit, security & integration suite (10 suites)
```

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for full details.

Copyright (c) 2026 **Hemesh1211**.

---

<div align="center">

<sub>Built with Python, Flask, SQLite, ExifTool, Pandas, Plotly &amp; ReportLab — demonstrating evidence handling, investigative reasoning, software engineering, and formal forensic report writing.</sub>

</div>
