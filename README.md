# Suspicious — Phishing & Threat Analysis Platform

A local, container-free implementation of the **Suspicious** phishing and threat analysis web application (**Meridian Group** demo branding), built with **React 18 + TypeScript + Material UI v5 + Recharts** on the frontend and **FastAPI + SQLAlchemy + SQLite + scikit-learn** on the backend.

> **Attribution & Licence**  
> This project is inspired by and credits the open-source **[thalesgroup-cert/suspicious](https://github.com/thalesgroup-cert/suspicious)** platform (Apache-2.0 Licence).

---

## Architecture (No Docker / No Redis / No Postgres)

- **Frontend (`frontend/`)**: React 18, Vite, TypeScript, Material UI v5, Inter font, Recharts, React Router.
- **Backend (`backend/`)**: Python 3.11+, FastAPI, SQLAlchemy with **SQLite** (`suspicious.db`), JWT `HttpOnly` cookie auth, background analysis via `concurrent.futures` threads, and **scikit-learn** (TF-IDF, PCA, NearestNeighbors) for campaign clustering and embedding maps.
- **Configuration (`backend/.env`)**: Configure `ORG_NAME`, `REPORT_ADDRESS`, optional `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `LLM_API_KEY`, or optional IMAP polling.

---

## Quick Start

### 1. Install Backend Dependencies & Seed Database

**Windows (PowerShell):**
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python seed.py
```

**macOS / Linux:**
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python seed.py
```

### 2. Install Frontend Dependencies

```bash
cd frontend
npm install
```

### 3. Run Both Servers

**Option A — One command from the repo root (`run.py`):**
```bash
python run.py
```
*(Pass `--reseed` to reset and re-seed `suspicious.db`.)*

**Option B — Two separate terminals:**
```bash
# Terminal 1 (inside backend/)
uvicorn app.main:app --reload --port 8000

# Terminal 2 (inside frontend/)
npm run dev
```

Open **http://localhost:3000** in your browser.

### VirusTotal hash lookups

Optionally set `VT_API_KEY` in `backend/.env` to your VirusTotal API key. Keep
that file private and do not commit it. For submitted files, the backend sends
the SHA-256 hash to VirusTotal to look up an existing report; it does not upload
the file. Unknown hashes and reports without detections are not proof that a
file is safe. Failed or rate-limited lookups appear in the Hash check report.

---

## Demo Accounts

- **SSO Button ("Continue with SSO")**: Signs in as **Elena Voss** (`elena.voss@meridian.example`, CERT · Admin).
- **Local Sign-in**: Any seeded user (e.g. `elena.voss@meridian.example` or `camila.reyes@meridian.example`) with password `suspicious`.

---

## Key Features

- **Multimodal Threat Detection**: Choose a configured AI provider and model to analyze text, SMS, email, URLs, scripts, chat, or supported images. Configure the relevant provider key in `backend/.env` using the names in `.env.example`, then restart the backend. The provider receives the submitted content; use only content you are authorized to share. A provider's configuration status does not guarantee that every model supports images. AI results can be wrong and are not proof of safety.
- **PH5 local classifiers**: Adapted from XynaxDev's MIT-licensed multimodal-phishing-detector (see `backend/PH5_LICENSE.txt`). Install `backend/requirements-ph5.txt` and run `python install_ph5_models.py` from `backend/` to download the author's public model files. Select PH5 local models in Detection for local classification, or select a configured AI provider for separate model scores and AI reasoning. OCR and calibrated fusion are not implemented; unverified or missing models do not imply a safe verdict.

- **Submit**: `.eml`/`.msg` and file upload, plus bulk IOC paste/upload (`.txt`, `.csv`, `.json`) with automatic refanging (`hxxp://`, `[.]`), private/internal IP filtering, and Microsoft SafeLinks / Proofpoint URLDefense unwrapping.
- **My submissions & Investigation**: Searchable, filterable, sortable case tables with a 620px slide-over Case Drawer (Overview, Analysis reports grouped by indicator, Comments/Discussion, Raw JSON, Full Report modal, and Analyst Edit).
- **Dashboard**: SQLite-backed monthly KPIs, weekly sparkline, Outcomes stacked bar, and artifact breakdown.
- **Campaigns**: scikit-learn TF-IDF + 2D PCA embedding map with interactive cluster filters, NearestNeighbors review lists (*Near known bad*, *Novel*), daily stacked area chart, campaign timeline bars, and classification mix.
