# ThreatLens

**Real-Time Phishing & Malicious URL Intelligence System**

ThreatLens is a cybersecurity threat intelligence platform for analyzing suspicious URLs using lexical feature extraction, obfuscation decoding, typosquatting and combo-squatting detection, DNS/WHOIS (RDAP) enrichment, and optional cyber threat intelligence (VirusTotal, URLHaus).

---

## Architecture

- **Frontend (`src/`)**: React 18 (**JavaScript/JSX only**), Vite 5, Tailwind CSS 3, TanStack Query, Axios, Recharts, `jspdf`.
  - `src/pages/`: `ScannerPage.jsx`, `HistoryPage.jsx`, `AnalyticsPage.jsx`, `ReportsPage.jsx`
  - `src/components/`: `URLScanner.jsx`, `StatsBar.jsx`
  - `src/services/api.js`: unified Axios client using `VITE_API_BASE_URL` (default `/api`)
  - `src/hooks/useThreatLens.js`: TanStack Query hooks
  - `src/utils/format.js`: label metadata, risk bucket colors, formatting, CSV escaping
  - `src/styles/index.css`: Tailwind base reset & theme styling
- **Live Node.js Server (`server.js`)**: Express 4 server on port `3000` serving `/api/*` and the React app (used in single-process Node.js environments such as AI Studio preview).
  - Includes rate limiting, security headers, malformed-JSON handling, DNS/RDAP TTL caching, UUID scan IDs, obfuscation decoding, combo-squat/homoglyph typosquatting, 29 lexical features, and a clearly labeled **heuristic fallback** when no trained ML model is present.
- **Python Backend (`backend/`) & ML Pipeline (`ml/`)**: Standardised FastAPI + Pydantic v2 + Scikit-learn/Pandas/NumPy/Matplotlib project structure for local and Docker execution.
  - `backend/routes/`: `health.py`, `analyze.py`, `history.py`
  - `backend/services/`: `obfuscation.py`, `typosquat.py`, `whois_dns.py`, `cti.py`, `risk.py`, `store.py`
  - `backend/utils/url_utils.py`, `backend/schemas.py`, `backend/config.py`, `backend/main.py`
  - `ml/features.py` (29 lexical URL features), `ml/predict.py` (real artifact loader + safelist override)

---

## Setup Instructions

### 1. Environment Configuration
```bash
cp .env.example .env
```

Environment variables (all optional for basic scanning):

| Variable | Description |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | Optional free VirusTotal v3 API key for CTI enrichment |
| `URLHAUS_AUTH_KEY` | Optional abuse.ch URLHaus `Auth-Key` for URL reputation lookup |
| `PORT` | Server port (default `3000` for Node.js server) |
| `CORS_ORIGINS` | Comma-separated allowed origins for FastAPI backend |
| `VITE_API_BASE_URL` | Frontend API base URL (default `/api`) |
| `MODEL_PATH` | Path to trained ML model artifact (default `ml/artifacts/model.pkl`) |
| `LABEL_ENCODER_PATH` | Path to fitted label encoder (default `ml/artifacts/label_encoder.pkl`) |

Never commit `.env`, datasets (`*.csv`), or trained model artifacts (`*.pkl`, `*.joblib`).

### 2. Run Frontend + Live Node.js Server
```bash
npm install
npm run dev
```
Open `http://localhost:3000`.

Production build:
```bash
npm run build
npm start
```

### 3. Run Python FastAPI Backend (Local / Docker)
```bash
python -m pip install -r backend/requirements.txt
uvicorn backend.main:app --reload --port 8000
```
Verify:
```bash
curl http://127.0.0.1:8000/health
```

> **Note:** Until a real dataset is supplied and `ml/artifacts/model.pkl` + `ml/artifacts/label_encoder.pkl` are generated locally, the Python FastAPI backend truthfully reports `ml_ready: false` and `label: "unknown"` rather than fabricating predictions. The Node.js preview server reports `mode: "heuristic"`.

### 4. Docker Compose (Local Full Stack)
```bash
docker compose up --build
```

---

## API Endpoints

| Method | Node Path | FastAPI Path | Description |
| --- | --- | --- | --- |
| `GET` | `/api/health` | `/health` | Service status, ML readiness, CTI key status |
| `POST` | `/api/analyze` | `/analyze` | Full URL analysis (obfuscation, typosquat, DNS/WHOIS, CTI, risk score) |
| `GET` | `/api/history` | `/history` | Last 500 scan records |
| `GET` | `/api/stats` | `/stats` | Aggregate counts and risk bucket distribution |

---

## License

MIT
