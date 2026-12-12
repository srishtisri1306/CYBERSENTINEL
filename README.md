# CyberSentry AI
**Intelligence. Investigation. Protection.**

CyberSentry AI is a full-stack AI-powered Cyber Threat Intelligence & Vulnerability Investigation platform built with **FastAPI**, **React + Vite + Tailwind CSS**, **SQLite**, and the **TinyFish Web Agent API**.

## Key Features
- **Overview Dashboard**: Live KPI metrics, threat severity distribution, activity timeline, recent intelligence feed, and investigation history computed from SQLite.
- **Live Threat Intelligence**: Multi-source collection using TinyFish Web Agent across NIST NVD, CISA KEV, MITRE ATT&CK, AlienVault OTX, URLhaus, Microsoft Security Blog, The Hacker News, and Google Cloud Threat Intelligence.
- **CVE Investigation**: Automated lookup across NIST NVD, CISA KEV, and FIRST EPSS with explainable 0–100 risk scoring.
- **Domain, URL & IP Investigation**: Safe indicator investigation via AlienVault OTX and URLhaus (never executes or directly visits suspicious target URLs) with distinct classification (`Confirmed Malicious`, `Suspicious`, `Clean`, `Unknown`).
- **Threat Correlation Engine**: Evidence-backed entity correlation graph linking CVEs, indicators, technologies, malware families, and MITRE ATT&CK techniques.
- **11-Section Intelligence Reports & PDF Export**: Deterministic Python synthesis (plus optional Gemini API enhancement) with downloadable ReportLab PDF reports.

## Setup (Windows PowerShell)

1. Configure environment variables in `.env` (in the project root):
```env
TINYFISH_API_KEY=your_tinyfish_api_key_here
GEMINI_API_KEY=
```

2. Backend setup:
```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\pip install -r backend\requirements.txt
```

3. Frontend setup:
```powershell
cd frontend
npm install
cd ..
```

## Running Locally

Start Backend (Terminal 1):
```powershell
.\backend\.venv\Scripts\uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

Start Frontend (Terminal 2):
```powershell
cd frontend
npm run dev
```

Open `http://127.0.0.1:5173` in your browser.
