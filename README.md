# SentinelGuard

**Open-source Endpoint Detection & Response (EDR) platform for explainable file-behaviour monitoring and automated response.**

SentinelGuard turns a real filesystem event into a security workflow: **detect → analyse → score → respond → record → synchronise → investigate**.

> **Demo:** https://sentinelguard-v4ls.onrender.com  
> **API / Swagger:** https://sentinelguard-6jvf.onrender.com/docs  
> **Repository:** https://github.com/thephilomathSonal/SentinelGuard

---

## Why SentinelGuard?

Endpoint security tools often surface an alert without making the reasoning behind it easy to understand. SentinelGuard is designed as an explainable security prototype: when a file appears in the monitored folder, the system extracts metadata, calculates a SHA-256 fingerprint, evaluates suspicious indicators, assigns a risk level, records the incident lifecycle, and can automatically quarantine high-risk files.

The project is intentionally modular so the endpoint monitoring layer can be extended into a broader multi-endpoint security platform.

---

## Core Workflow

```text
File created in monitored folder
            ↓
     Watchdog event detection
            ↓
 Metadata + SHA-256 extraction
            ↓
     Trusted-file check
            ↓
   Heuristic threat scoring
            ↓
   Risk classification
            ↓
 ┌──────────┼───────────┐
 ↓          ↓           ↓
HIGH      MEDIUM       LOW
 ↓          ↓           ↓
QUARANTINE MONITOR     ALLOW
            ↓
     Incident timeline
            ↓
 Local persistence + statistics
            ↓
     Cloud incident sync
            ↓
     FastAPI backend
            ↓
   Public security dashboard
```

---

## Key Features

### Real-time filesystem monitoring
Uses **Watchdog** to observe the monitored folder and react to newly created files.

### Explainable threat scoring
Suspicious indicators contribute explicit points to the score instead of producing a black-box result.

Example test case:

```text
Executable File             +80
Double Extension Detected   +15
Empty File                   +5
──────────────────────────────
Threat Score                100/100
Risk Level                    HIGH
Action                   QUARANTINE
```

### SHA-256 fingerprinting
Each detected file is hashed and its fingerprint is stored with the incident record.

### Trusted-file handling
Trusted SHA-256 values can be allowlisted so known files can be classified as trusted rather than treated as threats.

### Automated quarantine
High-risk files can be moved into the quarantine area and the lifecycle is recorded through timeline events.

### Incident history & timelines
Every incident can include:

- Incident ID
- Timestamp
- File name and path
- Extension and size
- SHA-256
- Threat score
- Risk level
- Detection reasons
- Action/status
- Lifecycle timeline

### Security statistics
SentinelGuard tracks counters such as:

- Files scanned
- Threats detected
- Files quarantined
- Allowed files
- High / medium / low risk

### Cloud-connected incident ingestion
The endpoint component can send newly created incident records to the deployed FastAPI service through:

```text
POST /api/incidents
```

The deployed dashboard can then surface the newly ingested incident for investigation.

### Threat intelligence pipeline
The project includes a separate intelligence layer for ingesting, storing and searching external security information.

---

## Working Demo

A harmless test file was used to demonstrate the full flow:

```text
FINAL_CLOUD_PROOF_REAL.pdf.exe
```

SentinelGuard produced:

```text
Threat Score : 100/100
Risk Level   : HIGH
Action       : QUARANTINE

Detection Evidence:
- Executable File (+80)
- Double Extension Detected (+15)
- Empty File (+5)

Cloud Sync   : HTTP 200
```

The new incident then appeared on the public SentinelGuard dashboard.

### Public demo

**https://sentinelguard-v4ls.onrender.com**

### Live API documentation

**https://sentinelguard-6jvf.onrender.com/docs**

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Backend | Python, FastAPI |
| File monitoring | Watchdog |
| Detection | Heuristic / rule-based threat scoring |
| Fingerprinting | SHA-256 |
| Response | Automated quarantine, incident lifecycle tracking |
| Frontend | HTML, CSS, JavaScript |
| API | REST, FastAPI Swagger / OpenAPI |
| Version control | Git, GitHub |
| Deployment | Render |
| AI-assisted development | Google Antigravity, exploration of Lovable |
| External intelligence exploration | Bright Data Scraper Studio |

---

## API Endpoints

The deployed FastAPI service currently exposes endpoints including:

```text
GET  /health
GET  /statistics
GET  /
GET  /history
GET  /history/{incident_id}
POST /history/{incident_id}/restore-request
POST /trusted
GET  /trusted
GET  /activity
POST /api/incidents
POST /api/intelligence/ingest
GET  /api/intelligence/stored
GET  /api/intelligence/search
GET  /api/intelligence/news
```

Full request/response schemas are available in Swagger:

**https://sentinelguard-6jvf.onrender.com/docs**

---

## Project Structure

```text
SentinelGuard/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── intelligence/
│   │   ├── logging_engine/
│   │   ├── models/
│   │   ├── monitoring/
│   │   ├── reports/
│   │   ├── security/
│   │   ├── threat_engine/
│   │   └── main.py
│   ├── requirements.txt
│   └── quarantine/
├── frontend/
│   ├── index.html
│   ├── script.js
│   └── style.css
├── data/
├── logs/
├── docs/
├── README.md
└── LICENSE
```

---

## Running Locally

### 1. Clone the repository

```bash
git clone https://github.com/thephilomathSonal/SentinelGuard.git
cd SentinelGuard
```

### 2. Create and activate a virtual environment

Windows PowerShell:

```powershell
python -m venv backend/.venv
backend/.venv/Scripts/Activate.ps1
```

### 3. Install backend dependencies

```powershell
pip install -r backend/requirements.txt
```

### 4. Start the FastAPI backend

```powershell
cd backend
python -m uvicorn app.main:app --reload --port 8000
```

API docs:

```text
http://127.0.0.1:8000/docs
```

### 5. Start the endpoint watcher

In another terminal:

```powershell
cd C:\path\to\SentinelGuard\backend
python -m app.monitoring.watcher
```

### 6. Serve the frontend

From the `frontend` directory:

```powershell
python -m http.server 5500
```

Open:

```text
http://127.0.0.1:5500
```

---

## Deployment

SentinelGuard is deployed using **Render** as two public services:

- **Frontend:** static site
- **Backend:** FastAPI web service

The endpoint monitoring component runs on the protected endpoint and sends incident data to the deployed API through the cloud ingestion endpoint.

### Current demo architecture

```text
Protected Endpoint
      ↓
SentinelGuard Watcher
      ↓
Detection / Scoring / Quarantine
      ↓
POST /api/incidents
      ↓
Render FastAPI
      ↓
SentinelGuard Dashboard
```

### Production scalability note

The current prototype uses JSON-backed runtime storage for some incident/statistics data. For a production multi-endpoint deployment, the next architectural step is a persistent database such as PostgreSQL and centralized event storage so cloud history survives service restarts/redeployments and can scale across many endpoints.

---

## AI-Assisted Development & Architecture Evidence

Google **Antigravity** was used during architecture analysis and iterative development to map SentinelGuard's backend responsibilities and endpoint event lifecycle.

**Conversation:** SentinelGuard Architecture Analysis Report  
**Conversation ID:** `3f015e54-8179-4d45-b5f1-2b70d4bf3a86`

The architecture analysis covered the flow from file creation and Watchdog detection through hashing, trusted-file checks, threat scoring, incident creation, quarantine/monitor/allow decisions, and statistics/logging.

---

## Bright Data Scraper Studio

Bright Data **Scraper Studio** was explored as part of the project's intelligence/data-ingestion direction. It provided a perspective on building more resilient collection pipelines for external information sources, complementing SentinelGuard's endpoint telemetry.

---

## Future Scope

SentinelGuard can be extended toward a broader security platform through:

- Multi-endpoint monitoring
- Centralized event correlation
- Persistent cloud-native storage
- Richer threat-intelligence enrichment
- Analyst-focused investigation workflows
- Policy-driven automated response
- SIEM / SOC integrations
- More advanced behavioural detection and anomaly analysis
- Scalable cloud infrastructure for larger deployments

The longer-term goal is not simply to generate more alerts, but to help security teams **understand, prioritize and respond to the events that matter**.

---

## Security & Testing Note

The demonstration files used during development are **harmless test files** designed to trigger SentinelGuard's detection rules (for example, executable-looking names and double extensions). SentinelGuard's scoring engine is a heuristic/rule-based prototype and should not be represented as a substitute for a full enterprise malware-analysis or antivirus engine.

---

## License

MIT License. See [`LICENSE`](LICENSE).

---

## Links

- **Live Demo:** https://sentinelguard-v4ls.onrender.com
- **API / Swagger:** https://sentinelguard-6jvf.onrender.com/docs
- **GitHub:** https://github.com/thephilomathSonal/SentinelGuard
