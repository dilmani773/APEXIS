# APEXIS · API Threat Intelligence Engine

> ML-powered anomaly detection for API gateway infrastructure — detects threats, scores risk, and generates AI forensic incident reports.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat&logo=python&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-2.0+-EE4C2C?style=flat&logo=pytorch&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688?style=flat&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18+-61DAFB?style=flat&logo=react&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

---

## What is APEXIS?

APEXIS is a full-stack API security intelligence platform that ingests raw API gateway logs, scores each request with an ensemble ML model, and surfaces anomalous traffic in a real-time dashboard with AI-generated forensic reports.

It detects **6 attack types** out of the box:

| Attack Type | Behavioral Signature |
|---|---|
| **Credential Stuffing** | Burst of POST /auth/login from rotating IPs, 60%+ 401 rate |
| **Bot Scraping** | Sequential catalogue hits, inhuman timing consistency |
| **Rate Limit Abuse** | 429 cascade + IP rotation every 40–80 requests |
| **Token Abuse** | Valid user ID from foreign/unresolved geo, sensitive endpoints |
| **Endpoint Scanning** | Systematic 404 bursts, probing /.env /admin /graphql |
| **Data Exfiltration** | /export /all endpoints, 400KB+ payloads, slow latency |

---

## Architecture

```
API Logs → Feature Engineering (62 features)
                ↓
    ┌───────────────────────┐
    │  Isolation Forest     │ ← unsupervised, point anomalies
    │  Autoencoder (PyTorch)│ ← reconstruction error, behavioral patterns
    │  Ensemble (0.45+0.55) │ ← combined 0–100 threat score
    └───────────┬───────────┘
                ↓
    FastAPI Backend (:8000)
     ├── POST /ingest       ← score log batches
     ├── GET  /alerts       ← paginated threat feed
     ├── GET  /stats        ← dashboard aggregates
     ├── POST /incidents/{id}/report  ← AI forensic report
     └── WS   /stream       ← live alert push
                ↓
    React Dashboard (:3000)
     ├── Real-time threat feed with score bars
     ├── Incident detail panel with 3 arc gauges
     ├── AI forensic reports (RAG + Llama 3.3 70B via Groq)
     └── Charts: by level, top IPs, top endpoints
```

---

## Model Performance

Trained on **501,071 synthetic API log records** spanning a full year (2024).

| Model | ROC-AUC | Avg Precision | Best F1 |
|---|---|---|---|
| Isolation Forest | 0.9813 | 0.8844 | 0.8026 |
| Autoencoder | 0.9941 | 0.9425 | 0.8707 |
| **Ensemble** | **0.9888** | **0.9302** | **0.8571** |

```
Ensemble Classification Report (threshold=0.214):

              precision    recall  f1-score   support
      normal       0.98      0.99      0.99    460,000
      attack       0.90      0.82      0.86     41,071
    accuracy                           0.98    501,071
```

See [docs/MODEL_CARD.md](docs/MODEL_CARD.md) for full details.

---

## Project Structure

```
apexis/
├── forge/              # Phase 1 — synthetic log generation
│   ├── config.yaml     # tunable: records, attack ratio, date range
│   ├── log_generator.py
│   ├── attack_simulator.py
│   └── user_behavior.py
├── brain/              # Phase 2 — ML core
│   ├── features/
│   │   └── extractor.py      # 62-feature engineering pipeline
│   └── models/
│       ├── isolation_forest.py
│       ├── autoencoder.py
│       └── ensemble.py
├── backend/            # Phase 3 — FastAPI
│   ├── main.py
│   ├── core/
│   │   ├── database.py       # SQLite async
│   │   └── model_loader.py   # singleton model loading
│   ├── models/schemas.py
│   └── routers/
│       ├── ingest.py
│       ├── alerts.py
│       ├── stats.py
│       └── incidents.py
├── oracle/             # Phase 5 — RAG + LLM
│   ├── retriever.py          # TF-IDF OWASP knowledge retriever
│   ├── reporter.py           # Groq Llama 3.3 70B report generator
│   ├── prompt_templates.py
│   └── knowledge_base/
│       └── owasp_api_top10.md
├── dashboard/          # Phase 4 — React
│   └── src/
│       ├── components/
│       │   ├── ThreatFeed.jsx
│       │   ├── IncidentPanel.jsx
│       │   ├── Charts.jsx
│       │   ├── StatCards.jsx
│       │   └── IngestDemo.jsx
│       ├── hooks/useAlerts.js  # WebSocket live stream
│       └── api/client.js
├── docs/
│   ├── MODEL_CARD.md
│   └── architecture.md
├── run_forge.py        # generate dataset
├── brain/train.py      # train models
├── requirements.txt
└── .env.example
```

---

## Quick Start

### 1. Clone and install

```bash
git clone https://github.com/yourusername/apexis.git
cd apexis
pip install -r requirements.txt
```

### 2. Set up environment

```bash
cp .env.example .env
# Edit .env and add your Groq API key (free at console.groq.com)
```

### 3. Generate dataset

```bash
python run_forge.py           # 501K records (~24s)
python run_forge.py --quick   # 50K records for testing
```

### 4. Train models

```bash
python brain/train.py --epochs 30
# Expected: ROC-AUC ~0.988, F1 ~0.857
```

### 5. Start backend

```bash
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
# Swagger UI: http://localhost:8000/docs
```

### 6. Start dashboard

```bash
cd dashboard
npm install
npm start
# Opens: http://localhost:3000
```

### 7. Test it

Click **RUN DEMO** in the dashboard to ingest 10 sample attack records.
Click any alert → click **⚡ GENERATE AI FORENSIC REPORT** to see the Oracle in action.

---

## Feature Engineering

Raw API logs have 16 columns. APEXIS engineers **62 features** across 4 groups:

**A) Request-level (23)** — status code signals (is_401, is_404, is_429), endpoint sensitivity score, method risk, log-transformed latency and payload size, bot user agent detection, geo anomaly flag.

**B) IP rolling windows (18)** — per-IP request count, 401/403/404/429 rates, and mean latency over 60s / 5min / 1hr windows. Captures burst attack patterns.

**C) User rolling windows (14)** — per-user request count, error rate, sensitive endpoint hit rate, and unique IP count per user over 5min / 1hr. Unique IP count is the key token abuse signal.

**D) Temporal (7)** — hour, day-of-week, is_weekend, is_night, is_business_hours, and circular sin/cos hour encoding.

---

## AI Forensic Reports (Oracle)

The Oracle module uses **RAG (Retrieval Augmented Generation)**:

1. Builds a TF-IDF index over 17 OWASP API Security Top 10 knowledge chunks
2. Retrieves the 3 most relevant chunks for each alert
3. Constructs a structured prompt (alert data + retrieved context)
4. Calls **Groq API** (Llama 3.3 70B) for natural language report generation

Sample report:
> *"This CRITICAL alert exhibits strong credential stuffing indicators: a POST request to /auth/login from 45.33.32.156 returned HTTP 401 using python-requests/2.31.0, consistent with automated login tooling. The Isolation Forest score of 88/100 flags this as a sparse-region anomaly — the IP's pattern deviates significantly from normal authentication traffic. This aligns with OWASP API2 (Broken Authentication). Recommended action: immediately rate-limit POST /auth/login to 5 attempts per IP per minute and block the /24 subnet of 45.33.32.156."*

---

## Tech Stack

| Layer | Technology |
|---|---|
| Data Generation | Python, NumPy, Faker |
| Feature Engineering | Pandas, Scikit-learn |
| Anomaly Detection | Scikit-learn (Isolation Forest), PyTorch (Autoencoder) |
| Backend | FastAPI, SQLAlchemy, SQLite, Uvicorn |
| Frontend | React 18, Recharts, Axios |
| RAG | TF-IDF (Scikit-learn), OWASP knowledge base |
| LLM | Groq API — Llama 3.3 70B |
| Real-time | WebSocket (FastAPI + React) |

---

## License

MIT — see [LICENSE](LICENSE)