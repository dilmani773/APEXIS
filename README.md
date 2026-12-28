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
API Logs → Feature Engineering (68 features)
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
     ├── AI forensic reports (RAG + gpt-oss-120b via Groq)
     └── Charts: by level, top IPs, top endpoints
```

---

## Model Performance

### Evaluation setup

- **Data:** 501,071 synthetic API log records spanning a full year (2024), 6 attack types.
- **Split:** chronological. The last 20% of records (100,215 rows) form an untouched test set.
- **Weight selection:** 4-fold expanding-window (blocked) temporal cross validation inside the train/validation period only. Selected weights: `w_IF = 0.10`, `w_AE = 0.90` (mean CV F1 = 0.871).
- **Baseline:** a rule-based detector of the kind common in API gateways (401 rate > 50% with 10+ requests in 60s, or 429 rate > 50%).

### Results on the held-out synthetic test set (n = 100,215)

| Model | ROC-AUC | Avg Precision | Best F1 |
|---|---|---|---|
| Rule-based baseline | - | - | 0.516 |
| Isolation Forest | 0.9939 | 0.9435 | 0.8796 |
| Autoencoder | 0.9895 | 0.7891 | 0.8283 |
| **Ensemble** | **0.9948** | **0.9470** | **0.8898** |

Source: `brain/saved_models/eval_results_recalibrated.json`. Best F1 is reported at the threshold that maximises F1 on the evaluated data, so it is slightly optimistic. ROC-AUC and average precision are threshold free.

---

## Real-World Evaluation

High scores on synthetic data do not prove a detector works on real traffic. To test this, I built a small real-traffic testbed (`testbed/`):

- A FastAPI test application with realistic endpoints (login, product listing, user export, admin), logging in the same format as the synthetic data.
- **Normal traffic:** Locust, about 20 concurrent simulated users for about 30 minutes.
- **Real attacks** with real tools and scripts: credential stuffing, endpoint scanning (ffuf), rate-limit bursts, data exfiltration, token abuse with spoofed IPs, and bot scraping.
- Each attack script tags its own requests, so labels are reliable.
- **Result:** 10,541 labelled requests, 458 of them attacks (4.3%), across all six attack types.

### Results on real testbed data (n = 10,541)

| Metric | Per-batch scaling | Fixed calibration (correct) |
|---|---|---|
| ROC-AUC | 0.657 | **0.212** |
| Avg Precision | 0.104 | 0.026 |
| F1 | 0.246 | 0.087 |

### Findings

1. **A large synthetic-to-real gap.** The same models that reach ROC-AUC 0.995 on synthetic data fall to 0.212 on real traffic. Models trained only on this synthetic data should not be trusted on real traffic without adaptation.
2. **It is not a labelling or sign error.** Mean scores for every real attack type are above 0.94, in the expected direction. The low ROC-AUC comes from **score saturation**: real reconstruction errors and isolation path lengths fall outside the training-derived calibration bounds, so attacks and normal requests are clipped to nearly the same score.
3. **Per-batch score scaling can hide generalisation failure.** Rescaling scores using only the current batch re-fits the range to unfamiliar data and made the model look better (0.657) than it really is (0.212). Fixed calibration from the training distribution reveals the true gap. This is a pitfall worth checking in any anomaly detection evaluation.

### Limitations

- The real dataset is small (as few as 4 attack rows for some types), collected in one run, with no confidence intervals.
- The testbed is a simplified application, not production infrastructure.
- No adversarial robustness testing yet.
- Token abuse is the weakest attack type even on synthetic data.

**Next steps:** train on mixed real and synthetic data, domain adaptation, repeated real-world runs with bootstrapped confidence intervals, and adversarial testing.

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
│   │   └── extractor.py      # 68-feature engineering pipeline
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
│   ├── reporter.py           # Groq gpt-oss-120b report generator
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
# Chronological split + temporal CV. Expected on synthetic test: ROC-AUC ~0.997, F1 ~0.90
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

Raw API logs have 16 columns. APEXIS engineers **68 features** across 6 groups:

**A) Request-level (23)** — status code signals (is_401, is_404, is_429), endpoint sensitivity score, method risk, log-transformed latency and payload size, bot user agent detection, geo anomaly flag.

**B) IP rolling windows (18)** — per-IP request count, 401/403/404/429 rates, and mean latency over 60s / 5min / 1hr windows. Captures burst attack patterns.

**C) User rolling windows (14)** — per-user request count, 401/403/404/429 rates and mean latency over 5min / 1hr, plus unique IP count per user.

**D) Identity (3)** — IP new for the user, IP not the user's usual one, country not the user's usual one (impossible travel). Only sessions with a request that did not fail (status < 400) count as the user's history, so an attacker's failed logins cannot make their IP or country "usual". Key token-abuse signals.

**E) Timing (3)** — per-IP coefficient of variation of the gaps between requests and of latency, and share of 2xx responses, over 5 min. Bot-regularity signals.

**F) Temporal (7)** — hour, day-of-week, is_weekend, is_night, is_business_hours, and circular sin/cos hour encoding.

---

## AI Forensic Reports (Oracle)

The Oracle module uses **RAG (Retrieval Augmented Generation)**:

1. Builds a TF-IDF index over 17 OWASP API Security Top 10 knowledge chunks
2. Retrieves the 3 most relevant chunks for each alert
3. Constructs a structured prompt (alert data + retrieved context)
4. Calls **Groq API** (gpt-oss-120b) for natural language report generation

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
| LLM | Groq API — openai/gpt-oss-120b |
| Real-time | WebSocket (FastAPI + React) |

---

## License

MIT — see [LICENSE](LICENSE)