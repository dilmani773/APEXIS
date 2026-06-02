# APEXIS Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         APEXIS SYSTEM                               │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────────┐    ┌──────────────────────────────────────────┐  │
│  │  Phase 1     │    │  Phase 2 — Threat Brain                  │  │
│  │  Data Forge  │    │                                          │  │
│  │              │    │  ┌─────────────┐  ┌──────────────────┐  │  │
│  │  501K logs   │───▶│  │  Feature    │  │  Isolation       │  │  │
│  │  6 attack    │    │  │  Engineer   │─▶│  Forest          │  │  │
│  │  types       │    │  │  62 features│  │  ROC 0.9813      │  │  │
│  │  8% attack   │    │  └─────────────┘  └────────┬─────────┘  │  │
│  │  ratio       │    │                            │             │  │
│  └──────────────┘    │                   ┌────────▼─────────┐  │  │
│                      │                   │  Autoencoder     │  │  │
│                      │                   │  62→16→62        │  │  │
│                      │                   │  ROC 0.9941      │  │  │
│                      │                   └────────┬─────────┘  │  │
│                      │                            │             │  │
│                      │                   ┌────────▼─────────┐  │  │
│                      │                   │  Ensemble        │  │  │
│                      │                   │  0.45×IF+0.55×AE │  │  │
│                      │                   │  ROC 0.9888      │  │  │
│                      └───────────────────┴────────┬─────────┘  │  │
│                                                    │             │  │
│  ┌─────────────────────────────────────────────────▼──────────┐ │  │
│  │  Phase 3 — FastAPI Backend (:8000)                         │ │  │
│  │                                                            │ │  │
│  │  POST /ingest  →  score_records()  →  SQLite DB           │ │  │
│  │  GET  /alerts  →  paginated alerts                        │ │  │
│  │  GET  /stats   →  dashboard aggregates                    │ │  │
│  │  POST /incidents/{id}/report  →  Oracle                   │ │  │
│  │  WS   /stream  →  live alert push                         │ │  │
│  └──────────────────┬──────────────────────────┬────────────┘ │  │
│                     │                          │               │  │
│  ┌──────────────────▼──────┐    ┌──────────────▼────────────┐ │  │
│  │  Phase 4 — React        │    │  Phase 5 — Oracle         │ │  │
│  │  Dashboard (:3000)      │    │                           │ │  │
│  │                         │    │  TF-IDF Retriever         │ │  │
│  │  StatCards              │    │  OWASP Knowledge Base     │ │  │
│  │  ThreatFeed             │    │  17 chunks                │ │  │
│  │  IncidentPanel          │    │         │                 │ │  │
│  │  Charts                 │    │  Groq API                 │ │  │
│  │  IngestDemo             │    │  Llama 3.3 70B            │ │  │
│  │  WebSocket live stream  │    │  Forensic Reports         │ │  │
│  └─────────────────────────┘    └───────────────────────────┘ │  │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```