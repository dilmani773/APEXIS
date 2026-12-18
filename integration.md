# APEXIS Production Integration Guide

This document describes how to integrate APEXIS into an existing API gateway
infrastructure for real-time threat intelligence and automated response.

APEXIS is designed to sit alongside any API management platform — it is
gateway-agnostic at its core, requiring only a structured log stream as input.

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Log Ingestion Patterns](#log-ingestion-patterns)
3. [Log Format Transformation](#log-format-transformation)
4. [Automated Threat Response](#automated-threat-response)
5. [Identity System Integration](#identity-system-integration)
6. [Database Migration](#database-migration)
7. [Deployment on Kubernetes / Cloud](#deployment)
8. [Model Retraining on Real Data](#model-retraining)
9. [Integration Checklist](#integration-checklist)

---

## Architecture Overview

In production, APEXIS sits between your API gateway's log pipeline and your
security operations team. It consumes log events in real time, scores them,
and pushes actionable alerts back into your infrastructure.

```
                        ┌──────────────────────────────────────┐
                        │        Your API Gateway              │
                        │  (Kong / AWS API GW / WSO2 AM / etc) │
                        └──────────────┬───────────────────────┘
                                       │ structured logs
                                       ▼
                        ┌──────────────────────────┐
                        │     Message Queue         │
                        │  (Kafka / Kinesis / SQS)  │
                        └──────────────┬────────────┘
                                       │
                                       ▼
                     ┌─────────────────────────────────────┐
                     │            APEXIS Core              │
                     │                                     │
                     │  Log Consumer → Feature Engineering │
                     │  → Ensemble Model → Threat Score    │
                     │  → FastAPI Backend → React Dashboard│
                     │  → RAG + LLM Forensic Reports       │
                     └──────┬──────────────────┬───────────┘
                            │                  │
              ┌─────────────▼───┐    ┌─────────▼────────────┐
              │  Gateway Block   │    │  Identity Revocation │
              │  (deny policy)   │    │  (session/token)     │
              └──────────────────┘    └──────────────────────┘
```

**Key design principle:** APEXIS never sits in the request path. It processes
logs asynchronously — zero latency impact on API traffic.

---

## Log Ingestion Patterns

APEXIS exposes `POST /ingest` for log ingestion. In production you have
three options depending on your infrastructure:

### Option A — Kafka Consumer (Recommended)

Best for high-volume production environments (>100K requests/day).

**Install the Kafka client:**
```bash
pip install kafka-python
```

**Create `backend/consumers/kafka_consumer.py`:**
```python
import json
import uuid
import time
import requests
from kafka import KafkaConsumer

KAFKA_TOPIC   = "api-gateway-logs"        # your topic name
KAFKA_BROKERS = ["kafka-broker:9092"]
APEXIS_URL    = "http://localhost:8000/ingest"
BATCH_SIZE    = 100    # records per ingest call
FLUSH_INTERVAL = 5     # seconds between flushes

consumer = KafkaConsumer(
    KAFKA_TOPIC,
    bootstrap_servers=KAFKA_BROKERS,
    value_deserializer=lambda x: json.loads(x.decode("utf-8")),
    group_id="apexis-consumer",
    auto_offset_reset="latest",
    enable_auto_commit=True,
)

def run():
    batch     = []
    last_flush = time.time()

    for message in consumer:
        record = transform_log(message.value)   # see section below
        batch.append(record)

        now = time.time()
        should_flush = (
            len(batch) >= BATCH_SIZE or
            now - last_flush >= FLUSH_INTERVAL
        )

        if should_flush and batch:
            try:
                requests.post(APEXIS_URL, json={"records": batch}, timeout=10)
                print(f"[consumer] Flushed {len(batch)} records")
            except Exception as e:
                print(f"[consumer] Flush failed: {e}")
            batch.clear()
            last_flush = now

if __name__ == "__main__":
    print("[consumer] Starting APEXIS Kafka consumer...")
    run()
```

**Run the consumer:**
```bash
python -m backend.consumers.kafka_consumer
```

---

### Option B — Direct REST Ingestion

For lower-volume environments or when Kafka is not available.
Configure your gateway to POST logs directly to APEXIS:

```bash
# Example: send a batch of logs
curl -X POST http://localhost:8000/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "records": [
      {
        "request_id": "uuid-here",
        "timestamp": "2024-06-01T14:22:11",
        "user_id": "user_abc",
        "ip_address": "45.33.32.156",
        "method": "POST",
        "endpoint": "/auth/login",
        "status_code": 401,
        "latency_ms": 118,
        "payload_size_b": 180,
        "user_agent": "python-requests/2.31.0",
        "auth_method": "bearer",
        "country_code": "US",
        "session_id": "sess-xyz",
        "requests_in_session": 1
      }
    ]
  }'
```

---

### Option C — Log File Tail

For environments that write logs to disk (e.g. nginx access logs):

```python
# backend/consumers/file_tailer.py
import time
import json
import requests

LOG_FILE   = "/var/log/gateway/access.log"
APEXIS_URL = "http://localhost:8000/ingest"

def tail(filepath):
    with open(filepath) as f:
        f.seek(0, 2)   # seek to end
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(0.1)

batch = []
for line in tail(LOG_FILE):
    try:
        raw    = json.loads(line)
        record = transform_log(raw)
        batch.append(record)
        if len(batch) >= 50:
            requests.post(APEXIS_URL, json={"records": batch})
            batch.clear()
    except Exception:
        pass
```

---

## Log Format Transformation

Every API gateway uses slightly different log field names. APEXIS expects
a canonical schema — write a `transform_log()` function to map your
gateway's fields to APEXIS fields.

**APEXIS canonical schema:**

| Field | Type | Description |
|---|---|---|
| `request_id` | string | Unique request identifier (UUID) |
| `timestamp` | ISO-8601 string | Request timestamp |
| `user_id` | string | Authenticated user or app identifier |
| `ip_address` | string | Client IP address |
| `method` | string | HTTP method (GET, POST, etc.) |
| `endpoint` | string | Request path |
| `status_code` | int | HTTP response status code |
| `latency_ms` | int | Response latency in milliseconds |
| `payload_size_b` | int | Response payload size in bytes |
| `user_agent` | string | Client user agent string |
| `auth_method` | string | bearer / api_key / basic / none |
| `country_code` | string | ISO 3166-1 alpha-2 country code |
| `session_id` | string | Session or application identifier |
| `requests_in_session` | int | Request count within current session |

**Example transform functions for common gateways:**

```python
import uuid

# ── WSO2 API Manager ────────────────────────────────────────────────────────
def transform_wso2(log: dict) -> dict:
    return {
        "request_id":           str(uuid.uuid4()),
        "timestamp":            log.get("requestTimestamp", ""),
        "user_id":              log.get("username") or log.get("applicationName", "anon"),
        "ip_address":           log.get("clientIp", "0.0.0.0"),
        "method":               log.get("apiMethod", "GET"),
        "endpoint":             log.get("apiContext", "/"),
        "status_code":          int(log.get("responseCode", 200)),
        "latency_ms":           int(log.get("responseTime", 0)),
        "payload_size_b":       int(log.get("responseSize", 0)),
        "user_agent":           log.get("userAgent", ""),
        "auth_method":          log.get("securityScheme", "none").lower(),
        "country_code":         log.get("geoCountry", "XX"),
        "session_id":           log.get("applicationId", str(uuid.uuid4())),
        "requests_in_session":  1,
    }


# ── Kong Gateway ─────────────────────────────────────────────────────────────
def transform_kong(log: dict) -> dict:
    req     = log.get("request", {})
    resp    = log.get("response", {})
    service = log.get("service", {})
    return {
        "request_id":           log.get("request_id", str(uuid.uuid4())),
        "timestamp":            log.get("started_at", ""),
        "user_id":              log.get("consumer", {}).get("username", "anon"),
        "ip_address":           log.get("client_ip", "0.0.0.0"),
        "method":               req.get("method", "GET"),
        "endpoint":             req.get("uri", "/"),
        "status_code":          int(resp.get("status", 200)),
        "latency_ms":           int(log.get("latencies", {}).get("request", 0)),
        "payload_size_b":       int(resp.get("size", 0)),
        "user_agent":           req.get("headers", {}).get("user-agent", ""),
        "auth_method":          "bearer" if "authorization" in req.get("headers", {}) else "none",
        "country_code":         "XX",
        "session_id":           log.get("consumer", {}).get("id", str(uuid.uuid4())),
        "requests_in_session":  1,
    }


# ── AWS API Gateway (CloudWatch Logs) ────────────────────────────────────────
def transform_aws_apigw(log: dict) -> dict:
    return {
        "request_id":           log.get("requestId", str(uuid.uuid4())),
        "timestamp":            log.get("requestTime", ""),
        "user_id":              log.get("identity", {}).get("cognitoIdentityId") or "anon",
        "ip_address":           log.get("identity", {}).get("sourceIp", "0.0.0.0"),
        "method":               log.get("httpMethod", "GET"),
        "endpoint":             log.get("path", "/"),
        "status_code":          int(log.get("status", 200)),
        "latency_ms":           int(log.get("responseLatency", 0)),
        "payload_size_b":       int(log.get("responseLength", 0)),
        "user_agent":           log.get("identity", {}).get("userAgent", ""),
        "auth_method":          "bearer" if log.get("authorizer") else "none",
        "country_code":         "XX",
        "session_id":           log.get("identity", {}).get("cognitoIdentityPoolId", "unknown"),
        "requests_in_session":  1,
    }


# ── nginx access log (parsed JSON format) ────────────────────────────────────
def transform_nginx(log: dict) -> dict:
    return {
        "request_id":           str(uuid.uuid4()),
        "timestamp":            log.get("time_local", ""),
        "user_id":              log.get("remote_user", "anon"),
        "ip_address":           log.get("remote_addr", "0.0.0.0"),
        "method":               log.get("request", "GET /").split()[0],
        "endpoint":             log.get("request", "GET /").split()[1] if " " in log.get("request","") else "/",
        "status_code":          int(log.get("status", 200)),
        "latency_ms":           int(float(log.get("request_time", 0)) * 1000),
        "payload_size_b":       int(log.get("body_bytes_sent", 0)),
        "user_agent":           log.get("http_user_agent", ""),
        "auth_method":          "bearer" if log.get("http_authorization") else "none",
        "country_code":         "XX",
        "session_id":           log.get("request_id", str(uuid.uuid4())),
        "requests_in_session":  1,
    }
```

---

## Automated Threat Response

APEXIS can trigger automated blocking when it detects CRITICAL threats.

### Auto-block in API Gateway

Add a response webhook to the ingest pipeline. When APEXIS flags a
CRITICAL alert, it calls your gateway's deny/block API.

**Create `backend/services/gateway_blocker.py`:**
```python
import requests
import logging

logger = logging.getLogger("apexis.blocker")


class GatewayBlocker:
    """
    Sends auto-block requests to your API gateway's management API
    when APEXIS detects a CRITICAL threat.

    Configure the appropriate subclass for your gateway.
    """

    def block_ip(self, ip_address: str, reason: str) -> bool:
        raise NotImplementedError


class WSO2AMBlocker(GatewayBlocker):
    """Block IPs via WSO2 API Manager Deny Policy API."""

    def __init__(self, am_url: str, username: str, password: str):
        self.am_url   = am_url
        self.auth     = (username, password)

    def block_ip(self, ip_address: str, reason: str) -> bool:
        payload = {
            "condition": {"type": "IP", "ipAddress": ip_address},
            "description": f"APEXIS auto-block: {reason}",
        }
        r = requests.post(
            f"{self.am_url}/api/am/admin/v4/throttling/deny-policies",
            json=payload, auth=self.auth, verify=False, timeout=5,
        )
        success = r.status_code == 201
        logger.info(f"[blocker] WSO2 block {ip_address}: {'OK' if success else 'FAILED'}")
        return success


class KongBlocker(GatewayBlocker):
    """Block IPs via Kong Admin API (IP Restriction plugin)."""

    def __init__(self, kong_admin_url: str):
        self.url = kong_admin_url

    def block_ip(self, ip_address: str, reason: str) -> bool:
        r = requests.post(
            f"{self.url}/plugins",
            json={
                "name": "ip-restriction",
                "config": {"deny": [ip_address]},
            },
            timeout=5,
        )
        return r.status_code in (200, 201)


class NoOpBlocker(GatewayBlocker):
    """Default — logs only, no actual blocking. Safe for development."""

    def block_ip(self, ip_address: str, reason: str) -> bool:
        logger.warning(f"[blocker] Would block {ip_address}: {reason} (NoOp mode)")
        return True
```

**Wire it into `backend/routers/ingest.py`:**

In the ingest router, after scoring, add:
```python
from backend.services.gateway_blocker import NoOpBlocker

# Initialise once at startup — swap NoOpBlocker for your gateway's blocker
blocker = NoOpBlocker()

# Inside the ingest endpoint, after scoring:
for r in scored:
    if r["threat_level"] == "CRITICAL":
        blocker.block_ip(
            r["ip_address"],
            f"score={r['threat_score']:.2f} endpoint={r['endpoint']}"
        )
```

**Configure via environment variable:**
```bash
# .env
GATEWAY_TYPE=wso2          # wso2 | kong | noop
WSO2_AM_URL=https://wso2-am:9443
WSO2_USERNAME=admin
WSO2_PASSWORD=admin123
```

---

## Identity System Integration

For **token abuse** detections, APEXIS can trigger automatic session
revocation in your identity provider.

**Create `backend/services/identity_action.py`:**
```python
import requests
import logging

logger = logging.getLogger("apexis.identity")


class IdentityAction:
    """Revoke user sessions when token abuse is detected."""

    def revoke_sessions(self, user_id: str, reason: str) -> bool:
        raise NotImplementedError


class AsgardeoAction(IdentityAction):
    """
    Revoke sessions via Asgardeo SCIM2 API.
    Called when APEXIS detects token abuse for a valid user.
    """

    def __init__(self, org_name: str, client_id: str, client_secret: str):
        self.org_name      = org_name
        self.client_id     = client_id
        self.client_secret = client_secret
        self._token        = None

    def _get_token(self) -> str:
        """Get a management API token via client credentials."""
        r = requests.post(
            f"https://api.asgardeo.io/t/{self.org_name}/oauth2/token",
            data={
                "grant_type":    "client_credentials",
                "client_id":     self.client_id,
                "client_secret": self.client_secret,
                "scope":         "internal_user_mgt_delete",
            },
        )
        return r.json().get("access_token", "")

    def revoke_sessions(self, user_id: str, reason: str) -> bool:
        token = self._get_token()
        r = requests.delete(
            f"https://api.asgardeo.io/t/{self.org_name}/scim2/Sessions",
            headers={"Authorization": f"Bearer {token}"},
            params={"filter": f"userId eq {user_id}"},
            timeout=5,
        )
        success = r.status_code in (200, 204)
        logger.info(f"[identity] Revoke sessions for {user_id}: {'OK' if success else 'FAILED'}")
        return success


class Auth0Action(IdentityAction):
    """Revoke sessions via Auth0 Management API."""

    def __init__(self, domain: str, mgmt_token: str):
        self.domain     = domain
        self.mgmt_token = mgmt_token

    def revoke_sessions(self, user_id: str, reason: str) -> bool:
        r = requests.delete(
            f"https://{self.domain}/api/v2/users/{user_id}/sessions",
            headers={"Authorization": f"Bearer {self.mgmt_token}"},
            timeout=5,
        )
        return r.status_code in (200, 204)


class NoOpIdentityAction(IdentityAction):
    """Default — logs only. Safe for development."""

    def revoke_sessions(self, user_id: str, reason: str) -> bool:
        logger.warning(f"[identity] Would revoke sessions for {user_id} (NoOp mode)")
        return True
```

**Add to ingest router — triggered specifically on token abuse pattern:**
```python
from backend.services.identity_action import NoOpIdentityAction

identity = NoOpIdentityAction()

# In the ingest loop:
for r in scored:
    # Token abuse: valid user from unknown geo hitting sensitive endpoints
    if (r["threat_level"] in ("HIGH", "CRITICAL")
        and r.get("country_code") == "XX"
        and any(s in r.get("endpoint","") for s in ["/admin","/export","/tokens"])):
        identity.revoke_sessions(
            r["user_id"],
            f"APEXIS token abuse detection score={r['threat_score']:.2f}"
        )
```

---

## Database Migration

APEXIS ships with SQLite for zero-config local development. For production,
migrate to PostgreSQL.

**Install PostgreSQL async driver:**
```bash
pip install asyncpg
```

**Update `backend/core/database.py` — change one line:**
```python
# Development (SQLite)
DATABASE_URL = "sqlite+aiosqlite:///data/apexis.db"

# Production (PostgreSQL) — set via environment variable
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://apexis:password@localhost:5432/apexis"
)
```

**Add to `.env`:**
```bash
DATABASE_URL=postgresql+asyncpg://apexis:password@db-host:5432/apexis
```

Everything else stays identical — SQLAlchemy abstracts the driver.

**Recommended indexes for production query performance:**
```sql
CREATE INDEX idx_alerts_threat_score  ON alerts(threat_score DESC);
CREATE INDEX idx_alerts_ip_address    ON alerts(ip_address);
CREATE INDEX idx_alerts_threat_level  ON alerts(threat_level);
CREATE INDEX idx_alerts_created_at    ON alerts(created_at DESC);
```

---

## Deployment

### Docker Compose (single server)

```bash
# Copy environment file
cp .env.example .env
# Edit .env with your API keys and config

# Build and start everything
docker-compose up -d

# Check logs
docker-compose logs -f backend
```

### Kubernetes

**`k8s/deployment.yaml`:**
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: apexis-backend
spec:
  replicas: 2
  selector:
    matchLabels:
      app: apexis-backend
  template:
    metadata:
      labels:
        app: apexis-backend
    spec:
      containers:
      - name: backend
        image: your-registry/apexis-backend:latest
        ports:
        - containerPort: 8000
        env:
        - name: GROQ_API_KEY
          valueFrom:
            secretKeyRef:
              name: apexis-secrets
              key: groq-api-key
        - name: DATABASE_URL
          valueFrom:
            secretKeyRef:
              name: apexis-secrets
              key: database-url
        resources:
          requests:
            memory: "512Mi"
            cpu: "500m"
          limits:
            memory: "2Gi"
            cpu: "2000m"
```

### Choreo (WSO2 Cloud Platform)

APEXIS components map directly to Choreo component types:

| APEXIS Component | Choreo Type |
|---|---|
| FastAPI backend | Service |
| React dashboard | Web Application |
| Kafka consumer | Worker |
| PostgreSQL | Managed Database |

Push to GitHub → connect repo to Choreo → select component type →
Choreo handles CI/CD, scaling, and secret management automatically.

---

## Model Retraining

The shipped model is trained on synthetic data. For best performance,
retrain on your actual production logs after 2–4 weeks of data collection.

**Step 1 — Collect labelled logs**

Run APEXIS in detection-only mode for 2–4 weeks. Have your security team
review HIGH/CRITICAL alerts and mark confirmed attacks vs false positives.
Export confirmed labels from the dashboard.

**Step 2 — Prepare training data**

```bash
# Export alerts DB to CSV
python -c "
import pandas as pd
import sqlite3
conn = sqlite3.connect('data/apexis.db')
df = pd.read_sql('SELECT * FROM alerts', conn)
df.to_csv('data/raw/production_alerts.csv', index=False)
print(f'Exported {len(df)} records')
"
```

**Step 3 — Retrain**

```bash
# Retrain on production data
python brain/train.py \
  --data data/raw/production_logs.csv \
  --epochs 30 \
  --out brain/saved_models_v2
```

**Step 4 — A/B evaluate before deploying**

```python
# Compare old vs new model
from brain.models.ensemble import ApexisEnsemble

old_model = ApexisEnsemble.load("brain/saved_models")
new_model = ApexisEnsemble.load("brain/saved_models_v2")

old_results = old_model.evaluate(test_df)
new_results = new_model.evaluate(test_df)

print(f"Old ROC-AUC: {old_results['Ensemble']['roc_auc']}")
print(f"New ROC-AUC: {new_results['Ensemble']['roc_auc']}")
```

**Recommended retraining schedule:**
- Initial deployment: synthetic model
- After 2 weeks: retrain on real logs (first iteration)
- Ongoing: monthly retraining or when ROC-AUC drops below 0.95

---

## Integration Checklist

Use this checklist when integrating APEXIS into a new environment:

**Infrastructure**
- [ ] Kafka / message queue configured and accessible
- [ ] `transform_log()` written for your gateway's log format
- [ ] Kafka consumer deployed and consuming from correct topic
- [ ] PostgreSQL provisioned and `DATABASE_URL` set in `.env`
- [ ] APEXIS backend reachable from consumer and dashboard

**Automated Response**
- [ ] `GatewayBlocker` subclass configured for your gateway
- [ ] `IdentityAction` subclass configured for your identity provider
- [ ] Blocker tested in NoOp mode before enabling live blocking
- [ ] Alert thresholds reviewed (default CRITICAL = score ≥ 0.80)

**Model**
- [ ] Model trained and `brain/saved_models/` populated
- [ ] Eval results reviewed — ROC-AUC ≥ 0.95 before production
- [ ] Retraining schedule planned (recommended: monthly)
- [ ] False positive rate acceptable for your traffic volume

**Dashboard**
- [ ] React dashboard accessible to SOC team
- [ ] `GROQ_API_KEY` set for LLM forensic reports
- [ ] Alert notification channel configured (email / Slack)

**Security**
- [ ] `.env` not committed to version control
- [ ] APEXIS backend not exposed to public internet
- [ ] Dashboard behind authentication (reverse proxy + SSO)
- [ ] TLS configured on all internal service communication

---

## Performance Benchmarks

Reference benchmarks on a 4-core CPU server (no GPU):

| Workload | Throughput | Latency (p99) |
|---|---|---|
| Single record ingest | — | < 50ms |
| Batch ingest (100 records) | — | < 800ms |
| Feature engineering (501K records) | — | ~4.7 min |
| Model training (501K, 30 epochs) | — | ~2.4 min |
| LLM report generation (Groq) | — | ~3s |

For sustained production loads above 1,000 requests/second, deploy
multiple backend instances behind a load balancer and use Redis to
cache rolling window aggregates.

---

## Contributing

Contributions welcome. Please open an issue before submitting a pull request
for significant changes.

Areas where contributions are especially valuable:
- Additional gateway transform functions (`transform_log()` for new gateways)
- New attack pattern simulators in `forge/attack_simulator.py`
- Improved token abuse detection (user IP history, time-of-day baseline)
- Concept drift monitoring and automated retraining triggers

---

*See also: [README.md](README.md) · [MODEL_CARD.md](docs/MODEL_CARD.md)*