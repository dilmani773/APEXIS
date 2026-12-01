# Deploying APEXIS on Hugging Face Spaces

Hugging Face Spaces supports Docker-based deployments with a free tier.
This guide deploys the APEXIS backend + a pre-loaded demo dashboard as
a single Space.

---

## What gets deployed

Because Spaces runs a single container on free tier, we deploy:
- FastAPI backend on port 7860 (HF Spaces default)
- React dashboard served as static files via FastAPI
- Pre-loaded SQLite DB with demo attack records
- Models baked into the container (no training at runtime)

The result is a fully live demo URL anyone can visit.

---

## Step 1 — Train models locally first

```bash
python run_forge.py
python brain/train.py --epochs 30
```

Confirm `brain/saved_models/` contains:
```
isolation_forest.pkl
autoencoder.pkl
ensemble_meta.json
eval_results.json
```

---

## Step 2 — Build the React dashboard for production

```bash
cd dashboard
npm install
npm run build
cd ..
```

This creates `dashboard/build/` — static files FastAPI will serve.

---

## Step 3 — Pre-load demo data into SQLite

Run this script once to populate the DB with demo alerts:

```bash
python scripts/preload_demo.py
```

Create `scripts/preload_demo.py`:

```python
"""Pre-loads demo attack records into the SQLite database for HF Spaces."""
import asyncio, sys, os
sys.path.insert(0, '.')
os.makedirs('data', exist_ok=True)

async def main():
    from backend.core.database import init_db
    from backend.core.model_loader import load_models, score_records
    from backend.core.database import AsyncSessionLocal, AlertModel
    from datetime import datetime
    import uuid

    await init_db()
    load_models()

    # Build demo records (same as IngestDemo.jsx)
    now = datetime.utcnow().isoformat()
    records = [
        {"request_id": str(uuid.uuid4()), "timestamp": now,
         "user_id": "anon_f3a2", "ip_address": "45.33.32.156",
         "method": "POST", "endpoint": "/auth/login",
         "status_code": 401, "latency_ms": 112, "payload_size_b": 178,
         "user_agent": "python-requests/2.31.0", "auth_method": "none",
         "country_code": "XX", "session_id": "demo-cs", "requests_in_session": 1},
        {"request_id": str(uuid.uuid4()), "timestamp": now,
         "user_id": "u_legit01", "ip_address": "54.204.34.10",
         "method": "GET", "endpoint": "/users/export",
         "status_code": 200, "latency_ms": 3840, "payload_size_b": 487200,
         "user_agent": "Mozilla/5.0 Chrome/120.0", "auth_method": "bearer",
         "country_code": "XX", "session_id": "demo-ex", "requests_in_session": 1},
        {"request_id": str(uuid.uuid4()), "timestamp": now,
         "user_id": "bot_sc1a", "ip_address": "103.21.44.55",
         "method": "GET", "endpoint": "/products",
         "status_code": 200, "latency_ms": 21, "payload_size_b": 1082,
         "user_agent": "Scrapy/2.11.0", "auth_method": "none",
         "country_code": "SG", "session_id": "demo-bs", "requests_in_session": 1},
        {"request_id": str(uuid.uuid4()), "timestamp": now,
         "user_id": "scan_h1i2", "ip_address": "185.220.101.1",
         "method": "GET", "endpoint": "/.env",
         "status_code": 404, "latency_ms": 12, "payload_size_b": 118,
         "user_agent": "Go-http-client/1.1", "auth_method": "none",
         "country_code": "XX", "session_id": "demo-sc", "requests_in_session": 1},
        {"request_id": str(uuid.uuid4()), "timestamp": now,
         "user_id": "u_norm_alice", "ip_address": "54.12.100.200",
         "method": "GET", "endpoint": "/products",
         "status_code": 200, "latency_ms": 138, "payload_size_b": 1240,
         "user_agent": "Mozilla/5.0 Safari/605.1.15", "auth_method": "bearer",
         "country_code": "US", "session_id": "demo-ok", "requests_in_session": 1},
    ]

    scored = score_records(records)
    async with AsyncSessionLocal() as session:
        for r in scored:
            if r["is_flagged"]:
                session.add(AlertModel(
                    request_id=r["request_id"], timestamp=r["timestamp"],
                    ip_address=r["ip_address"], user_id=r["user_id"],
                    endpoint=r["endpoint"], method=r["method"],
                    status_code=r["status_code"], threat_score=r["threat_score"],
                    threat_level=r["threat_level"], if_score=r["if_score"],
                    ae_score=r["ae_score"], country_code=r["country_code"],
                    user_agent=r["user_agent"],
                    created_at=datetime.utcnow().isoformat(),
                ))
        await session.commit()
    print(f"Pre-loaded {sum(1 for r in scored if r['is_flagged'])} demo alerts")

asyncio.run(main())
```

---

## Step 4 — Update backend to serve React static files

Add to `backend/main.py` (after the existing imports):

```python
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os

# Serve React dashboard as static files (production build)
DASHBOARD_BUILD = os.path.join(os.path.dirname(__file__), "..", "dashboard", "build")

if os.path.exists(DASHBOARD_BUILD):
    app.mount("/static", StaticFiles(directory=os.path.join(DASHBOARD_BUILD, "static")), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_dashboard():
        return FileResponse(os.path.join(DASHBOARD_BUILD, "index.html"))
```

Also update `dashboard/src/api/client.js` — change BASE URL to use
relative path so it works on any domain:

```javascript
// For HF Spaces deployment, API is on same domain
const BASE = process.env.REACT_APP_API_URL || '';
```

Rebuild the dashboard after this change:
```bash
cd dashboard && npm run build
```

---

## Step 5 — Create Dockerfile

Create `Dockerfile` in your project root:

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy all project files
COPY . .

# Pre-load demo data at build time
RUN python scripts/preload_demo.py

# HF Spaces requires port 7860
EXPOSE 7860

# Start FastAPI on port 7860
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "7860"]
```

---

## Step 6 — Create the Hugging Face Space

1. Go to **huggingface.co** → Sign in → New Space
2. **Space name:** `apexis-demo`
3. **SDK:** Docker
4. **Visibility:** Public

---

## Step 7 — Push to HF Spaces

```bash
# Clone your new Space repo
git clone https://huggingface.co/spaces/YOUR_USERNAME/apexis-demo
cd apexis-demo

# Copy your project files in
cp -r /path/to/apexis/* .

# Add your Groq API key as a Space secret
# (HF Spaces UI → Settings → Repository secrets → Add GROQ_API_KEY)

# Commit and push — HF builds automatically
git add .
git commit -m "Deploy APEXIS demo"
git push
```

HF Spaces will build the Docker container and deploy. Takes 3–5 minutes.
Your live URL will be:
```
https://YOUR_USERNAME-apexis-demo.hf.space
```

---

## Step 8 — Add live URL to README

In `README.md`, add near the top:

```markdown
## 🚀 Live Demo

**[▶ Try APEXIS live on Hugging Face Spaces](https://YOUR_USERNAME-apexis-demo.hf.space)**

Pre-loaded with demo attack records. Click any alert → Generate AI Forensic Report.
```

---

## Important notes for free tier

- **Sleep after inactivity:** Free tier Spaces sleep after ~15 minutes of no traffic.
  First request after sleep takes ~30 seconds to wake up. Add a note to your README.
- **No GPU:** Models run on CPU — inference is fast enough (~50ms per record)
- **Storage resets on rebuild:** The SQLite DB is baked into the image during build.
  Use `preload_demo.py` to ensure demo data is always present.
- **Secrets:** Never commit `GROQ_API_KEY` — always use HF Spaces secrets (UI → Settings → Secrets)

---

## Troubleshooting

**Build fails — "No module named brain"**
Ensure all `__init__.py` files are committed to git.

**Models not found**
Ensure `brain/saved_models/*.pkl` are committed.
Large `.pkl` files may need Git LFS:
```bash
git lfs install
git lfs track "*.pkl"
git add .gitattributes
```

**Dashboard shows blank page**
Ensure `dashboard/build/` is committed and the static file serving
code was added to `backend/main.py`.

**CORS errors in browser console**
Update CORS origins in `backend/main.py`:
```python
allow_origins=["*"]   # permissive for demo deployment
```