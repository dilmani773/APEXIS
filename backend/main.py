"""
APEXIS · FastAPI Backend
─────────────────────────
Serves both the API and the React dashboard static files.

Local dev:
  uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000

HF Spaces / Docker:
  uvicorn backend.main:app --host 0.0.0.0 --port 7860
"""

import sys
import os
from pathlib import Path

# Load .env if present (local dev)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

sys.path.insert(0, str(Path(__file__).parent.parent))

from datetime import datetime
from typing import List

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from backend.core.database     import init_db
from backend.core.model_loader import load_models
from backend.models.schemas    import HealthResponse
from backend.routers           import ingest, alerts, stats, incidents

# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title       = "APEXIS API",
    description = "ML-powered API threat intelligence engine",
    version     = "1.0.0",
    docs_url    = "/api/docs",
    redoc_url   = "/api/redoc",
)

# CORS — permissive for demo deployment
app.add_middleware(
    CORSMiddleware,
    allow_origins     = ["*"],
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)

# ── API routers ───────────────────────────────────────────────────────────────
app.include_router(ingest.router)
app.include_router(alerts.router)
app.include_router(stats.router)
app.include_router(incidents.router)

# ── Startup ───────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    print("\n[apexis] Starting up...")
    await init_db()
    print("[apexis] Database initialised ✓")
    load_models()
    print("[apexis] Ready ✓\n")

# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health():
    from backend.core.model_loader import _ensemble
    return HealthResponse(
        status       = "ok",
        model_loaded = _ensemble is not None,
    )

# ── WebSocket live stream ─────────────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active.remove(ws)


manager = ConnectionManager()


@app.websocket("/stream")
async def websocket_stream(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"type": "pong", "ts": datetime.utcnow().isoformat()})
    except WebSocketDisconnect:
        manager.disconnect(websocket)


app.state.broadcast_alert = manager.broadcast

# ── Serve React dashboard (production build) ──────────────────────────────────

DASHBOARD_BUILD = Path(__file__).parent.parent / "dashboard" / "build"

if DASHBOARD_BUILD.exists():
    app.mount(
        "/static",
        StaticFiles(directory=str(DASHBOARD_BUILD / "static")),
        name="static",
    )

    @app.get("/", include_in_schema=False)
    async def serve_root():
        return FileResponse(str(DASHBOARD_BUILD / "index.html"))

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        if full_path.startswith(("health", "ingest", "alerts", "stats",
                                  "incidents", "stream", "api")):
            from fastapi import HTTPException
            raise HTTPException(status_code=404)
        index = DASHBOARD_BUILD / "index.html"
        if index.exists():
            return FileResponse(str(index))
        from fastapi import HTTPException
        raise HTTPException(status_code=404)