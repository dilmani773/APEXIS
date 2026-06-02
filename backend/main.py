"""
APEXIS · Phase 3 — FastAPI Backend
────────────────────────────────────
Entry point for the APEXIS API server.

Endpoints:
  POST /ingest          — score a batch of raw log records
  GET  /alerts          — paginated flagged alerts
  GET  /alerts/{id}     — single alert detail
  GET  /stats           — dashboard summary stats
  GET  /health          — liveness check
  WS   /stream          — WebSocket live alert stream
  GET  /docs            — Swagger UI (auto-generated)

Usage:
  uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
"""
from dotenv import load_dotenv
load_dotenv()

import sys
import asyncio
import json
from pathlib import Path
from datetime import datetime
from typing import List

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.core.database    import init_db
from backend.core.model_loader import load_models
from backend.models.schemas   import HealthResponse
from backend.routers          import ingest, alerts, stats, incidents


# ── App factory ───────────────────────────────────────────────────────────────

app = FastAPI(
    title       = "APEXIS API",
    description = "ML-powered API threat intelligence engine",
    version     = "1.0.0",
    docs_url    = "/docs",
    redoc_url   = "/redoc",
)

# Allow React frontend on localhost:3000
app.add_middleware(
    CORSMiddleware,
    allow_origins     = ["http://localhost:3001", "http://127.0.0.1:3001"],
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)

# Register routers
app.include_router(ingest.router)
app.include_router(alerts.router)
app.include_router(stats.router)
app.include_router(incidents.router)


# ── Startup / shutdown ────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    print("\n[apexis] Starting up...")
    await init_db()
    print("[apexis] Database initialised ✓")
    load_models()
    print("[apexis] Ready to serve requests ✓\n")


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
    """Manages active WebSocket connections for the live alert stream."""

    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)
        print(f"[ws] Client connected. Active: {len(self.active)}")

    def disconnect(self, ws: WebSocket):
        self.active.remove(ws)
        print(f"[ws] Client disconnected. Active: {len(self.active)}")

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
    """
    Live alert stream over WebSocket.
    The React dashboard connects here to get real-time alerts
    without polling the REST API every second.
    """
    await manager.connect(websocket)
    try:
        while True:
            # Keep connection alive — client can send pings
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"type": "pong", "ts": datetime.utcnow().isoformat()})
    except WebSocketDisconnect:
        manager.disconnect(websocket)


async def broadcast_alert(alert: dict):
    """Called by ingest router when a new CRITICAL/HIGH alert is created."""
    await manager.broadcast({"type": "alert", "data": alert})


# Make broadcast_alert accessible to routers
app.state.broadcast_alert = broadcast_alert