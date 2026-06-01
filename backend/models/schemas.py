"""
apexis.backend.models.schemas
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Pydantic schemas — defines the shape of every
request body and response payload in the API.
"""

from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


# ── Ingest ────────────────────────────────────────────────────────────────────

class LogRecord(BaseModel):
    """A single raw API log record sent to /ingest."""
    request_id:          str
    timestamp:           str
    user_id:             str
    ip_address:          str
    method:              str
    endpoint:            str
    status_code:         int
    latency_ms:          int
    payload_size_b:      int
    user_agent:          str
    auth_method:         str
    country_code:        str
    session_id:          str
    requests_in_session: int


class IngestRequest(BaseModel):
    records: List[LogRecord]


class ThreatResult(BaseModel):
    """Threat score result for a single log record."""
    request_id:    str
    threat_score:  float = Field(..., ge=0.0, le=1.0)
    threat_level:  str   # NORMAL / LOW / MEDIUM / HIGH / CRITICAL
    if_score:      float
    ae_score:      float
    is_flagged:    bool  # True if threat_level >= MEDIUM


class IngestResponse(BaseModel):
    processed:   int
    flagged:     int
    results:     List[ThreatResult]


# ── Alerts ────────────────────────────────────────────────────────────────────

class Alert(BaseModel):
    id:            int
    request_id:    str
    timestamp:     str
    ip_address:    str
    user_id:       str
    endpoint:      str
    method:        str
    status_code:   int
    threat_score:  float
    threat_level:  str
    if_score:      float
    ae_score:      float
    country_code:  str
    user_agent:    str
    created_at:    str


class AlertsResponse(BaseModel):
    total:   int
    alerts:  List[Alert]


# ── Incidents ─────────────────────────────────────────────────────────────────

class Incident(BaseModel):
    id:              int
    request_id:      str
    timestamp:       str
    ip_address:      str
    user_id:         str
    endpoint:        str
    method:          str
    status_code:     int
    threat_score:    float
    threat_level:    str
    if_score:        float
    ae_score:        float
    country_code:    str
    user_agent:      str
    llm_report:      Optional[str] = None
    created_at:      str


# ── Stats ─────────────────────────────────────────────────────────────────────

class StatsResponse(BaseModel):
    total_requests:    int
    total_flagged:     int
    flag_rate:         float
    by_threat_level:   dict
    top_flagged_ips:   List[dict]
    top_flagged_eps:   List[dict]
    recent_24h:        int


# ── Health ────────────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status:       str
    model_loaded: bool
    version:      str = "1.0.0"