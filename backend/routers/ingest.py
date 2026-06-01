"""
apexis.backend.routers.ingest
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
POST /ingest — accepts raw log records, scores them,
stores flagged ones in the database.
"""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import datetime

from backend.models.schemas import IngestRequest, IngestResponse, ThreatResult
from backend.core.database  import get_db, AlertModel
from backend.core.model_loader import score_records

router = APIRouter(prefix="/ingest", tags=["Ingest"])


@router.post("", response_model=IngestResponse)
async def ingest_logs(
    payload: IngestRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Accept a batch of raw API log records.
    Score each one with the ensemble model.
    Persist MEDIUM/HIGH/CRITICAL alerts to the database.
    Return scores for all records.
    """
    raw = [r.model_dump() for r in payload.records]
    scored = score_records(raw)

    results    = []
    to_persist = []

    for r in scored:
        results.append(ThreatResult(
            request_id   = r["request_id"],
            threat_score = r["threat_score"],
            threat_level = r["threat_level"],
            if_score     = r["if_score"],
            ae_score     = r["ae_score"],
            is_flagged   = r["is_flagged"],
        ))

        if r["is_flagged"]:
            to_persist.append(AlertModel(
                request_id   = r["request_id"],
                timestamp    = r["timestamp"],
                ip_address   = r["ip_address"],
                user_id      = r["user_id"],
                endpoint     = r["endpoint"],
                method       = r["method"],
                status_code  = r["status_code"],
                threat_score = r["threat_score"],
                threat_level = r["threat_level"],
                if_score     = r["if_score"],
                ae_score     = r["ae_score"],
                country_code = r["country_code"],
                user_agent   = r["user_agent"],
                created_at   = datetime.utcnow().isoformat(),
            ))

    if to_persist:
        db.add_all(to_persist)
        await db.commit()

    return IngestResponse(
        processed = len(results),
        flagged   = len(to_persist),
        results   = results,
    )