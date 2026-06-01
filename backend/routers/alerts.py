"""
apexis.backend.routers.alerts
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
GET /alerts     — paginated list of flagged alerts
GET /alerts/{id} — single alert detail
"""

from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc

from backend.models.schemas import Alert, AlertsResponse, Incident
from backend.core.database  import get_db, AlertModel

router = APIRouter(prefix="/alerts", tags=["Alerts"])


def _to_alert(row: AlertModel) -> Alert:
    return Alert(
        id           = row.id,
        request_id   = row.request_id,
        timestamp    = row.timestamp,
        ip_address   = row.ip_address,
        user_id      = row.user_id,
        endpoint     = row.endpoint,
        method       = row.method,
        status_code  = row.status_code,
        threat_score = row.threat_score,
        threat_level = row.threat_level,
        if_score     = row.if_score,
        ae_score     = row.ae_score,
        country_code = row.country_code,
        user_agent   = row.user_agent,
        created_at   = row.created_at,
    )


@router.get("", response_model=AlertsResponse)
async def list_alerts(
    limit:        int   = Query(50,  ge=1, le=500),
    offset:       int   = Query(0,   ge=0),
    threat_level: str   = Query(None),
    ip_address:   str   = Query(None),
    db: AsyncSession    = Depends(get_db),
):
    """Return paginated alerts, optionally filtered by threat level or IP."""
    query = select(AlertModel).order_by(desc(AlertModel.threat_score))

    if threat_level:
        query = query.where(AlertModel.threat_level == threat_level.upper())
    if ip_address:
        query = query.where(AlertModel.ip_address == ip_address)

    count_q = select(func.count()).select_from(query.subquery())
    total   = (await db.execute(count_q)).scalar()

    query   = query.offset(offset).limit(limit)
    rows    = (await db.execute(query)).scalars().all()

    return AlertsResponse(
        total  = total,
        alerts = [_to_alert(r) for r in rows],
    )


@router.get("/{alert_id}", response_model=Incident)
async def get_alert(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
):
    """Return a single alert by ID, including LLM report if generated."""
    row = await db.get(AlertModel, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    return Incident(
        id           = row.id,
        request_id   = row.request_id,
        timestamp    = row.timestamp,
        ip_address   = row.ip_address,
        user_id      = row.user_id,
        endpoint     = row.endpoint,
        method       = row.method,
        status_code  = row.status_code,
        threat_score = row.threat_score,
        threat_level = row.threat_level,
        if_score     = row.if_score,
        ae_score     = row.ae_score,
        country_code = row.country_code,
        user_agent   = row.user_agent,
        llm_report   = row.llm_report,
        created_at   = row.created_at,
    )