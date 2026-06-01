"""
apexis.backend.routers.stats
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
GET /stats — summary statistics for the dashboard
"""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from datetime import datetime, timedelta

from backend.models.schemas import StatsResponse
from backend.core.database  import get_db, AlertModel

router = APIRouter(prefix="/stats", tags=["Stats"])


@router.get("", response_model=StatsResponse)
async def get_stats(db: AsyncSession = Depends(get_db)):
    """Aggregate statistics for the React dashboard."""

    # Total alerts
    total = (await db.execute(select(func.count(AlertModel.id)))).scalar() or 0

    # By threat level
    level_rows = (await db.execute(
        select(AlertModel.threat_level, func.count(AlertModel.id))
        .group_by(AlertModel.threat_level)
    )).all()
    by_level = {row[0]: row[1] for row in level_rows}

    # Top 5 flagged IPs
    ip_rows = (await db.execute(
        select(AlertModel.ip_address, func.count(AlertModel.id).label("count"))
        .group_by(AlertModel.ip_address)
        .order_by(desc("count"))
        .limit(5)
    )).all()
    top_ips = [{"ip": r[0], "count": r[1]} for r in ip_rows]

    # Top 5 flagged endpoints
    ep_rows = (await db.execute(
        select(AlertModel.endpoint, func.count(AlertModel.id).label("count"))
        .group_by(AlertModel.endpoint)
        .order_by(desc("count"))
        .limit(5)
    )).all()
    top_eps = [{"endpoint": r[0], "count": r[1]} for r in ep_rows]

    # Alerts in last 24h
    cutoff = (datetime.utcnow() - timedelta(hours=24)).isoformat()
    recent = (await db.execute(
        select(func.count(AlertModel.id))
        .where(AlertModel.created_at >= cutoff)
    )).scalar() or 0

    # Rough total requests estimate (flagged / 8.2% attack ratio)
    total_requests_est = int(total / 0.082) if total > 0 else 0

    return StatsResponse(
        total_requests  = total_requests_est,
        total_flagged   = total,
        flag_rate       = round(total / max(total_requests_est, 1), 4),
        by_threat_level = by_level,
        top_flagged_ips = top_ips,
        top_flagged_eps = top_eps,
        recent_24h      = recent,
    )