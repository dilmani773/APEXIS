"""
apexis.backend.routers.incidents
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
POST /incidents/{id}/report
  → triggers Oracle to generate an LLM forensic report
  → stores it in the DB
  → returns the report text

Called from the React IncidentPanel "Generate Report" button.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel

from backend.core.database import get_db, AlertModel

router = APIRouter(prefix="/incidents", tags=["Incidents"])


class ReportResponse(BaseModel):
    alert_id:  int
    report:    str


@router.post("/{alert_id}/report", response_model=ReportResponse)
async def generate_incident_report(
    alert_id: int,
    db: AsyncSession = Depends(get_db),
):
    """
    Generate an AI forensic report for a specific alert.
    Calls the Oracle (RAG + Claude) and persists the result.
    """
    # Fetch alert from DB
    row = await db.get(AlertModel, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    # Build alert dict for oracle
    alert_dict = {
        "request_id":   row.request_id,
        "timestamp":    row.timestamp,
        "ip_address":   row.ip_address,
        "user_id":      row.user_id,
        "endpoint":     row.endpoint,
        "method":       row.method,
        "status_code":  row.status_code,
        "threat_score": row.threat_score,
        "threat_level": row.threat_level,
        "if_score":     row.if_score,
        "ae_score":     row.ae_score,
        "country_code": row.country_code,
        "user_agent":   row.user_agent,
    }

    # Generate report via Oracle
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent.parent))
    from oracle.reporter import generate_report

    report = generate_report(alert_dict)

    # Persist to DB
    row.llm_report = report
    await db.commit()

    return ReportResponse(alert_id=alert_id, report=report)