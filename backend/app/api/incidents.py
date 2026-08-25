from fastapi import APIRouter
from app.models.threat_history import add_threat
from app.logging_engine.statistics import update_statistics

router = APIRouter()


@router.post("/api/incidents")
def ingest_incident(record: dict):
    add_threat(record)

    update_statistics(
        record.get("risk", "LOW"),
        record.get("action", "ALLOW")
    )

    return {
        "status": "accepted",
        "incident_id": record.get("incident_id")
    } 