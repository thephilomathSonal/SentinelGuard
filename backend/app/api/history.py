from fastapi import APIRouter

from backend.app.models.threat_history import (
    get_history,
    get_incident,
    add_timeline_event
)

from backend.app.models.trusted_files import (
    add_trusted_hash,
    get_trusted_files
)
from collections import Counter
from datetime import datetime, timedelta 

router = APIRouter()


# =========================================================
# GET ALL INCIDENTS
# =========================================================

@router.get("/history")
def threat_history():

    history = get_history()

    return {
        "total_incidents": len(history),
        "incidents": history
    }


# =========================================================
# GET ONE INCIDENT
# =========================================================

@router.get("/history/{incident_id}")
def single_incident(incident_id: str):

    incident = get_incident(incident_id)

    if incident is None:
        return {
            "found": False,
            "message": "Incident not found"
        }

    return {
        "found": True,
        "incident": incident
    }


# =========================================================
# REQUEST RESTORE
# =========================================================

@router.post("/history/{incident_id}/restore-request")
def request_restore(incident_id: str):

    incident = get_incident(incident_id)

    if incident is None:
        return {
            "success": False,
            "message": "Incident not found"
        }

    status = str(
        incident.get("status", "")
    ).strip().upper()

    action = str(
        incident.get("action", "")
    ).strip().upper()

    timeline = incident.get("timeline", [])

    has_quarantine_event = any(
        str(event.get("event", "")).strip().upper()
        == "QUARANTINED"
        for event in timeline
    )

    is_quarantined = (
        status == "QUARANTINED"
        or (
            action == "QUARANTINE"
            and has_quarantine_event
        )
    )

    if not is_quarantined:
        return {
            "success": False,
            "message": (
                "Restore request is only available "
                "for quarantined incidents."
            )
        }

    already_requested = any(
        str(event.get("event", "")).strip().upper()
        == "RESTORE_REQUESTED"
        for event in timeline
    )

    if already_requested:
        return {
            "success": False,
            "message": "Restore request already exists."
        }

    updated = add_timeline_event(
        incident_id=incident_id,
        event="RESTORE_REQUESTED",
        status="RESTORE_PENDING",
        details=(
            "User requested restoration review. "
            "No file was automatically restored."
        )
    )

    if not updated:
        return {
            "success": False,
            "message": "Could not update incident timeline."
        }

    return {
        "success": True,
        "message": (
            "Restore request recorded. "
            "No file was automatically restored."
        ),
        "incident_id": incident_id
    }


# =========================================================
# TRUST FILE
# =========================================================

@router.post("/trusted")
def trust_file(
    sha256: str,
    file_name: str = ""
):

    added = add_trusted_hash(
        sha256,
        file_name
    )

    if not added:
        return {
            "success": False,
            "message": "File hash is already trusted."
        }

    return {
        "success": True,
        "message": "File added to trusted allowlist.",
        "sha256": sha256
    }


# =========================================================
# GET TRUSTED FILES
# =========================================================

@router.get("/trusted")
def trusted_files():

    records = get_trusted_files()

    return {
        "total": len(records),
        "trusted_files": records
    } 
@router.get("/activity")
def incident_activity():

    history = get_history()

    now = datetime.now()
    start_time = now - timedelta(hours=24)

    hourly_counts = Counter()
    high_risk_counts = Counter()
    quarantine_counts = Counter()

    for incident in history:

        time_value = (
            incident.get("created_at")
            or incident.get("time")
        )

        if not time_value:
            continue

        try:
            incident_time = datetime.strptime(
                time_value,
                "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            continue

        if incident_time < start_time:
            continue

        hour = incident_time.strftime("%H:00")

        hourly_counts[hour] += 1

        if str(incident.get("risk", "")).upper() == "HIGH":
            high_risk_counts[hour] += 1

        if str(incident.get("action", "")).upper() == "QUARANTINE":
            quarantine_counts[hour] += 1

    hours = [
        (start_time + timedelta(hours=i)).strftime("%H:00")
        for i in range(25)
    ]

    return {
        "hours": hours,
        "incidents": [
            hourly_counts[hour]
            for hour in hours
        ],
        "high_risk": [
            high_risk_counts[hour]
            for hour in hours
        ],
        "quarantined": [
            quarantine_counts[hour]
            for hour in hours
        ]
    } 