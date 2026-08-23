import json
from pathlib import Path
from datetime import datetime


# =========================================================
# HISTORY STORAGE
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parents[3]

HISTORY_FILE = (
    PROJECT_ROOT
    / "logs"
    / "threat_history.json"
)


# =========================================================
# HELPERS
# =========================================================

def _load_history():
    """Load existing incidents from disk."""

    if not HISTORY_FILE.exists():
        return []

    try:

        with open(
            HISTORY_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

            if isinstance(data, list):
                return data

            return []

    except (
        json.JSONDecodeError,
        FileNotFoundError
    ):

        return []


def _save_history(history):
    """Persist incidents to disk."""

    HISTORY_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        HISTORY_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            history,
            file,
            indent=4
        )


# =========================================================
# ADD INCIDENT
# =========================================================

def add_threat(record):
    """
    Add a new security incident.

    The record can contain:
    - incident_id
    - created_at
    - file
    - path
    - extension
    - size
    - sha256
    - score
    - risk
    - action
    - detection_reasons
    - status
    - timeline
    """

    history = _load_history()

    now = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # -----------------------------------------------------
    # Backward-compatible defaults
    # -----------------------------------------------------

    record.setdefault(
        "created_at",
        now
    )

    record.setdefault(
        "status",
        "DETECTED"
    )

    record.setdefault(
        "timeline",
        []
    )

    # -----------------------------------------------------
    # Ensure initial timeline event exists
    # -----------------------------------------------------

    if not record["timeline"]:

        record["timeline"].append({
            "event": "FILE_DETECTED",
            "time": record["created_at"],
            "status": "DETECTED"
        })

    history.append(record)

    _save_history(history)


# =========================================================
# ADD TIMELINE EVENT
# =========================================================

def add_timeline_event(
    incident_id,
    event,
    status=None,
    details=None
):
    """
    Append a lifecycle event to an existing incident.
    """

    history = _load_history()

    event_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    for incident in history:

        if incident.get(
            "incident_id"
        ) == incident_id:

            timeline_event = {
                "event": event,
                "time": event_time
            }

            if status is not None:
                timeline_event["status"] = status

            if details is not None:
                timeline_event["details"] = details

            incident.setdefault(
                "timeline",
                []
            )

            incident["timeline"].append(
                timeline_event
            )

            if status is not None:
                incident["status"] = status

            _save_history(history)

            return True

    return False


# =========================================================
# GET HISTORY
# =========================================================

def get_history():
    """Return all stored security incidents."""

    return _load_history()


# =========================================================
# GET SINGLE INCIDENT
# =========================================================

def get_incident(incident_id):
    """Return one incident by ID."""

    history = _load_history()

    for incident in history:

        if incident.get(
            "incident_id"
        ) == incident_id:

            return incident

    return None 
