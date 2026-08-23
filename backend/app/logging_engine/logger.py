from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
LOG_FILE = PROJECT_ROOT / "logs" / "incidents.log" 

INCIDENT_COUNTER = 0


def generate_incident_id():
    global INCIDENT_COUNTER

    INCIDENT_COUNTER += 1

    return f"SG-{INCIDENT_COUNTER:06d}"


def log_incident(time, file_name, extension, file_hash,
                 score, risk_level, action):

    incident_id = generate_incident_id()

    with open(LOG_FILE, "a") as log:

        log.write("=" * 45 + "\n")
        log.write(f"Incident ID : {incident_id}\n")
        log.write(f"Time        : {time}\n")
        log.write(f"File        : {file_name}\n")
        log.write(f"Extension   : {extension}\n")
        log.write(f"SHA-256     : {file_hash}\n")
        log.write(f"Score       : {score}\n")
        log.write(f"Risk        : {risk_level}\n")
        log.write(f"Action      : {action}\n")
        log.write("=" * 45 + "\n\n") 
