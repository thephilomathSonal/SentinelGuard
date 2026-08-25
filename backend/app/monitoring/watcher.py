from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from pathlib import Path
from datetime import datetime

from app.security.quarantine import quarantine_file
from app.logging_engine.logger import log_incident
from app.logging_engine.statistics import update_statistics
from app.threat_engine.scorer import calculate_threat_score

from app.models.threat_history import (
    add_threat,
    add_timeline_event
)

from app.models.trusted_files import (
    is_trusted_hash
)

import time
import os
import hashlib
import uuid
import requests

CLOUD_API_URL = "https://sentinelguard-6jvf.onrender.com"


def sync_incident_to_cloud(record):
    """Send a locally detected incident to the deployed SentinelGuard API."""
    try:
        response = requests.post(
            f"{CLOUD_API_URL}/api/incidents",
            json=record,
            timeout=5
        )
        print(f"☁️ Cloud sync: HTTP {response.status_code}")
        return response.status_code
    except requests.RequestException as error:
        print(f"⚠️ Cloud sync failed: {error}")
        return None


# ========================================================
# FILE HASH
# ========================================================

def calculate_sha256(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        data = file.read()
        sha256.update(data)

    return sha256.hexdigest()


# ========================================================
# FILE SIGNATURE HELPER
# ========================================================

def read_file_signature(file_path):
    """
    Read the first few bytes of a file.

    These bytes are commonly called
    file signatures / magic numbers.
    """

    try:

        with open(file_path, "rb") as file:
            return file.read(8)

    except (FileNotFoundError, PermissionError):

        return b""


# ========================================================
# SENTINELGUARD FILE EVENT HANDLER
# ========================================================

class SentinelHandler(FileSystemEventHandler):

    def on_created(self, event):

        print(
            "EVENT DETECTED:",
            event.src_path
        )

        # ------------------------------------------------
        # Ignore folders
        # ------------------------------------------------

        if event.is_directory:
            return

        file_name = os.path.basename(
            event.src_path
        )

        extension = os.path.splitext(
            file_name
        )[1].lower()

        file_path = event.src_path


        # ------------------------------------------------
        # CHECK 1: File still exists
        # ------------------------------------------------

        if not os.path.exists(file_path):

            print(
                "⚠️ File disappeared before scanning. "
                "Skipping."
            )

            return


        # ------------------------------------------------
        # CHECK 2: Read metadata + SHA-256
        # ------------------------------------------------

        try:

            size = os.path.getsize(
                file_path
            )

            file_hash = calculate_sha256(
                file_path
            )

        except FileNotFoundError:

            print(
                "⚠️ File disappeared before scanning. "
                "Skipping."
            )

            return

        except PermissionError:

            print(
                "⚠️ File is currently inaccessible. "
                "Skipping."
            )

            return


        # ------------------------------------------------
        # CHECK 3: Trusted SHA-256
        # ------------------------------------------------

        if is_trusted_hash(file_hash):

            incident_id = str(
                uuid.uuid4()
            )[:8].upper()

            current_time = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            print("\n==============================")
            print("✅ TRUSTED FILE")
            print("==============================")

            print(
                f"🆔 Incident ID : {incident_id}"
            )

            print(
                f"🕒 Time        : {current_time}"
            )

            print(
                f"📄 Name        : {file_name}"
            )

            print(
                f"📂 Extension   : {extension}"
            )

            print(
                f"📏 Size        : {size} Bytes"
            )

            print(
                f"🔐 SHA-256     : {file_hash}"
            )

            print(
                "🛡️ Status      : TRUSTED"
            )

            print(
                "⚡ Action      : ALLOW"
            )


            # --------------------------------------------
            # Persist trusted-file observation
            # --------------------------------------------

            trusted_record = {
                "incident_id": incident_id,
                "created_at": current_time,
                "time": current_time,
                "file": file_name,
                "path": file_path,
                "extension": extension,
                "size": size,
                "sha256": file_hash,
                "score": 0,
                "risk": "LOW",
                "action": "ALLOW",
                "status": "TRUSTED",
                "detection_reasons": [],
                "timeline": [
                    {
                        "event": "FILE_DETECTED",
                        "time": current_time,
                        "status": "DETECTED"
                    },
                    {
                        "event": "TRUSTED_FILE_MATCH",
                        "time": current_time,
                        "status": "TRUSTED"
                    },
                    {
                        "event": "FILE_ALLOWED",
                        "time": current_time,
                        "status": "ALLOWED"
                    }
                ]
            }

            add_threat(trusted_record)

            update_statistics(
                "LOW",
                "ALLOW"
            )

            sync_incident_to_cloud(trusted_record)


            return


        # ------------------------------------------------
        # Generate incident information
        # ------------------------------------------------

        incident_id = str(
            uuid.uuid4()
        )[:8].upper()

        current_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )


        # ------------------------------------------------
        # Threat engine
        # ------------------------------------------------

        (
            threat_score,
            reasons,
            risk_level,
            action
        ) = calculate_threat_score(
            file_name,
            extension,
            size
        )


        # ------------------------------------------------
        # Display detection information
        # ------------------------------------------------

        print("\n==============================")
        print("🟢 FILE CREATED")
        print("==============================")

        print(
            f"🆔 Incident ID : {incident_id}"
        )

        print(
            f"🕒 Time        : {current_time}"
        )

        print(
            f"📄 Name        : {file_name}"
        )

        print(
            f"📂 Extension   : {extension}"
        )

        print(
            f"📏 Size        : {size} Bytes"
        )

        print(
            f"📍 Path        : {file_path}"
        )

        print(
            f"🔐 SHA-256     : {file_hash}"
        )

        print(
            f"🚨 Threat Score: {threat_score}/100"
        )

        print(
            f"🛡️ Risk Level  : {risk_level}"
        )

        print(
            f"⚡ Action      : {action}"
        )


        # ------------------------------------------------
        # Detection evidence
        # ------------------------------------------------

        print(
            "\n🔎 Detection Evidence:"
        )

        if reasons:

            for reason in reasons:

                print(
                    f"   • {reason['rule']} "
                    f"(+{reason['points']})"
                )

        else:

            print(
                "   • No suspicious indicators detected."
            )


        # ------------------------------------------------
        # Initial timeline
        # ------------------------------------------------

        timeline = [

            {
                "event": "FILE_DETECTED",
                "time": current_time,
                "status": "DETECTED"
            },

            {
                "event": "ANALYSIS_COMPLETED",
                "time": current_time,
                "status": "ANALYZED"
            }

        ]


        # ------------------------------------------------
        # Create incident
        # ------------------------------------------------

        incident_record = {
            "incident_id": incident_id,
            "created_at": current_time,
            "time": current_time,
            "file": file_name,
            "path": file_path,
            "extension": extension,
            "size": size,
            "sha256": file_hash,
            "score": threat_score,
            "risk": risk_level,
            "action": action,
            "status": "ANALYZED",
            "detection_reasons": reasons,
            "timeline": timeline
        }

        add_threat(incident_record)


        # ------------------------------------------------
        # Response
        # ------------------------------------------------

        if action == "QUARANTINE":

            add_timeline_event(
                incident_id,
                "QUARANTINE_STARTED",
                status="QUARANTINE_PENDING"
            )

            try:

                quarantine_file(
                    file_path
                )

                add_timeline_event(
                    incident_id,
                    "QUARANTINED",
                    status="QUARANTINED"
                )

                print(
                    "🛡️ Quarantine completed."
                )

            except PermissionError:

                add_timeline_event(
                    incident_id,
                    "QUARANTINE_FAILED",
                    status="QUARANTINE_FAILED",
                    details=(
                        "File is currently in use."
                    )
                )

                print(
                    "⚠️ File is currently in use. "
                    "Skipping quarantine."
                )

            except FileNotFoundError:

                add_timeline_event(
                    incident_id,
                    "QUARANTINE_FAILED",
                    status="QUARANTINE_FAILED",
                    details=(
                        "File disappeared before "
                        "quarantine."
                    )
                )

                print(
                    "⚠️ File disappeared before "
                    "quarantine. Skipping."
                )


        elif action == "MONITOR":

            add_timeline_event(
                incident_id,
                "MONITORING_ENABLED",
                status="MONITORED"
            )


        else:

            add_timeline_event(
                incident_id,
                "FILE_ALLOWED",
                status="ALLOWED"
            )


        # ------------------------------------------------
        # Log incident
        # ------------------------------------------------

        log_incident(
            current_time,
            file_name,
            extension,
            file_hash,
            threat_score,
            risk_level,
            action
        )


        # ------------------------------------------------
        # Update statistics
        # ------------------------------------------------

        update_statistics(
            risk_level,
            action
        )

        sync_incident_to_cloud(incident_record)


# ========================================================
# START SENTINELGUARD MONITORING
# ========================================================

observer = Observer()

handler = SentinelHandler()

project_root = Path(__file__).resolve().parents[3]

monitor_path = (
    project_root /
    "monitored_folder"
)

print(
    f"Watching Folder: {monitor_path}"
)


observer.schedule(
    handler,
    path=monitor_path,
    recursive=True
)

observer.start()

print(
    "🛡️ SentinelGuard Monitoring Started..."
)


try:

    while True:

        time.sleep(1)

except KeyboardInterrupt:

    observer.stop()

observer.join()  