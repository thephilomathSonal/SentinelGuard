from pathlib import Path
import json

STATS_FILE = Path("backend/app/logging_engine/stats.json")
REPORT_FILE = Path("backend/app/reports/threat_report.txt")


def generate_report():

    with open(STATS_FILE, "r") as file:
        stats = json.load(file)

    with open(REPORT_FILE, "w") as report:

        report.write("=" * 45 + "\n")
        report.write("     SentinelGuard Threat Report\n")
        report.write("=" * 45 + "\n\n")

        report.write(f"Files Scanned     : {stats['files_scanned']}\n")
        report.write(f"Threats Detected  : {stats['threats_detected']}\n")
        report.write(f"Files Quarantined : {stats['files_quarantined']}\n")
        report.write(f"Allowed Files     : {stats['allowed_files']}\n\n")

        report.write(f"HIGH Risk : {stats['high_risk']}\n")
        report.write(f"MEDIUM Risk : {stats['medium_risk']}\n")
        report.write(f"LOW Risk : {stats['low_risk']}\n")

    print("📄 Threat Report Generated Successfully!") 
