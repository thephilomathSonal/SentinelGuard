import json
from pathlib import Path

# Always locate stats.json relative to this Python file
STATS_FILE = Path(__file__).resolve().parent / "stats.json"


def load_stats():
    if not STATS_FILE.exists():
        return {
            "files_scanned": 0,
            "threats_detected": 0,
            "files_quarantined": 0,
            "allowed_files": 0,
            "high_risk": 0,
            "medium_risk": 0,
            "low_risk": 0
        }

    with open(STATS_FILE, "r") as file:
        return json.load(file)


def save_stats(stats):
    with open(STATS_FILE, "w") as file:
        json.dump(stats, file, indent=4) 


def update_statistics(risk_level, action):
    stats = load_stats()

    stats["files_scanned"] += 1

    if risk_level != "LOW":
        stats["threats_detected"] += 1

    if action == "QUARANTINE":
        stats["files_quarantined"] += 1
    else:
        stats["allowed_files"] += 1

    if risk_level == "HIGH":
        stats["high_risk"] += 1

    elif risk_level == "MEDIUM":
        stats["medium_risk"] += 1

    else:
        stats["low_risk"] += 1

    save_stats(stats)

    print("\n📊 SentinelGuard Statistics")
    print("=" * 30)
    print(f"Files Scanned     : {stats['files_scanned']}")
    print(f"Threats Detected  : {stats['threats_detected']}")
    print(f"Files Quarantined : {stats['files_quarantined']}")
    print(f"Allowed Files     : {stats['allowed_files']}")
    print(f"HIGH Risk         : {stats['high_risk']}")
    print(f"MEDIUM Risk       : {stats['medium_risk']}")
    print(f"LOW Risk          : {stats['low_risk']}")
    print("=" * 30) 
