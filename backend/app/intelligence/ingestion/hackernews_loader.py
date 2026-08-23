import json
from pathlib import Path


DATA_FILE = Path(__file__).resolve().parents[3] / "data" / "brightdata_hackernews.json"


def load_hackernews():
    """Load Hacker News threat intelligence collected by Bright Data."""

    if not DATA_FILE.exists():
        return []

    with open(DATA_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Bright Data may return a list directly
    if isinstance(data, list):
        return data

    # Or data may be wrapped inside a dictionary
    if isinstance(data, dict):
        for key in ["data", "results", "records", "items"]:
            if key in data and isinstance(data[key], list):
                return data[key]

    return [] 
