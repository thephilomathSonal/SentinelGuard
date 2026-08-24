from fastapi import APIRouter
import json
from pathlib import Path

router = APIRouter()

STATS_FILE = Path(__file__).resolve().parent.parent / "logging_engine" / "stats.json" 


@router.get("/statistics")
def statistics():
    with open(STATS_FILE, "r") as file:
        return json.load(file) 
