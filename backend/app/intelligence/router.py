from fastapi import APIRouter, Query

from backend.app.intelligence.ingestion.service import (
    normalize_scraped_data,
    INTELLIGENCE_STORE,
)

from backend.app.threat_engine.scorer import calculate_intelligence_score

from backend.app.intelligence.ingestion.hackernews_loader import load_hackernews


router = APIRouter(
    prefix="/api/intelligence",
    tags=["Intelligence"]
)


@router.post("/ingest")
def ingest_intelligence(data: dict):
    """
    Accept raw intelligence, normalize it,
    and evaluate its threat risk.
    """

    intelligence = normalize_scraped_data(data)

    INTELLIGENCE_STORE.append(intelligence)

    score, reasons, risk_level, action = calculate_intelligence_score(
        intelligence
    )

    return {
        "intelligence": intelligence,
        "assessment": {
            "score": score,
            "risk_level": risk_level,
            "action": action,
            "reasons": reasons,
        },
    }


@router.get("/stored")
def get_stored_intelligence():
    """
    Return all intelligence currently stored by SentinelGuard.
    """

    return {
        "count": len(INTELLIGENCE_STORE),
        "items": INTELLIGENCE_STORE,
    }


@router.get("/search")
def search_intelligence(
    keyword: str = Query(..., min_length=1)
):
    """
    Search stored intelligence by keyword.
    """

    keyword = keyword.lower()
    results = []

    for intelligence in INTELLIGENCE_STORE:

        searchable_text = " ".join([
            intelligence.source or "",
            intelligence.title or "",
            intelligence.category or "",
            intelligence.description or "",
            " ".join(intelligence.indicators),
        ]).lower()

        if keyword in searchable_text:
            results.append(intelligence)

    return {
        "query": keyword,
        "count": len(results),
        "results": results,
    }


@router.get("/news")
def get_threat_news():
    """
    Return cybersecurity intelligence collected from The Hacker News.
    """

    records = load_hackernews()

    return {
        "source": "The Hacker News",
        "total_records": len(records),
        "records": records,
    } 