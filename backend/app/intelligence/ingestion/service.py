from typing import Any, Dict

from backend.app.intelligence.models.intelligence import ScrapedIntelligence
INTELLIGENCE_STORE = [] 


def normalize_scraped_data(data: Dict[str, Any]) -> ScrapedIntelligence:
    """
    Convert raw scraper output into SentinelGuard's
    normalized intelligence format.
    """

    return ScrapedIntelligence(
        source=data.get("source", "unknown"),
        title=data.get("title", "Untitled Intelligence"),
        url=data.get("url"),
        category=data.get("category"),
        description=data.get("description"),
        indicators=data.get("indicators", []),
        risk_score=data.get("risk_score"),
        metadata=data.get("metadata", {}),
    ) 