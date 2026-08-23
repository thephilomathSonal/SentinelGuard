from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ScrapedIntelligence(BaseModel):
    """
    Normalized intelligence record produced from scraped data.
    """

    source: str = Field(
        ...,
        description="Origin of the intelligence"
    )

    title: str = Field(
        ...,
        description="Title or identifier"
    )

    url: Optional[str] = Field(
        None,
        description="Source URL"
    )

    category: Optional[str] = Field( 
        None,
        description="Intelligence category"
    )

    description: Optional[str] = Field(
        None,
        description="Human-readable description"
    )

    indicators: List[str] = Field(
        default_factory=list,
        description="Extracted indicators such as hashes, domains or IPs"
    )

    risk_score: Optional[float] = Field(
        None,
        ge=0,
        le=100,
        description="Normalized risk score from 0 to 100"
    )

    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Additional structured intelligence"
    ) 
