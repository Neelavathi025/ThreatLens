"""ThreatLens — Scan History & Statistics Routes."""

from __future__ import annotations

from fastapi import APIRouter

from backend.schemas import AnalysisResult, StatsResponse
from backend.services.store import list_results

router = APIRouter()


@router.get("/history", response_model=list[AnalysisResult])
async def history():
    return list_results()


@router.get("/stats", response_model=StatsResponse)
async def stats():
    items = list_results()
    counts: dict[str, int] = {}
    risk_dist = {"low": 0, "medium": 0, "high": 0, "critical": 0}

    for item in items:
        counts[item.label] = counts.get(item.label, 0) + 1
        rs = item.risk_score
        if rs < 0.25:
            risk_dist["low"] += 1
        elif rs < 0.50:
            risk_dist["medium"] += 1
        elif rs < 0.75:
            risk_dist["high"] += 1
        else:
            risk_dist["critical"] += 1

    return StatsResponse(
        total=len(items),
        phishing_count=counts.get("phishing", 0),
        benign_count=counts.get("benign", 0),
        defacement_count=counts.get("defacement", 0),
        malware_count=counts.get("malware", 0),
        unknown_count=counts.get("unknown", 0),
        risk_distribution=risk_dist,
    )
