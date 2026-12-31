"""ThreatLens — Health Check Route."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Request

from backend.config import URLHAUS_AUTH_KEY, VIRUSTOTAL_API_KEY

router = APIRouter()


@router.get("/health")
async def health(request: Request):
    ml_ready = bool(getattr(request.app.state, "ml_ready", False))
    return {
        "status": "ok",
        "ml_ready": ml_ready,
        "mode": "ml" if ml_ready else "unavailable",
        "virustotal_configured": bool(VIRUSTOTAL_API_KEY),
        "urlhaus_configured": bool(URLHAUS_AUTH_KEY),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
