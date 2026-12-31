"""ThreatLens — FastAPI Domain Intelligence, DNS & WHOIS/RDAP Routes."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from backend.services.domain_intel import analyze_domain_risk, validate_domain_input
from backend.services.whois_dns import get_dns, get_whois

router = APIRouter(prefix="/domain", tags=["domain-intelligence"])


class DomainEnrichRequest(BaseModel):
    domain: str


async def _build_enrichment(raw_input: str) -> dict:
    try:
        meta = validate_domain_input(raw_input)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    domain = meta["domain"]
    apex = meta["apex_domain"]

    dns_info, whois_info = await asyncio.gather(
        asyncio.to_thread(get_dns, domain),
        asyncio.to_thread(get_whois, apex),
    )

    risk = analyze_domain_risk(meta, dns_info, whois_info)

    return {
        "domain": domain,
        "unicode_domain": meta["unicode_domain"],
        "apex_domain": apex,
        "tld": meta["tld"],
        "submitted_input": meta["submitted_input"],
        "is_idn": meta["is_idn"],
        "is_ip": meta["is_ip"],
        "is_private_or_reserved": meta["is_private_or_reserved"],
        "dns_info": dns_info,
        "whois_info": whois_info,
        "risk_analysis": risk,
        "lookup_status": {
            "dns": dns_info.get("status", "unavailable"),
            "whois": whois_info.get("status", "unavailable"),
        },
        "errors": {
            "dns": dns_info.get("error"),
            "whois": whois_info.get("error"),
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/enrich")
async def enrich_domain(req: DomainEnrichRequest):
    """Run full DNS + WHOIS/RDAP enrichment and correlation-aware risk analysis."""
    return await _build_enrichment(req.domain)


@router.get("/dns")
async def lookup_dns(domain: str = Query(..., min_length=1)):
    """Retrieve A, AAAA, MX, NS, TXT, and DMARC DNS records."""
    try:
        meta = validate_domain_input(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await asyncio.to_thread(get_dns, meta["domain"])


@router.get("/whois")
async def lookup_whois(domain: str = Query(..., min_length=1)):
    """Retrieve WHOIS/RDAP registration metadata and domain age when available."""
    try:
        meta = validate_domain_input(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await asyncio.to_thread(get_whois, meta["apex_domain"])


@router.get("/summary")
async def domain_summary(domain: str = Query(..., min_length=1)):
    """Return full domain intelligence summary with 3-layer separation."""
    return await _build_enrichment(domain)
