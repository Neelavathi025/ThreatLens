"""ThreatLens — Cyber Threat Intelligence (VirusTotal & URLHaus)."""

from __future__ import annotations

import asyncio
import base64

import httpx

from backend.config import UH_TIMEOUT, URLHAUS_AUTH_KEY, VIRUSTOTAL_API_KEY, VT_TIMEOUT


async def check_virustotal(url: str, api_key: str = VIRUSTOTAL_API_KEY) -> dict:
    if not api_key:
        return {"status": "no_api_key"}

    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        async with httpx.AsyncClient(timeout=VT_TIMEOUT) as client:
            response = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": api_key},
            )
            if response.status_code == 200:
                data = response.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": attrs.get("reputation", 0),
                    "status": "ok",
                }
            return {"status": f"http_{response.status_code}"}
    except httpx.TimeoutException:
        return {"status": "timeout"}
    except Exception:
        return {"status": "error"}


async def check_urlhaus(url: str, auth_key: str = URLHAUS_AUTH_KEY) -> dict:
    if not auth_key:
        return {"status": "no_auth_key"}
    try:
        async with httpx.AsyncClient(timeout=UH_TIMEOUT) as client:
            response = await client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                headers={"Auth-Key": auth_key},
                data={"url": url},
            )
            if response.status_code == 200:
                data = response.json()
                return {
                    "query_status": data.get("query_status"),
                    "threat": data.get("threat"),
                    "url_status": data.get("url_status"),
                    "date_added": data.get("date_added"),
                    "tags": data.get("tags") or [],
                    "status": "ok",
                }
            return {"status": f"http_{response.status_code}"}
    except httpx.TimeoutException:
        return {"status": "timeout"}
    except Exception:
        return {"status": "error"}


async def get_cti(url: str) -> dict:
    vt_result, uh_result = await asyncio.gather(
        check_virustotal(url),
        check_urlhaus(url),
    )
    return {"virustotal": vt_result, "urlhaus": uh_result}
