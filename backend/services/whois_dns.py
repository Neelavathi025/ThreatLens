"""ThreatLens — WHOIS / RDAP & DNS Enrichment Service (No Fabricated Data)."""

from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from backend.config import DNS_TIMEOUT, WHOIS_TIMEOUT
from backend.utils.url_utils import is_private_or_reserved_host

try:
    import dns.exception  # type: ignore[import-not-found]
    import dns.resolver  # type: ignore[import-not-found]
except ImportError:
    dns = None

try:
    import whois as python_whois  # type: ignore[import-not-found]
except ImportError:
    python_whois = None

CACHE_TTL_SECONDS = 300.0
BOOTSTRAP_TTL_SECONDS = 86400.0
IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

_dns_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_whois_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_rdap_bootstrap_cache: tuple[float, dict[str, str]] | None = None


def _cache_get(cache: dict[str, tuple[float, dict[str, Any]]], key: str) -> dict[str, Any] | None:
    entry = cache.get(key)
    if not entry:
        return None
    expires_at, val = entry
    if time.monotonic() > expires_at:
        cache.pop(key, None)
        return None
    return dict(val, cached=True)


def _cache_set(cache: dict[str, tuple[float, dict[str, Any]]], key: str, value: dict[str, Any]) -> None:
    if len(cache) > 1000:
        oldest = next(iter(cache), None)
        if oldest is not None:
            cache.pop(oldest, None)
    cache[key] = (time.monotonic() + CACHE_TTL_SECONDS, dict(value))


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _coerce_date(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    return str(value).strip() or None


def _coerce_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        seen: set[str] = set()
        for item in value:
            s = str(item).strip().rstrip(".")
            if s and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
        return out
    return [str(value).strip()]


def _age_days(creation_raw: Any) -> int | None:
    if creation_raw is None:
        return None
    try:
        dt = creation_raw[0] if isinstance(creation_raw, list) else creation_raw
        if isinstance(dt, str):
            norm = dt.strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(tz=timezone.utc) - dt).days)
    except Exception:
        return None


def _empty_dns_result(domain: str, status: str, error: str | None = None, elapsed_ms: float = 0.0) -> dict[str, Any]:
    return {
        "queried_domain": domain,
        "status": status,
        "error": error,
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "txt_records": [],
        "has_spf": False,
        "has_dmarc": False,
        "dmarc_record": None,
        "record_statuses": {
            "A": status,
            "AAAA": status,
            "MX": status,
            "NS": status,
            "TXT": status,
            "DMARC": status,
        },
        "errors": {k: error for k in ("A", "AAAA", "MX", "NS", "TXT", "DMARC")} if error else {},
        "lookup_time_ms": round(elapsed_ms, 2),
        "cached": False,
    }


def _empty_whois_result(domain: str, status: str, error: str | None = None, source: str | None = None, elapsed_ms: float = 0.0) -> dict[str, Any]:
    return {
        "queried_domain": domain,
        "status": status,
        "source": source,
        "error": error,
        "registrar": None,
        "creation_date": None,
        "expiry_date": None,
        "age_days": None,
        "registrant_country": None,
        "registration_status": [],
        "name_servers": [],
        "lookup_time_ms": round(elapsed_ms, 2),
        "cached": False,
    }


def _fetch_json_safe(url: str, timeout: float) -> tuple[int, dict[str, Any] | None, str | None]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or is_private_or_reserved_host(parsed.hostname):
        return 0, None, "Blocked unsafe RDAP endpoint URL."

    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "ThreatLens/1.0 (+domain-intelligence)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200)
            raw = resp.read(2 * 1024 * 1024)
            return status_code, json.loads(raw.decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"RDAP server returned HTTP {exc.code}."
    except (TimeoutError, socket.timeout):
        return 0, None, "WHOIS/RDAP request timed out."
    except urllib.error.URLError as exc:
        reason = str(getattr(exc, "reason", exc))
        if "timed out" in reason.lower():
            return 0, None, "WHOIS/RDAP request timed out."
        return 0, None, f"RDAP network error: {reason}"
    except Exception as exc:
        return 0, None, f"Failed to parse RDAP response: {exc}"


def _load_iana_rdap_bootstrap(timeout: float = WHOIS_TIMEOUT) -> dict[str, str]:
    global _rdap_bootstrap_cache
    if _rdap_bootstrap_cache is not None and time.monotonic() < _rdap_bootstrap_cache[0]:
        return _rdap_bootstrap_cache[1]

    status_code, data, _ = _fetch_json_safe(IANA_RDAP_BOOTSTRAP_URL, timeout=timeout)
    mapping: dict[str, str] = {}
    if status_code == 200 and isinstance(data, dict):
        services = data.get("services") or []
        for entry in services:
            if not isinstance(entry, list) or len(entry) < 2:
                continue
            tlds, urls = entry[0], entry[1]
            if not isinstance(tlds, list) or not isinstance(urls, list):
                continue
            https_url = next((u for u in urls if isinstance(u, str) and u.startswith("https://")), None)
            if not https_url:
                continue
            for tld in tlds:
                if isinstance(tld, str) and tld.strip():
                    mapping[tld.strip().lower()] = https_url.rstrip("/") + "/"
    if mapping:
        _rdap_bootstrap_cache = (time.monotonic() + BOOTSTRAP_TTL_SECONDS, mapping)
    return mapping


def _apex_domain(domain: str) -> str:
    clean = domain.strip().lower().rstrip(".")
    if clean.startswith("www."):
        clean = clean[4:]
    if _is_ip_literal(clean):
        return clean
    parts = clean.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else clean


def _get_whois_via_rdap(domain: str, start_time: float) -> dict[str, Any]:
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    if not tld:
        return _empty_whois_result(domain, "unavailable", "Domain has no valid TLD for RDAP lookup.", None, (time.perf_counter() - start_time) * 1000)

    bootstrap = _load_iana_rdap_bootstrap(timeout=WHOIS_TIMEOUT)
    base_url = bootstrap.get(tld)
    if not base_url:
        return _empty_whois_result(
            domain,
            "unavailable",
            f"No authoritative IANA RDAP server listed for .{tld}.",
            "iana_rdap_bootstrap",
            (time.perf_counter() - start_time) * 1000,
        )

    parsed_base = urllib.parse.urlparse(base_url)
    source = f"rdap:{parsed_base.hostname}"
    lookup_url = f"{base_url}domain/{urllib.parse.quote(domain)}"
    status_code, data, err = _fetch_json_safe(lookup_url, timeout=WHOIS_TIMEOUT)
    elapsed_ms = (time.perf_counter() - start_time) * 1000

    if status_code == 404:
        return _empty_whois_result(domain, "not_found", "Domain registration record not found in authoritative RDAP server.", source, elapsed_ms)
    if err and "timed out" in err.lower():
        return _empty_whois_result(domain, "timeout", err, source, elapsed_ms)
    if status_code != 200 or not isinstance(data, dict):
        return _empty_whois_result(domain, "unavailable", err or "WHOIS/RDAP data could not be retrieved.", source, elapsed_ms)

    events = data.get("events") if isinstance(data.get("events"), list) else []
    creation_date = next(
        (e.get("eventDate") for e in events if isinstance(e, dict) and e.get("eventAction") == "registration"),
        None,
    )
    expiry_date = next(
        (e.get("eventDate") for e in events if isinstance(e, dict) and e.get("eventAction") == "expiration"),
        None,
    )

    registrar = None
    registrant_country = None
    entities = data.get("entities") if isinstance(data.get("entities"), list) else []
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = ent.get("roles") if isinstance(ent.get("roles"), list) else []
        vcard = ent.get("vcardArray")
        fields = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list) else []
        if "registrar" in roles and registrar is None:
            fn_field = next((f for f in fields if isinstance(f, list) and len(f) >= 4 and f[0] == "fn"), None)
            if fn_field:
                registrar = str(fn_field[3]).strip() or None
        if "registrant" in roles and registrant_country is None:
            adr_field = next((f for f in fields if isinstance(f, list) and len(f) >= 4 and f[0] == "adr"), None)
            if adr_field and isinstance(adr_field[3], list) and len(adr_field[3]) >= 7:
                country = str(adr_field[3][6]).strip()
                registrant_country = country or None

    reg_status = _coerce_list(data.get("status"))
    nameservers = _coerce_list(
        [ns.get("ldhName") for ns in (data.get("nameservers") or []) if isinstance(ns, dict) and ns.get("ldhName")]
    )

    return {
        "queried_domain": domain,
        "status": "ok",
        "source": source,
        "error": None,
        "registrar": registrar,
        "creation_date": _coerce_date(creation_date),
        "expiry_date": _coerce_date(expiry_date),
        "age_days": _age_days(creation_date),
        "registrant_country": registrant_country,
        "registration_status": reg_status,
        "name_servers": nameservers,
        "lookup_time_ms": round(elapsed_ms, 2),
        "cached": False,
    }


def get_whois(domain: str) -> dict[str, Any]:
    """Retrieve WHOIS/RDAP registration details; never fabricates missing data."""
    target = _apex_domain(domain)
    if not target or _is_ip_literal(target):
        return _empty_whois_result(target, "skipped_ip_literal", "WHOIS/RDAP domain lookup skipped for IP address literal.")
    if is_private_or_reserved_host(target):
        return _empty_whois_result(target, "skipped_private_host", "WHOIS/RDAP lookup blocked for private or reserved host.")

    cached = _cache_get(_whois_cache, target)
    if cached is not None:
        return cached

    t0 = time.perf_counter()

    # Prefer python-whois when installed (port 43)
    if python_whois is not None:
        try:
            socket.setdefaulttimeout(WHOIS_TIMEOUT)
            record = python_whois.whois(target)
            creation_raw = getattr(record, "creation_date", None)
            registrar = getattr(record, "registrar", None)
            if isinstance(registrar, list):
                registrar = registrar[0] if registrar else None
            country = getattr(record, "country", None)
            if isinstance(country, list):
                country = country[0] if country else None

            result = {
                "queried_domain": target,
                "status": "ok" if (registrar or creation_raw) else "unavailable",
                "source": "whois_port_43",
                "error": None if (registrar or creation_raw) else "WHOIS response did not contain registration details.",
                "registrar": str(registrar).strip() if registrar else None,
                "creation_date": _coerce_date(creation_raw),
                "expiry_date": _coerce_date(getattr(record, "expiration_date", None)),
                "age_days": _age_days(creation_raw),
                "registrant_country": str(country).strip() if country else None,
                "registration_status": _coerce_list(getattr(record, "status", None)),
                "name_servers": _coerce_list(getattr(record, "name_servers", None)),
                "lookup_time_ms": round((time.perf_counter() - t0) * 1000, 2),
                "cached": False,
            }
            if result["status"] == "ok":
                _cache_set(_whois_cache, target, result)
                return result
        except Exception:
            # Fall through to HTTPS RDAP lookup when port 43 is blocked or fails
            pass
        finally:
            socket.setdefaulttimeout(None)

    rdap_result = _get_whois_via_rdap(target, t0)
    if rdap_result["status"] in {"ok", "not_found"}:
        _cache_set(_whois_cache, target, rdap_result)
    return rdap_result


def get_dns(domain: str) -> dict[str, Any]:
    """Retrieve A, AAAA, MX, NS, TXT, and DMARC records with per-record status & errors."""
    target = (domain or "").strip().lower().rstrip(".")
    if not target or _is_ip_literal(target):
        return _empty_dns_result(target, "skipped_ip_literal", "DNS domain lookup skipped for IP address literal.")
    if is_private_or_reserved_host(target):
        return _empty_dns_result(target, "skipped_private_host", "DNS lookup blocked for private or reserved host.")

    cached = _cache_get(_dns_cache, target)
    if cached is not None:
        return cached

    t0 = time.perf_counter()
    if dns is None:
        return _empty_dns_result(
            target,
            "unavailable",
            "dnspython is not installed in this Python runtime; install backend/requirements.txt for live DNS queries.",
            (time.perf_counter() - t0) * 1000,
        )

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    resolver.timeout = DNS_TIMEOUT

    record_statuses: dict[str, str] = {}
    errors: dict[str, str] = {}

    def _query(qname: str, qtype: str, key: str) -> list[str]:
        try:
            answers = resolver.resolve(qname, qtype)
            values = [rdata.to_text() for rdata in answers]
            record_statuses[key] = "ok" if values else "no_records"
            return values
        except dns.resolver.NXDOMAIN:
            record_statuses[key] = "not_found"
            errors[key] = f"Domain {qname} does not exist (NXDOMAIN)."
            return []
        except dns.resolver.NoAnswer:
            record_statuses[key] = "no_records"
            return []
        except dns.resolver.NoNameservers:
            record_statuses[key] = "error"
            errors[key] = "No reachable authoritative nameservers."
            return []
        except dns.exception.Timeout:
            record_statuses[key] = "timeout"
            errors[key] = f"{qtype} query timed out after {DNS_TIMEOUT}s."
            return []
        except Exception as exc:
            record_statuses[key] = "error"
            errors[key] = f"{qtype} lookup failed: {exc}"
            return []

    a_records = _query(target, "A", "A")
    aaaa_records = _query(target, "AAAA", "AAAA")
    mx_records = _query(target, "MX", "MX")
    ns_records = _query(target, "NS", "NS")
    txt_records = _query(target, "TXT", "TXT")
    dmarc_raw = _query(f"_dmarc.{target}", "TXT", "DMARC")

    has_spf = any("v=spf1" in t.lower() for t in txt_records)
    dmarc_record = next((t for t in dmarc_raw if "v=dmarc1" in t.lower()), None)
    has_dmarc = dmarc_record is not None

    status_vals = set(record_statuses.values())
    if "ok" in status_vals:
        overall_status = "partial" if ("timeout" in status_vals or "error" in status_vals) else "ok"
    elif "not_found" in status_vals:
        overall_status = "not_found"
    elif "timeout" in status_vals:
        overall_status = "timeout"
    elif "error" in status_vals:
        overall_status = "error"
    else:
        overall_status = "no_records"

    overall_error = None
    if overall_status == "not_found":
        overall_error = f"Domain {target} did not resolve (NXDOMAIN)."
    elif overall_status == "timeout":
        overall_error = f"DNS lookup timed out after {DNS_TIMEOUT}s."
    elif overall_status in {"error", "partial"} and errors:
        overall_error = "; ".join(f"{k}: {v}" for k, v in errors.items())

    result = {
        "queried_domain": target,
        "status": overall_status,
        "error": overall_error,
        "a_records": a_records,
        "aaaa_records": aaaa_records,
        "mx_records": mx_records,
        "ns_records": ns_records,
        "txt_records": txt_records,
        "has_spf": has_spf,
        "has_dmarc": has_dmarc,
        "dmarc_record": dmarc_record,
        "record_statuses": record_statuses,
        "errors": errors,
        "lookup_time_ms": round((time.perf_counter() - t0) * 1000, 2),
        "cached": False,
    }
    if overall_status in {"ok", "not_found", "no_records"}:
        _cache_set(_dns_cache, target, result)
    return result
