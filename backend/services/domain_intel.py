"""ThreatLens — Domain Risk Indicator Analysis & Correlation-Aware Enrichment Summary."""

from __future__ import annotations

import ipaddress
from typing import Any

from backend.services.typosquat import detect_typosquatting
from backend.utils.url_utils import domain_part_only, is_private_or_reserved_host, validate_and_normalize_url

try:
    from ml.features import SUSPICIOUS_TLDS
except ImportError:
    SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "online", "zip", "mov"}

# Correlation group maximum caps prevent double-counting correlated signals.
GROUP_CAPS: dict[str, float] = {
    "domain_age": 0.15,
    "dns_resolution": 0.12,
    "dns_mail_auth": 0.04,
    "dns_config": 0.15,
    "brand_structure": 0.20,
    "whois_availability": 0.0,
}


def validate_domain_input(raw_input: str) -> dict[str, Any]:
    """Validate either a bare domain or a full URL and return normalized hostname metadata."""
    validated = validate_and_normalize_url(raw_input)
    hostname = validated["hostname"]
    is_ip = bool(validated["is_ip"])
    is_private = bool(validated["is_private_or_reserved"])

    parts = [] if is_ip else hostname.split(".")
    apex_domain = hostname if is_ip else (".".join(parts[-2:]) if len(parts) >= 2 else hostname)
    tld = "" if is_ip or len(parts) < 2 else parts[-1]
    subdomain_count = 0 if is_ip else max(0, len(parts) - 2)

    return {
        "submitted_input": validated["submitted_url"],
        "domain": hostname,
        "unicode_domain": validated["unicode_hostname"],
        "apex_domain": apex_domain,
        "tld": tld,
        "subdomain_count": subdomain_count,
        "is_idn": bool(validated["is_idn"]),
        "is_ip": is_ip,
        "is_private_or_reserved": is_private,
    }


def _contains_private_ip(ip_list: list[str]) -> list[str]:
    flagged: list[str] = []
    for raw in ip_list or []:
        try:
            ip = ipaddress.ip_address(str(raw).strip("[]"))
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
                flagged.append(str(ip))
        except ValueError:
            continue
    return flagged


def analyze_domain_risk(
    domain_meta: dict[str, Any],
    dns_info: dict[str, Any],
    whois_info: dict[str, Any],
    ml_layer: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate domain risk indicators across DNS, WHOIS/RDAP, and domain structure.

    Rules enforced:
    - Never classifies a domain as malicious based on a single indicator alone.
    - Separates lexical/structural signals, ML probability, and enrichment findings.
    - Caps correlated indicator groups to prevent double-counting.
    - Frames missing WHOIS or missing MX/SPF/DMARC as contextual, never proof of malice.
    """
    domain = domain_meta["domain"]
    apex = domain_meta["apex_domain"]
    tld = domain_meta["tld"]
    is_private = bool(domain_meta["is_private_or_reserved"])
    is_ip = bool(domain_meta["is_ip"])
    is_idn = bool(domain_meta["is_idn"])

    indicators: list[dict[str, Any]] = []
    group_raw: dict[str, float] = {k: 0.0 for k in GROUP_CAPS}

    def add_indicator(
        layer: str,
        category: str,
        signal: str,
        value: str,
        severity: str,
        correlation_group: str,
        raw_weight: float,
        explanation: str,
    ) -> None:
        group_raw[correlation_group] = group_raw.get(correlation_group, 0.0) + raw_weight
        indicators.append({
            "layer": layer,
            "category": category,
            "signal": signal,
            "value": value,
            "severity": severity,
            "correlation_group": correlation_group,
            "raw_weight": round(raw_weight, 4),
            "explanation": explanation,
        })

    # ── 1. Lexical / Structural domain indicators ─────────────────────────────
    typosquat_matches: list[str] = []
    if not is_ip and not is_private:
        clean_apex = apex[4:] if apex.startswith("www.") else apex
        typosquat_matches = detect_typosquatting(domain_part_only(clean_apex))

    if typosquat_matches:
        add_indicator(
            layer="lexical",
            category="Brand Impersonation",
            signal="Typosquatting / combo-squatting match",
            value=", ".join(typosquat_matches),
            severity="High",
            correlation_group="brand_structure",
            raw_weight=0.14,
            explanation="Domain label closely resembles a known high-value brand name.",
        )

    if tld and tld in SUSPICIOUS_TLDS:
        add_indicator(
            layer="lexical",
            category="Domain Structure",
            signal="High-abuse TLD",
            value=f".{tld}",
            severity="Moderate",
            correlation_group="brand_structure",
            raw_weight=0.06,
            explanation="This TLD is statistically over-represented in phishing feeds; not malicious on its own.",
        )

    if is_idn:
        add_indicator(
            layer="lexical",
            category="Domain Structure",
            signal="Internationalised domain name (IDN)",
            value=f"{domain} ({domain_meta.get('unicode_domain', domain)})",
            severity="Moderate",
            correlation_group="brand_structure",
            raw_weight=0.05,
            explanation="Punycode/non-ASCII labels can legitimately represent local languages or be abused for lookalike spoofing.",
        )

    if is_ip:
        add_indicator(
            layer="lexical",
            category="Domain Structure",
            signal="Raw IP address literal",
            value=domain,
            severity="Elevated",
            correlation_group="brand_structure",
            raw_weight=0.08,
            explanation="Numeric IP hostnames bypass domain registration metadata and are unusual for standard websites.",
        )

    sub_count = int(domain_meta.get("subdomain_count", 0))
    if sub_count >= 3:
        add_indicator(
            layer="lexical",
            category="Domain Structure",
            signal="Deep subdomain hierarchy",
            value=f"{sub_count} subdomain level(s)",
            severity="Moderate",
            correlation_group="brand_structure",
            raw_weight=0.04,
            explanation="Excessive subdomain nesting can obscure the true registrable apex domain.",
        )

    # ── 2. WHOIS / RDAP registration indicators ───────────────────────────────
    whois_status = whois_info.get("status", "unavailable")
    age_days = whois_info.get("age_days")
    if is_private:
        add_indicator(
            layer="enrichment",
            category="SSRF Protection",
            signal="Private or reserved host blocked",
            value=domain,
            severity="Info",
            correlation_group="whois_availability",
            raw_weight=0.0,
            explanation="External DNS and WHOIS/RDAP lookups were skipped because the host targets a private, loopback, or reserved address.",
        )
    elif whois_status == "ok" and isinstance(age_days, int):
        if age_days <= 30:
            add_indicator(
                layer="enrichment",
                category="WHOIS / RDAP",
                signal="Newly registered domain",
                value=f"{age_days} day(s) old",
                severity="Elevated",
                correlation_group="domain_age",
                raw_weight=0.15,
                explanation="Domains registered within the last 30 days carry higher uncertainty until reputation is established.",
            )
        elif age_days <= 90:
            add_indicator(
                layer="enrichment",
                category="WHOIS / RDAP",
                signal="Recently registered domain",
                value=f"{age_days} day(s) old",
                severity="Moderate",
                correlation_group="domain_age",
                raw_weight=0.10,
                explanation="Domain is under 90 days old; corroborate with lexical and threat-feed evidence.",
            )
        elif age_days <= 365:
            add_indicator(
                layer="enrichment",
                category="WHOIS / RDAP",
                signal="Young domain (< 1 year)",
                value=f"{age_days} day(s) old",
                severity="Low",
                correlation_group="domain_age",
                raw_weight=0.04,
                explanation="Domain has less than one year of registration history.",
            )
    elif not is_ip:
        add_indicator(
            layer="enrichment",
            category="WHOIS / RDAP",
            signal="Registration information unavailable",
            value=whois_status,
            severity="Info",
            correlation_group="whois_availability",
            raw_weight=0.0,
            explanation=(
                whois_info.get("error")
                or "WHOIS/RDAP registration details could not be retrieved; absence of data is inconclusive and adds no penalty."
            ),
        )

    # ── 3. DNS infrastructure & configuration indicators ──────────────────────
    dns_status = dns_info.get("status", "unavailable")
    a_records = dns_info.get("a_records") or []
    aaaa_records = dns_info.get("aaaa_records") or []
    mx_records = dns_info.get("mx_records") or []
    ns_records = dns_info.get("ns_records") or []
    has_spf = bool(dns_info.get("has_spf"))
    has_dmarc = bool(dns_info.get("has_dmarc"))

    if not is_private and not is_ip:
        if dns_status == "not_found":
            add_indicator(
                layer="enrichment",
                category="DNS Resolution",
                signal="Domain does not resolve (NXDOMAIN)",
                value="No DNS zone returned",
                severity="Moderate",
                correlation_group="dns_resolution",
                raw_weight=0.08,
                explanation="The domain does not currently exist in DNS (parked, lapsed, or invalid hostname).",
            )
        elif dns_status in {"ok", "partial", "no_records"} and not a_records and not aaaa_records:
            add_indicator(
                layer="enrichment",
                category="DNS Resolution",
                signal="Missing A and AAAA records",
                value="No IPv4 or IPv6 host records",
                severity="Low",
                correlation_group="dns_resolution",
                raw_weight=0.05,
                explanation="No web-address records (A/AAAA) were returned; the domain may not host active web services.",
            )

        private_resolved = _contains_private_ip(a_records) + _contains_private_ip(aaaa_records)
        if private_resolved:
            add_indicator(
                layer="enrichment",
                category="DNS Configuration",
                signal="Resolves to private/reserved IP",
                value=", ".join(private_resolved[:4]),
                severity="High",
                correlation_group="dns_config",
                raw_weight=0.15,
                explanation="Public domain resolves to a non-public address range (possible split-horizon DNS or DNS rebinding risk).",
            )

        if ns_records and len(ns_records) == 1:
            add_indicator(
                layer="enrichment",
                category="DNS Configuration",
                signal="Single authoritative nameserver",
                value=ns_records[0],
                severity="Low",
                correlation_group="dns_config",
                raw_weight=0.03,
                explanation="Standard resilient domains typically configure two or more authoritative nameservers.",
            )

        if len(a_records) >= 8:
            add_indicator(
                layer="enrichment",
                category="DNS Configuration",
                signal="Unusually high IPv4 record count",
                value=f"{len(a_records)} A records",
                severity="Low",
                correlation_group="dns_config",
                raw_weight=0.03,
                explanation="Large A-record pools occur on major CDNs as well as rotating fast-flux infrastructure.",
            )

        if dns_status in {"ok", "partial"}:
            if not mx_records:
                add_indicator(
                    layer="enrichment",
                    category="DNS Mail & Auth",
                    signal="No MX mail records",
                    value="Not configured",
                    severity="Info",
                    correlation_group="dns_mail_auth",
                    raw_weight=0.01,
                    explanation="Domains without email often omit MX records; contextual only and capped inside dns_mail_auth.",
                )
            if not has_spf:
                add_indicator(
                    layer="enrichment",
                    category="DNS Mail & Auth",
                    signal="Missing SPF record",
                    value="No v=spf1 TXT record",
                    severity="Info",
                    correlation_group="dns_mail_auth",
                    raw_weight=0.015,
                    explanation="SPF helps prevent sender spoofing; correlated with DMARC/MX and capped to avoid double-counting.",
                )
            if not has_dmarc:
                add_indicator(
                    layer="enrichment",
                    category="DNS Mail & Auth",
                    signal="Missing DMARC record",
                    value="No _dmarc v=DMARC1 TXT record",
                    severity="Info",
                    correlation_group="dns_mail_auth",
                    raw_weight=0.015,
                    explanation="DMARC is recommended for email authentication; correlated with SPF/MX and capped to avoid double-counting.",
                )

    # ── 4. Correlation-capped contribution breakdown (no double-counting) ─────
    present_groups = {i["correlation_group"] for i in indicators}
    contribution_breakdown: list[dict[str, Any]] = []
    capped_total = 0.0
    for group, cap in GROUP_CAPS.items():
        raw = round(group_raw.get(group, 0.0), 4)
        applied = round(min(raw, cap), 4)
        capped_total += applied
        if raw > 0 or group in present_groups or group in {"domain_age", "dns_config"}:
            contribution_breakdown.append({
                "group": group,
                "raw_sum": raw,
                "cap": cap,
                "applied_contribution": applied,
                "capped": raw > cap,
            })

    enrichment_score = round(min(max(capped_total, 0.0), 1.0), 4)
    elevated_indicators = [i for i in indicators if i["severity"] in {"Moderate", "Elevated", "High", "Critical"}]
    distinct_elevated_groups = {i["correlation_group"] for i in elevated_indicators}

    # Anti-single-indicator rule: never declare a domain malicious on 1 indicator alone
    if is_private:
        assessment = "ssrf_blocked"
        assessment_summary = "External enrichment skipped because the host targets a private, loopback, or reserved network."
    elif len(distinct_elevated_groups) == 0:
        if whois_status != "ok" and dns_status not in {"ok", "partial"}:
            assessment = "insufficient_evidence"
            assessment_summary = "Insufficient DNS/WHOIS telemetry to assess domain risk; no structural red flags observed."
        else:
            assessment = "low_risk_signals"
            assessment_summary = "No elevated structural, DNS, or registration risk indicators observed."
    elif len(distinct_elevated_groups) == 1:
        assessment = "single_indicator_inconclusive"
        assessment_summary = (
            "One indicator group was triggered. Per ThreatLens policy, a domain is never classified as malicious from a single indicator alone."
        )
    elif enrichment_score >= 0.30:
        assessment = "elevated_risk_indicators"
        assessment_summary = (
            f"{len(distinct_elevated_groups)} independent indicator groups elevated. Corroborate with ML classification and threat feeds."
        )
    else:
        assessment = "mixed_indicators"
        assessment_summary = (
            f"{len(distinct_elevated_groups)} independent indicator groups observed with modest combined weight."
        )

    ml_info = ml_layer or {
        "prediction_available": False,
        "label": "unknown",
        "confidence": None,
        "status": "Domain enrichment operates independently; run URL Scanner when a trained ML model is loaded.",
    }

    return {
        "assessment": assessment,
        "assessment_summary": assessment_summary,
        "single_indicator_verdict_prevented": True,
        "distinct_elevated_groups": len(distinct_elevated_groups),
        "domain_enrichment_score": enrichment_score,
        "bayesian_status": "not_calibrated",
        "bayesian_note": "Empirical Bayesian posterior requires calibrated priors P(Y) and likelihoods P(X|Y) from a labeled training run.",
        "typosquat_matches": typosquat_matches,
        "indicators": indicators,
        "contribution_breakdown": contribution_breakdown,
        "layers": {
            "lexical_layer": {
                "indicator_count": sum(1 for i in indicators if i["layer"] == "lexical"),
                "indicators": [i for i in indicators if i["layer"] == "lexical"],
            },
            "ml_layer": ml_info,
            "enrichment_layer": {
                "indicator_count": sum(1 for i in indicators if i["layer"] == "enrichment"),
                "indicators": [i for i in indicators if i["layer"] == "enrichment"],
            },
        },
    }
