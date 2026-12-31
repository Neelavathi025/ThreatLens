"""ThreatLens — Composite Risk Score & Explainability Helpers."""

from __future__ import annotations


def compute_risk_score(
    label: str,
    confidence: float | None,
    cti: dict,
    age_days: int | None,
    typosquat_matches: list[str],
    prediction_available: bool = False,
) -> float:
    """
    When ML prediction is available:
      score = ml_component*0.5 + cti_hit*0.3 + age_penalty*0.1 + typosquat_hit*0.1
    When ML prediction is unavailable:
      computes evidence-only indicator score without inventing an ML probability.
    """
    harmful_labels = {"phishing", "malware", "defacement"}
    ml_component = 0.0
    if prediction_available and confidence is not None:
        ml_component = confidence if label in harmful_labels else confidence * 0.05

    cti_hit = 0.0
    vt = cti.get("virustotal", {})
    uh = cti.get("urlhaus", {})
    vt_malicious = vt.get("malicious", 0)
    if isinstance(vt_malicious, (int, float)) and vt_malicious > 0:
        cti_hit = min(vt_malicious / 10.0, 1.0)
    if uh.get("url_status") == "online":
        cti_hit = max(cti_hit, 0.9)
    if uh.get("query_status") == "is_listed":
        cti_hit = max(cti_hit, 0.7)

    age_penalty = 0.0
    if age_days is not None:
        if age_days <= 30:
            age_penalty = 1.0
        elif age_days <= 90:
            age_penalty = 0.8
        elif age_days <= 180:
            age_penalty = 0.5
        elif age_days <= 365:
            age_penalty = 0.2

    typosquat_hit = 1.0 if typosquat_matches else 0.0

    score = ml_component * 0.5 + cti_hit * 0.3 + age_penalty * 0.1 + typosquat_hit * 0.1
    return round(min(max(score, 0.0), 1.0), 4)


def build_indicators_and_reasons(
    lexical: dict,
    obf: dict,
    typosquat_matches: list[str],
    cti: dict,
    age_days: int | None,
    is_private: bool,
    is_idn: bool,
) -> tuple[list[dict], list[str]]:
    indicators: list[dict] = []
    reasons: list[str] = []

    if is_private:
        indicators.append({
            "category": "SSRF Protection",
            "signal": "Private or reserved host",
            "value": "External DNS/RDAP/CTI lookups skipped",
            "severity": "Warning",
        })
        reasons.append("Host points to a private, loopback, or reserved address; outbound lookups were blocked to prevent SSRF.")

    if obf.get("was_obfuscated"):
        tech = ", ".join(obf.get("techniques") or []) or "encoded URL"
        indicators.append({
            "category": "Obfuscation",
            "signal": "URL obfuscation detected",
            "value": tech,
            "severity": "High",
        })
        reasons.append(f"URL uses obfuscation techniques ({tech}).")

    if typosquat_matches:
        brands = ", ".join(typosquat_matches)
        indicators.append({
            "category": "Brand",
            "signal": "Typosquatting / combo-squatting match",
            "value": brands,
            "severity": "High",
        })
        reasons.append(f"Domain resembles known brand(s): {brands}.")

    if lexical.get("has_ip_address"):
        indicators.append({
            "category": "Hostname",
            "signal": "Raw IP address hostname",
            "value": "Numeric IP literal instead of domain",
            "severity": "High",
        })
        reasons.append("Hostname is an IP address rather than a registered domain name.")

    if is_idn:
        indicators.append({
            "category": "Hostname",
            "signal": "Internationalised domain name (IDN)",
            "value": "Contains punycode / non-ASCII labels",
            "severity": "Moderate",
        })
        reasons.append("Domain uses internationalised/punycode labels; verify against homograph impersonation.")

    if lexical.get("is_shortened_url"):
        indicators.append({
            "category": "Structure",
            "signal": "URL shortening service",
            "value": lexical.get("apex_domain") or "Known shortener",
            "severity": "Moderate",
        })
        reasons.append("URL uses a shortening service that masks the true destination.")

    if lexical.get("has_suspicious_tld"):
        indicators.append({
            "category": "Domain",
            "signal": "High-abuse TLD",
            "value": f".{lexical.get('tld', '')}",
            "severity": "Elevated",
        })
        reasons.append(f"Top-level domain .{lexical.get('tld', '')} is commonly abused in phishing campaigns.")

    if not lexical.get("has_https"):
        indicators.append({
            "category": "Protocol",
            "signal": "Missing HTTPS",
            "value": "Unencrypted HTTP scheme",
            "severity": "Moderate",
        })
        reasons.append("URL does not use HTTPS encryption.")

    if lexical.get("suspicious_keywords"):
        kws = ", ".join(lexical["suspicious_keywords"])
        indicators.append({
            "category": "Lexical",
            "signal": "Suspicious keywords",
            "value": kws,
            "severity": "Elevated" if len(lexical["suspicious_keywords"]) >= 2 else "Moderate",
        })
        reasons.append(f"URL contains credential or urgency keyword(s): {kws}.")

    for reason in lexical.get("unusual_hostname_reasons") or []:
        if "IP address" not in reason and "Punycode" not in reason:
            indicators.append({
                "category": "Hostname",
                "signal": "Unusual hostname structure",
                "value": reason,
                "severity": "Moderate",
            })
            reasons.append(reason + ".")

    for pattern in lexical.get("suspicious_char_patterns") or []:
        indicators.append({
            "category": "Lexical",
            "signal": "Suspicious character pattern",
            "value": pattern,
            "severity": "Elevated" if "@" in pattern or "Double" in pattern else "Moderate",
        })
        reasons.append(pattern + ".")

    if cti.get("virustotal", {}).get("malicious", 0) > 0:
        count = cti["virustotal"]["malicious"]
        indicators.append({
            "category": "CTI",
            "signal": "VirusTotal malicious detection",
            "value": f"{count} engine(s)",
            "severity": "Critical",
        })
        reasons.append(f"VirusTotal reported {count} malicious engine detection(s).")

    if cti.get("urlhaus", {}).get("query_status") == "is_listed":
        indicators.append({
            "category": "CTI",
            "signal": "URLHaus listing",
            "value": cti["urlhaus"].get("threat") or "Listed",
            "severity": "Critical",
        })
        reasons.append("URL is listed in abuse.ch URLHaus.")

    if age_days is not None and age_days <= 90:
        indicators.append({
            "category": "WHOIS",
            "signal": "Recently registered domain",
            "value": f"{age_days} days old",
            "severity": "Elevated",
        })
        reasons.append(f"Domain was registered only {age_days} day(s) ago.")

    if not reasons:
        reasons.append("No elevated lexical, structural, or impersonation indicators were detected.")

    return indicators, reasons
