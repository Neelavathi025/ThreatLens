"""ThreatLens — Lexical URL Feature Extraction (29 ML features + extended diagnostics)."""

from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import parse_qsl, urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "confirm",
    "bank", "account", "password", "signin", "suspend",
    "credential", "billing", "wallet", "recover", "unlock",
]

TOP_50_BRANDS = [
    "google", "youtube", "facebook", "amazon", "microsoft", "apple", "netflix", "paypal", "ebay", "twitter", "linkedin",
    "instagram", "yahoo", "whatsapp", "adobe", "bankofamerica", "chase", "wellsfargo", "citibank", "hsbc", "barclays",
    "alibaba", "aliexpress", "baidu", "tencent", "rakuten", "steam", "spotify", "dropbox", "github", "bitly",
    "blockchain", "coinbase", "binance", "discord", "zoom", "slack", "trello", "jira", "canva", "docusign",
    "salesforce", "oracle", "sap", "ibm", "cisco", "intel", "nvidia", "uber", "airbnb", "booking",
]

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
})

COMMON_TLDS = {
    "com": 1, "org": 2, "net": 3, "edu": 4, "gov": 5, "info": 6, "biz": 7, "io": 8, "me": 9, "tv": 10,
    "ru": 11, "de": 12, "br": 13, "uk": 14, "fr": 15, "it": 16, "pl": 17, "in": 18, "au": 19, "es": 20,
}

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "online", "zip", "mov"}
LOGIN_KEYWORDS = {"login", "signin", "verify", "secure", "account", "password"}
REDIRECT_PARAMS = {"redirect", "return", "next", "url="}

# Exact 29 features expected by legacy trained model.pkl artifacts
FEATURE_NAMES = [
    "url_length", "num_dots", "num_hyphens", "num_slashes", "num_at", "num_digits",
    "num_special", "has_ip_address", "has_https", "has_port", "subdomain_count",
    "domain_length", "path_length", "query_param_count", "has_hex_encoding",
    "entropy", "digit_ratio", "url_depth", "brand_impersonation_score",
    "typosquat_candidate", "suspicious_keyword_count", "tld_encoded",
    "has_suspicious_tld", "has_login_path", "domain_digit_ratio",
    "path_has_brand", "subdomain_is_brand", "has_redirect_param", "num_subdomains_gt3",
]

_BASE_ML_KEYWORDS = [
    "login", "verify", "secure", "update", "confirm",
    "bank", "account", "password", "signin", "suspend",
]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    total = float(len(s))
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def levenshtein_dist(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_dist(s2, s1)
    if not s2:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            current_row.append(
                min(previous_row[j + 1] + 1, current_row[j] + 1, previous_row[j] + (c1 != c2))
            )
        previous_row = current_row
    return previous_row[-1]


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def extract_features(url: str) -> dict[str, float]:
    """Extract the exact 29 numeric lexical features expected by trained ML models."""
    try:
        parsed = urlparse(url)
    except Exception:
        return {name: 0.0 for name in FEATURE_NAMES}

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    url_len = len(url)
    num_dots = url.count(".")
    num_hyphens = url.count("-")
    num_slashes = url.count("/")
    num_at = url.count("@")
    num_digits = sum(c.isdigit() for c in url)
    num_special = len(re.sub(r"[a-zA-Z0-9.\-/@?&=+%: _]", "", url))
    has_ip = 1.0 if _is_ip_literal(hostname) else 0.0
    has_https = 1.0 if parsed.scheme.lower() == "https" else 0.0
    has_port = 1.0 if parsed.port else 0.0

    host_parts = hostname.split(".") if hostname and has_ip == 0.0 else []
    subdomain_count = max(0, len(host_parts) - 2)
    domain_len = len(hostname)
    path_len = len(path)
    query_param_count = query.count("=")
    has_hex = 1.0 if re.search(r"%[0-9a-fA-F]{2}", url) else 0.0
    entropy = shannon_entropy(url)
    digit_ratio = num_digits / url_len if url_len > 0 else 0.0
    url_depth = path.count("/")

    clean_host = hostname[4:] if hostname.startswith("www.") else hostname
    domain_part = clean_host.split(".")[0] if clean_host else ""
    if domain_part in TOP_50_BRANDS or has_ip == 1.0:
        brand_impersonation_score = 0.0
        typosquat_candidate = 0.0
    else:
        min_dist = min((levenshtein_dist(domain_part, b) for b in TOP_50_BRANDS), default=999)
        brand_impersonation_score = min_dist / max(len(domain_part), 1)
        typosquat_candidate = 1.0 if min_dist in (1, 2) else 0.0

    suspicious_keyword_count = sum(1 for kw in _BASE_ML_KEYWORDS if kw in url.lower())
    tld = host_parts[-1] if len(host_parts) >= 2 else ""
    tld_encoded = float(COMMON_TLDS.get(tld, 0))
    has_suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0
    path_lower = path.lower()
    has_login_path = 1.0 if any(kw in path_lower for kw in LOGIN_KEYWORDS) else 0.0
    domain_only = host_parts[-2] if len(host_parts) >= 2 else hostname
    domain_digit_ratio = sum(c.isdigit() for c in domain_only) / len(domain_only) if domain_only else 0.0
    path_has_brand = 1.0 if any(b in path_lower and b not in domain_only for b in TOP_50_BRANDS) else 0.0
    subdomain_str = " ".join(host_parts[:-2]).lower() if len(host_parts) > 2 else ""
    subdomain_is_brand = 1.0 if any(b in subdomain_str for b in TOP_50_BRANDS) else 0.0
    has_redirect_param = 1.0 if any(rp in query.lower() for rp in REDIRECT_PARAMS) else 0.0
    num_subdomains_gt3 = 1.0 if subdomain_count > 3 else 0.0

    values = [
        url_len, num_dots, num_hyphens, num_slashes, num_at, num_digits,
        num_special, has_ip, has_https, has_port, subdomain_count,
        domain_len, path_len, query_param_count, has_hex,
        entropy, digit_ratio, url_depth, brand_impersonation_score,
        typosquat_candidate, suspicious_keyword_count, tld_encoded,
        has_suspicious_tld, has_login_path, domain_digit_ratio,
        path_has_brand, subdomain_is_brand, has_redirect_param, num_subdomains_gt3,
    ]
    return {name: float(val) for name, val in zip(FEATURE_NAMES, values)}


def extract_lexical_analysis(url: str) -> dict:
    """Extended lexical feature analysis used for explainability without altering ML vector shape."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    lower_url = url.lower()

    is_ip = _is_ip_literal(hostname)
    clean_host = hostname[4:] if hostname.startswith("www.") else hostname
    host_parts = [] if is_ip else [p for p in clean_host.split(".") if p]
    apex_domain = clean_host if is_ip else (".".join(host_parts[-2:]) if len(host_parts) >= 2 else clean_host)
    tld = "" if is_ip or len(host_parts) < 2 else host_parts[-1]
    subdomain_count = 0 if is_ip else max(0, len(host_parts) - 2)
    param_count = len(parse_qsl(query, keep_blank_values=True)) if query else 0

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]
    is_shortened = apex_domain in URL_SHORTENERS

    unusual_hostname_reasons: list[str] = []
    if is_ip:
        unusual_hostname_reasons.append("Numeric IP address used as hostname")
    if subdomain_count >= 3:
        unusual_hostname_reasons.append(f"Deep subdomain chain ({subdomain_count} subdomains)")
    if "--" in hostname and not hostname.startswith("xn--") and ".xn--" not in hostname:
        unusual_hostname_reasons.append("Consecutive hyphens in hostname")
    if "xn--" in hostname:
        unusual_hostname_reasons.append("Punycode/IDN encoded hostname")
    host_digits = sum(c.isdigit() for c in hostname)
    if not is_ip and hostname and (host_digits / len(hostname)) > 0.25:
        unusual_hostname_reasons.append("High digit ratio in hostname")
    if len(hostname) > 40:
        unusual_hostname_reasons.append(f"Unusually long hostname ({len(hostname)} chars)")

    suspicious_char_patterns: list[str] = []
    if "@" in url:
        suspicious_char_patterns.append("Contains '@' authority separator")
    if re.search(r"%25[0-9a-fA-F]{2}", url):
        suspicious_char_patterns.append("Double percent-encoding sequence")
    elif re.search(r"%[0-9a-fA-F]{2}", url):
        suspicious_char_patterns.append("Percent-encoded characters")
    if "//" in path:
        suspicious_char_patterns.append("Repeated '//' inside URL path")
    if url.count("-") >= 4:
        suspicious_char_patterns.append(f"Excessive hyphens ({url.count('-')})")
    if re.search(r"[^a-zA-Z0-9.\-/@?&=+%: _#]", url):
        suspicious_char_patterns.append("Uncommon special characters")

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "domain_length": len(apex_domain),
        "apex_domain": apex_domain,
        "tld": tld,
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "subdomain_count": subdomain_count,
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special": len(re.sub(r"[a-zA-Z0-9.\-/@?&=+%: _]", "", url)),
        "query_param_count": param_count,
        "suspicious_keywords": matched_keywords,
        "suspicious_keyword_count": len(matched_keywords),
        "has_ip_address": is_ip,
        "has_https": parsed.scheme.lower() == "https",
        "is_shortened_url": is_shortened,
        "has_suspicious_tld": tld in SUSPICIOUS_TLDS,
        "entropy": round(shannon_entropy(url), 4),
        "digit_ratio": round(sum(c.isdigit() for c in url) / max(len(url), 1), 4),
        "unusual_hostname_structure": len(unusual_hostname_reasons) > 0,
        "unusual_hostname_reasons": unusual_hostname_reasons,
        "suspicious_char_patterns": suspicious_char_patterns,
    }
