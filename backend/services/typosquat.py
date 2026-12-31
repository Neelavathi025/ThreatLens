"""ThreatLens — Typosquatting & Combo-Squatting Detection."""

from __future__ import annotations

import re

try:
    import Levenshtein  # type: ignore[import-not-found]

    def _distance(a: str, b: str) -> int:
        return Levenshtein.distance(a, b)
except ImportError:
    def _distance(a: str, b: str) -> int:
        if len(a) < len(b):
            return _distance(b, a)
        if not b:
            return len(a)
        prev = list(range(len(b) + 1))
        for i, c1 in enumerate(a):
            curr = [i + 1]
            for j, c2 in enumerate(b):
                curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
            prev = curr
        return prev[-1]

TOP_BRANDS: list[str] = [
    "google", "facebook", "apple", "microsoft", "amazon",
    "paypal", "netflix", "twitter", "instagram", "linkedin",
    "youtube", "yahoo", "reddit", "wikipedia", "ebay",
    "github", "dropbox", "spotify", "zoom", "slack",
    "adobe", "salesforce", "shopify", "wordpress", "twitch",
    "tiktok", "pinterest", "snapchat", "discord", "whatsapp",
    "office", "outlook", "skype", "bing", "live",
    "bankofamerica", "chase", "wellsfargo", "citibank", "capitalone",
    "americanexpress", "visa", "mastercard", "hsbc", "barclays",
    "steam", "roblox", "cloudflare", "godaddy", "namecheap",
]

_HOMOGLYPH_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a"})


def detect_typosquatting(domain: str) -> list[str]:
    """Detect full-domain typosquats, hyphen/dot combo-squat tokens, and digit homoglyphs."""
    target = domain.lower().strip()
    if not target:
        return []

    tokens = [tok for tok in re.split(r"[-_.]+", target) if len(tok) >= 4]
    candidates = list(dict.fromkeys([target, *tokens]))
    matches: set[str] = set()

    for brand in TOP_BRANDS:
        if target == brand:
            continue
        for candidate in candidates:
            if candidate == brand:
                matches.add(brand)
                continue
            if abs(len(candidate) - len(brand)) <= 2 and _distance(candidate, brand) <= 2:
                matches.add(brand)
                continue
            normalized = candidate.translate(_HOMOGLYPH_MAP)
            if normalized != candidate and (
                normalized == brand
                or (abs(len(normalized) - len(brand)) <= 1 and _distance(normalized, brand) <= 1)
            ):
                matches.add(brand)

    return sorted(matches)
