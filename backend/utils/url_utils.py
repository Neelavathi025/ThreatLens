"""ThreatLens — URL Validation, Safe Normalisation & SSRF Protection Utilities."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlparse, urlunparse

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\ufeff]+")
_HAS_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_UNSAFE_SCHEME_RE = re.compile(r"^(javascript|data|file|ftp|vbscript|blob|about|mailto):", re.IGNORECASE)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def _strip_control_chars(raw: str) -> str:
    return _CONTROL_CHARS_RE.sub("", raw).strip()


def is_private_or_reserved_host(host: str) -> bool:
    """Return True if host resolves syntactically to loopback, private, link-local, or internal names."""
    clean = host.strip().strip("[]").lower().rstrip(".")
    if not clean:
        return True
    if clean in {"localhost", "localhost.localdomain"} or clean.endswith((".local", ".internal", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def validate_and_normalize_url(raw_url: str) -> dict:
    """
    Validate syntax, safely add https:// if scheme is missing, normalise IDN/punycode,
    and flag private/reserved hosts to prevent SSRF during downstream DNS/RDAP lookups.

    Raises ValueError for malformed or unsupported URLs.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    submitted = _strip_control_chars(raw_url)
    if not submitted:
        raise ValueError("URL must not be empty.")
    if len(submitted) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() for ch in submitted):
        raise ValueError("URL must not contain whitespace characters.")
    if _UNSAFE_SCHEME_RE.match(submitted):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    scheme_added = False
    candidate = submitted
    if not _HAS_SCHEME_RE.match(candidate):
        if "://" in candidate:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
        candidate = f"https://{candidate}"
        scheme_added = True

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("URL is missing a valid hostname.")

    raw_host = raw_host.rstrip(".")
    if not raw_host:
        raise ValueError("URL is missing a valid hostname.")

    # Check IP literal vs hostname + IDN handling
    is_ip = False
    ascii_host = raw_host.lower()
    unicode_host = raw_host.lower()
    is_idn = False

    try:
        ip_obj = ipaddress.ip_address(raw_host.strip("[]"))
        is_ip = True
        ascii_host = str(ip_obj)
        unicode_host = ascii_host
    except ValueError:
        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower()
            unicode_host = ascii_host.encode("ascii").decode("idna").lower()
            is_idn = ascii_host != unicode_host or "xn--" in ascii_host
        except Exception as exc:
            raise ValueError("Hostname contains invalid internationalised domain characters.") from exc

        if "." not in ascii_host and ascii_host != "localhost":
            raise ValueError("Hostname must include a valid domain and TLD.")
        if len(ascii_host) > 253:
            raise ValueError("Hostname exceeds maximum length of 253 characters.")
        labels = ascii_host.split(".")
        if ascii_host != "localhost" and any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
            raise ValueError("Hostname contains invalid characters or label formatting.")

    # Port validation
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port number.") from exc

    # Reconstruct normalized netloc (omit default ports 80/443)
    host_for_netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    userinfo = ""
    if parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo += f":{parsed.password}"
        userinfo += "@"

    include_port = port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    )
    netloc = f"{userinfo}{host_for_netloc}:{port}" if include_port else f"{userinfo}{host_for_netloc}"

    path = parsed.path or "/"
    normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
    is_private = is_private_or_reserved_host(ascii_host)

    return {
        "submitted_url": submitted,
        "normalized_url": normalized,
        "scheme": scheme,
        "scheme_added": scheme_added,
        "hostname": ascii_host,
        "unicode_hostname": unicode_host,
        "is_idn": is_idn,
        "is_ip": is_ip,
        "port": port,
        "path": path,
        "query": parsed.query or "",
        "query_params_count": len(parse_qsl(parsed.query, keep_blank_values=True)) if parsed.query else 0,
        "is_private_or_reserved": is_private,
    }


def extract_domain(url: str) -> str:
    """Return lowercase hostname from a URL with leading 'www.' stripped."""
    try:
        host = (urlparse(url).hostname or url).lower().rstrip(".")
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return url.lower()


def domain_part_only(domain: str) -> str:
    """Strip final TLD label: 'paypal.com' -> 'paypal'."""
    parts = domain.rsplit(".", 1)
    return parts[0] if len(parts) == 2 else domain


def registrable_domain(url: str) -> str:
    """Extract apex domain + TLD from a URL (leaves IP addresses intact)."""
    host = extract_domain(url)
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host
