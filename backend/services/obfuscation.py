"""ThreatLens — URL Obfuscation Decoder."""

from __future__ import annotations

import re
import socket
from urllib.parse import unquote, urlparse

_HEX_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_DOUBLE_ENC_RE = re.compile(r"%25[0-9A-Fa-f]{2}")
_DECIMAL_IP_RE = re.compile(r"^(\d{7,12})$")
_HEX_IP_RE = re.compile(r"^0x([0-9a-fA-F]{8})$")
_OCTAL_IP_RE = re.compile(r"^0(\d+)\.0(\d+)\.0(\d+)\.0(\d+)$")


def _decode_ip_host(host: str) -> str | None:
    host = host.strip("[]")
    match = _DECIMAL_IP_RE.match(host)
    if match:
        try:
            return socket.inet_ntoa(int(match.group(1)).to_bytes(4, "big"))
        except Exception:
            pass

    match = _HEX_IP_RE.match(host)
    if match:
        try:
            return socket.inet_ntoa(int(match.group(1), 16).to_bytes(4, "big"))
        except Exception:
            pass

    match = _OCTAL_IP_RE.match(host)
    if match:
        try:
            parts = [int(g, 8) for g in match.groups()]
            if all(0 <= p <= 255 for p in parts):
                return ".".join(str(p) for p in parts)
        except Exception:
            pass

    return None


def _decode_punycode_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except Exception:
        return host


def _fully_decode_percent(url: str, max_passes: int = 5) -> tuple[str, int]:
    current = url
    for i in range(max_passes):
        decoded = unquote(current)
        if decoded == current:
            return decoded, i
        current = decoded
    return current, max_passes


def decode_url(url: str) -> dict:
    was_obfuscated = False
    techniques: list[str] = []

    has_double_enc = bool(_DOUBLE_ENC_RE.search(url))
    decoded_url, passes = _fully_decode_percent(url)
    if decoded_url != url:
        was_obfuscated = True
        if has_double_enc:
            techniques.append("double_percent_encoding")
        elif passes > 1:
            techniques.append("nested_percent_encoding")
        else:
            techniques.append("percent_encoding")
        url = decoded_url

    try:
        host = urlparse(url).hostname or ""
    except Exception:
        return {"decoded": url, "was_obfuscated": was_obfuscated, "techniques": techniques}

    decoded_ip = _decode_ip_host(host)
    if decoded_ip:
        was_obfuscated = True
        techniques.append("ip_obfuscation")
        url = url.replace(host, decoded_ip, 1)
        host = decoded_ip

    unicode_host = _decode_punycode_host(host)
    if unicode_host != host:
        was_obfuscated = True
        techniques.append("punycode_idna")
        url = url.replace(host, unicode_host, 1)

    return {"decoded": url, "was_obfuscated": was_obfuscated, "techniques": techniques}
