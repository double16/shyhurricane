import ipaddress
from typing import Annotated, Optional, TypeAlias
from urllib.parse import urlparse

import tldextract
from pydantic import Field

from shyhurricane.utils import urlparse_ext

RateLimitRequestsPerSecondField: TypeAlias = Optional[Annotated[int, Field(
    strict=True,
    ge=0,
    description=(
        "Maximum requests/second for this scan. A positive integer sets the limit; 0 disables "
        "the explicit limit (Katana uses a high ceiling of 3000 requests/second). Omitted or null uses 5 "
        "requests/second for public targets and preserves scanner defaults for non-public targets. "
        "Concurrent scans have separate budgets."
    ),
)]]


def _is_public_registrable_domain(s: str) -> bool:
    r = tldextract.extract(s, include_psl_private_domains=False)
    # Empty if invalid / not registrable (e.g., "co.uk", "localhost", "corp", IPs, unknown TLDs)
    return bool(r.top_domain_under_public_suffix)


def _is_numeric_ipv4_part(part: str) -> bool:
    if part[:2].lower() == "0x":
        return len(part) > 2 and all(
            character in "0123456789abcdefABCDEF" for character in part[2:]
        )
    return bool(part) and part.isascii() and part.isdigit()


def _looks_like_ipv4(host: str) -> bool:
    if not host or ":" in host:
        return False
    parts = host.split(".")
    return any(_is_numeric_ipv4_part(part) for part in parts) and all(
        _is_numeric_ipv4_part(part) or not part for part in parts
    )


def _parse_ipv4_part(part: str) -> int:
    if part[:2].lower() == "0x":
        return int(part, 16)
    if len(part) > 1 and part[0] == "0":
        return int(part, 8)
    return int(part, 10)


def _decode_inet_aton_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Decode an inet_aton-style IPv4 literal, or return None if it does not decode.

    Parts may be decimal, octal (leading ``0``), or hexadecimal (``0x``). The
    final part expands to the remaining bytes, so ``127.1`` is ``127.0.0.1``
    and ``2130706433`` is ``127.0.0.1``. Parts out of range are undecodable.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(not part for part in parts):
        return None
    try:
        values = [_parse_ipv4_part(part) for part in parts]
    except ValueError:
        return None
    if any(value > 255 for value in values[:-1]) or values[-1] >= 256 ** (5 - len(parts)):
        return None
    return ipaddress.IPv4Address(bytes(values[:-1]) + values[-1].to_bytes(5 - len(parts), "big"))


def _ip_is_global(host: str) -> Optional[bool]:
    """Return ``is_global`` for an IP literal, or None if ``host`` is not one.

    Alternate inet_aton encodings are decoded before classification.
    Undecodable IP-like literals fail toward limiting and count as public.
    """
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    if not _looks_like_ipv4(host):
        return None
    address = _decode_inet_aton_ipv4(host)
    return True if address is None else address.is_global


def _is_public_target(target: str) -> bool:
    result = _ip_is_global(target)
    if result is not None:
        return result
    url = target if "://" in target else f"http://{target}"
    try:
        hostname = urlparse_ext(url).hostname
    except ValueError:
        # urlparse_ext rejects some inet_aton-style hosts; recover only an
        # IP-like hostname, preserving the non-public result for other URLs.
        try:
            hostname = urlparse(url).hostname
        except ValueError:
            return False
        if not hostname:
            return False
        result = _ip_is_global(hostname)
        return result if result is not None else False
    if not hostname:
        return False
    result = _ip_is_global(hostname)
    if result is not None:
        return result
    return _is_public_registrable_domain(hostname)


def get_rate_limit_requests_per_second(target: str, override: Optional[int] = None) -> Optional[int]:
    """Resolve a per-scan limit without conflating explicit zero with an omitted limit."""
    if override is not None:
        if type(override) is not int or override < 0:
            raise ValueError("rate_limit_requests_per_second must be a non-negative integer or null")
        return override
    if not _is_public_target(target.strip()):
        return None
    return 5
