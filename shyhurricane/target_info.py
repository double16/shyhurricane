import ipaddress
from typing import Optional, Iterable, List
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field
from tldextract import tldextract

from shyhurricane.utils import urlparse_ext, extract_domain, filter_hosts_and_addresses, query_to_netloc


def _authority_host(host: str) -> str:
    """Return a host suitable for an authority, bracketing IPv6 literals."""
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


def _netloc_for(host: str, port: Optional[int]) -> Optional[str]:
    """Build a bracketed netloc for a host/port pair, or None without a port."""
    if not host:
        return None
    if port is None:
        return None
    return f"{_authority_host(host)}:{port}"


def _bracket_netloc(netloc: str) -> str:
    """Bracket an unbracketed IPv6 authority (with or without a port)."""
    if netloc.startswith("["):
        return netloc
    host, sep, port = netloc.rpartition(":")
    if sep and port.isdigit():
        try:
            if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
                return f"[{host}]:{port}"
        except ValueError:
            pass
    try:
        if isinstance(ipaddress.ip_address(netloc), ipaddress.IPv6Address):
            return f"[{netloc}]"
    except ValueError:
        pass
    return netloc


class TargetInfo(BaseModel):
    url: Optional[str] = Field(default="URL")
    netloc: Optional[str] = Field(default="host:port")
    host: str = Field(default="host")
    port: Optional[int] = Field(default="port")
    domain: str = Field(default="domain")

    def to_url(self) -> str:
        if self.url:
            return self.url
        scheme = "https" if self.port and self.port % 1000 == 443 else "http"
        if self.netloc:
            return f"{scheme}://{_bracket_netloc(self.netloc)}"
        host = self.host or self.domain
        if tldextract.extract(host, include_psl_private_domains=False).top_domain_under_public_suffix:
            scheme = "https"
        else:
            scheme = "http"
        return f"{scheme}://{_authority_host(host)}"

    def with_port(self, new_port: int) -> "TargetInfo":
        netloc = _netloc_for(self.host, new_port)
        url = self.url
        if url and netloc:
            parsed = urlsplit(url)
            authority = netloc
            if "@" in parsed.netloc:
                authority = f"{parsed.netloc.rsplit('@', 1)[0]}@{netloc}"
            url = urlunsplit((parsed.scheme, authority, parsed.path, parsed.query, parsed.fragment))
        return TargetInfo(
            url=url,
            netloc=netloc,
            host=self.host,
            port=new_port,
            domain=self.domain,
        )


def _has_explicit_zero_port(target: str) -> bool:
    """Return True when a trailing decimal zero is an explicit port, not a host group.

    A trailing ``:0`` is a port when the part before it is a hostname or IPv4
    address, a bracketed IPv6 literal, or a valid unbracketed IPv6 prefix
    (mirroring the legacy ``host:port`` split). A bare IPv6 address whose
    prefix before the final group is not itself a valid address, such as
    ``1:2:3:4:5:6:7:0``, is a host, not a host with a zero port.
    """
    host_part, sep, port_part = target.rpartition(":")
    if not sep or not port_part.isdigit() or int(port_part) != 0 or not host_part:
        return False
    if host_part.startswith("[") and host_part.endswith("]"):
        try:
            ipaddress.ip_address(host_part[1:-1])
            return True
        except ValueError:
            return False
    try:
        if isinstance(ipaddress.ip_address(host_part), ipaddress.IPv6Address):
            return True
    except ValueError:
        pass
    return ":" not in host_part


def parse_target_info(target: str) -> TargetInfo:
    """
    Parse a target info string. Maybe a URL, host, host:port, or domain.
    :exception: ValueError if malformed
    """
    try:
        if "://" in target:
            url_parsed = urlparse_ext(target)
            if url_parsed.hostname:
                return TargetInfo(
                    url=target,
                    netloc=url_parsed.netloc,
                    host=url_parsed.hostname,
                    port=url_parsed.port,
                    domain=extract_domain(url_parsed.hostname),
                )
    except ValueError:
        pass

    # Reject an explicit zero port here, before the bare-IP fallback below
    # could re-accept a form such as "::1:0" as a host. query_to_netloc
    # stays host-scoped for port 0 so inventory queries are not widened.
    if _has_explicit_zero_port(target):
        raise ValueError()

    if target.startswith("[") and target.endswith("]"):
        try:
            if isinstance(ipaddress.ip_address(target[1:-1]), ipaddress.IPv6Address):
                host = target[1:-1]
                return TargetInfo(url=None, netloc=None, host=host, port=None, domain=extract_domain(host))
        except ValueError:
            pass

    # Bare IPv6, but a final decimal group after a valid IPv6 host is a port
    # (legacy "::1:8080" means host "::1", port 8080), so defer those.
    host_part, sep, port_part = target.rpartition(":")
    try:
        if not (
            sep and port_part.isdigit() and isinstance(ipaddress.ip_address(host_part), ipaddress.IPv6Address)
        ) and isinstance(ipaddress.ip_address(target), ipaddress.IPv6Address):
            return TargetInfo(url=None, netloc=None, host=target, port=None, domain=extract_domain(target))
    except ValueError:
        pass

    host, port = query_to_netloc(target)
    if host and filter_hosts_and_addresses([host]):
        return TargetInfo(
            url=None,
            netloc=_netloc_for(host, port),
            host=host,
            port=port,
            domain=extract_domain(host),
        )

    if filter_hosts_and_addresses([target]):
        return TargetInfo(
            url=None,
            netloc=None,
            host=target,
            port=None,
            domain=extract_domain(target),
        )

    raise ValueError()


def filter_targets_str(targets: Iterable[str]) -> List[str]:
    result = []
    for target_in in targets:
        try:
            parse_target_info(target_in)
            result.append(target_in)
        except ValueError:
            pass
    return result


def filter_targets_query(query: str) -> List[str]:
    result = []
    for part in query.split():
        # check for end of sentence
        if part[-1] in ['.', '!', '?', ':', ';']:
            part = part[:-1]
        try:
            parse_target_info(part)
            result.append(part)
        except ValueError:
            pass
    return result
