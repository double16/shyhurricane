from urllib.parse import urlsplit

from mcp.server.mcpserver.exceptions import ToolError

from shyhurricane.utils import urlparse_ext


def require_http_url(url: str) -> str:
    """Return ``url`` as an HTTP or HTTPS URL, rejecting other schemes.

    Valid http/https URLs are returned unchanged (stripped). Bare hosts such
    as ``example.com``, ``example.com:8080/path`` or a bracketed IPv6 host are
    normalized to ``http://`` URLs. Inputs with a non-HTTP scheme (``file:``,
    ``ftp:``, ...) and malformed inputs raise ToolError.
    """
    candidate = url.strip()
    try:
        has_scheme = bool(urlsplit(candidate).scheme)
        if has_scheme:
            # urlsplit reports a bare ``host:port`` as a scheme (for example
            # ``example.com:8080`` yields scheme ``example.com``). A numeric
            # segment after the first colon, up to any path, query, or
            # fragment, is a port, so treat such candidates as bare hosts.
            _, _, remainder = candidate.partition(":")
            port = remainder
            for delimiter in "/?#":
                port = port.split(delimiter, 1)[0]
            has_scheme = not port.isdigit()
    except ValueError as error:
        raise ToolError("url must be a valid HTTP or HTTPS URL with a valid port") from error
    if not has_scheme:
        candidate = f"http://{candidate}"
    try:
        parsed = urlparse_ext(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Unsupported scheme")
    except ValueError as error:
        raise ToolError("url must be a valid HTTP or HTTPS URL with a valid port") from error
    return candidate
