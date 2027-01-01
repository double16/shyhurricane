import base64
import datetime
import ipaddress
import json
import logging
import os
import re
import time
from itertools import islice, zip_longest
from pathlib import Path
from typing import Any, AsyncGenerator, Dict, Iterable, List, Optional, Tuple, Type, Union
from urllib.parse import ParseResult, urlparse
from zoneinfo import ZoneInfo

import torch
import validators
from bs4 import BeautifulSoup, SoupStrainer
from haystack import Document
from mcp import Resource
from mcp.types import TextResourceContents
from pydantic import BaseModel, Field, ValidationError
from tldextract import tldextract

from shyhurricane.result_pages import Pagination

logger = logging.getLogger(__name__)


class TextResourcePagedContents(TextResourceContents):
    total_length: int = Field(description="The total length of the resource")
    offset: int = Field(description="Offset into the resource of this content")


class TextResourcePartialContents(TextResourcePagedContents):
    has_more: bool = Field(description="Whether there is more content after this offset")


class HttpResource(BaseModel):
    """
    This is the response from an HTTP request. Several important attributes of the request are present, including the URL,
    the HTTP method, the response code (status_code).

    The "contents" field has the resource content if the tool provides the full content. The "resource" field has the
    content metadata and a URI that can be used to fetch the content.
    """
    pagination: Pagination | None = None
    score: Optional[float] = Field(description="Matching score, higher is better")
    url: str = Field(description="The URL for the HTTP resource")
    host: str = Field(description="The hostname of the HTTP server")
    port: int = Field(description="The port of the HTTP server")
    domain: str = Field(description="The domain name of the HTTP server, built from the hostname")
    status_code: int = Field(description="The HTTP status code for the response")
    method: str = Field(description="The HTTP method that was used to request the resource")
    resource: Optional[Resource] = Field(description="A link to the resource content")
    contents: Optional[TextResourcePagedContents | TextResourceContents] = Field(
        description="Saved preview content; navigate using pagination.next_page_token"
    )
    response_headers: Optional[Dict[str, str]] = Field(description="The HTTP response headers")

    @classmethod
    def from_doc(
        cls, doc: Document, resource: Optional[Resource] = None, contents: Optional[TextResourceContents] = None
    ) -> "HttpResource":
        try:
            response_headers = json.loads(doc.meta.get("response_headers", "{}"))
        except json.decoder.JSONDecodeError:
            response_headers = None

        return cls(
            score=doc.score or 100,
            url=doc.meta['url'],
            host=doc.meta.get('host', ''),
            port=doc.meta.get('port', 0),
            domain=doc.meta.get('domain', ''),
            status_code=doc.meta.get('status_code', 200),
            method=doc.meta.get('http_method', ''),
            resource=resource,
            contents=contents,
            response_headers=response_headers,
        )


class HttpResourceOffset(HttpResource):
    contents: Optional[TextResourcePartialContents | TextResourceContents] = Field(
        description="Indexed content; continue using character offsets when contents.has_more is true"
    )


SCHEME_TO_PORT = {
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
    "ftp": 21,
    "ftps": 990,
    "ssh": 22,
    "sftp": 22,
    "ldap": 389,
    "ldaps": 636,
    "smtp": 25,
    "smtps": 465,
    "imap": 143,
    "imaps": 993,
    "pop3": 110,
    "pop3s": 995,
}

def urlparse_ext(url: str) -> ParseResult:
    # urlparse does not do validation, so we need to add our own
    url = url.strip()

    try:
        if not validators.url(url,
                              skip_ipv4_addr=False,
                              skip_ipv6_addr=False,
                              simple_host=True,
                              strict_query=False,
                              consider_tld=False,
                              ):
            raise ValueError()
    except ValidationError as ve:
        raise ValueError(ve)

    url_parsed = urlparse(url, 'http')
    if not url_parsed.netloc:
        raise ValueError()
    if url_parsed.port:
        port = url_parsed.port
    else:
        port = SCHEME_TO_PORT.get(url_parsed.scheme, -1)
    if port < 0 or port > 65535:
        netloc = url_parsed.hostname
    elif ":" in (url_parsed.hostname or ""):
        # IPv6 address (bracketed in the URL even when userinfo precedes it)
        netloc = f"[{url_parsed.hostname}]:{port}"
    else:
        netloc = f"{url_parsed.hostname}:{port}"
    return ParseResult(
        scheme=url_parsed.scheme,
        netloc=netloc,
        params=url_parsed.params,
        path=url_parsed.path,
        query=url_parsed.query,
        fragment=url_parsed.fragment
    )


def extract_domain(hostname: str) -> Optional[str]:
    if not hostname:
        return None
    try:
        if ipaddress.ip_address(hostname):
            return ""
    except ValueError:
        pass
    domain = tldextract.extract(hostname, include_psl_private_domains=True).top_domain_under_public_suffix
    if not domain:
        return '.'.join(hostname.split(".")[-2:])
    return domain


async def read_last_text_bytes(file, max_bytes=1024, encoding='utf-8') -> str:
    size = await file.tell()
    to_read = min(size, max_bytes)
    await file.seek(size - to_read, 0)
    chunk = await file.read(to_read)
    return chunk.decode(encoding, errors="ignore")


def parse_http_request(request_text):
    lines = request_text.splitlines()
    headers = {}
    body_lines = []
    response_lines = []
    in_headers = True
    method, path, http_version = None, None, None

    for i, line in enumerate(lines):
        if i == 0:
            # Request line
            try:
                method, path, http_version = line.strip().split()
            except ValueError:
                pass  # Malformed request line
            continue

        if len(response_lines) > 0:
            response_lines.append(line)
        elif in_headers:
            if line.strip() == "":
                in_headers = False
                continue
            key, sep, value = line.partition(":")
            if sep:
                key = key.strip().title()
                value = value.strip()
                if key in headers:
                    if isinstance(headers[key], list):
                        headers[key].append(value)
                    else:
                        headers[key] = ', '.join([headers[key], value])
                else:
                    headers[key] = value
        elif line.startswith("HTTP/"):
            # start of response
            response_lines.append(line)
        else:
            body_lines.append(line)

    body = "\n".join(body_lines)
    response = "\n".join(response_lines)
    return method, path, http_version, headers, body, response


def parse_http_response(response_text) -> Tuple[
    Optional[int],
    Dict[str, Union[str, list[str]]],
    str]:
    lines = response_text.splitlines()
    headers = {}
    body_lines = []
    in_headers = True
    status_code = None

    for i, line in enumerate(lines):
        if in_headers:
            if line.strip() == "":
                in_headers = False
                continue
            if line.startswith("HTTP/"):
                try:
                    status_code = int(line.split()[1])
                except (IndexError, ValueError):
                    status_code = None
            else:
                key, sep, value = line.partition(":")
                if sep:
                    key = key.strip().title()
                    value = value.strip()
                    # handle multiple headers like set-cookie
                    if key in headers:
                        if isinstance(headers[key], list):
                            headers[key].append(value)
                        else:
                            headers[key] = ', '.join([headers[key], value])
                    else:
                        headers[key] = value
        else:
            body_lines.append(line)

    body = "\n".join(body_lines)
    return status_code, headers, body


class PortScanResult(BaseModel):
    hostname: Optional[str] = Field(description="Hostname")
    ip_address: Optional[str] = Field(description="IP address")
    port: int = Field(description="Port number")
    state: str = Field(description="Port state: open, closed, or filtered")
    service_name: Optional[str] = Field(description="Service name")
    service_notes: Optional[str] = Field(description="Notes on the service")


class PortScanResults(BaseModel):
    context_id: str = Field(description="Context ID of calling session")
    results: List[PortScanResult] = Field(description="List of individual port scan results")
    targets: List[str] = Field(description="List of targets")
    ports: List[str] = Field(description="List of ports: individual ports or ranges")
    runtime_ts: float = Field(description="When the scan was run")
    nmap_xml: str = Field(description="NMAP XML output")
    has_more: bool = Field(False, description="Whether there are more results")
    error: Optional[str] = Field(
        None, description="Scan failure description; set when the scan finished without results"
    )
    timestamp: float = Field(description="The time when these results were created")

    def is_expired(self) -> bool:
        return time.time() - self.timestamp > 1800


def is_katana_jsonl(value: str):
    logger.debug("is_katana_jsonl: %s ... %s", value[0:64], value[-64:])
    try:
        data = json.loads(value)
        if not isinstance(data, dict) or "request" not in data or "response" not in data or "timestamp" not in data:
            return False
        if isinstance(data["request"], dict) and "endpoint" in data["request"]:
            logger.debug("is_katana_jsonl: found")
            return True
        return False
    except Exception as e:
        logger.debug("is_katana_jsonl: parsing %d bytes: %s", len(value), e)
        return False


def is_har_json(value: str):
    logger.debug("is_har_json: %s", value[0:128])
    try:
        data = json.loads(value)
        if not isinstance(data, dict) or "log" not in data:
            return False
        return isinstance(data["log"], dict) and "entries" in data["log"]
    except Exception:
        return False


http_request_re = re.compile(
    r"^[A-Z][A-Z]+ [^\r\n]+ HTTP/[0-9][0-9.]*$",
    re.MULTILINE
)

http_response_re = re.compile(
    r"^HTTP/[0-9][0-9.]* \d{3} .+",
    re.MULTILINE
)


def is_http_raw(value: str):
    logger.debug("is_http_raw: %s", value[0:128])
    try:
        return bool(http_request_re.search(value) and http_response_re.search(value))
    except Exception:
        return False


class BeautifulSoupExtractor:
    def __init__(self):
        self._soup_strainer = SoupStrainer(['title', 'meta'])

    def extract(self, html: str) -> Tuple[Optional[str], Optional[str]]:
        soup = BeautifulSoup(html, 'html.parser', parse_only=self._soup_strainer)

        title = None
        description = None

        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        else:
            # Try fallback meta-tags in priority order
            title_fallbacks = [
                ('property', 'og:title'),
                ('name', 'twitter:title'),
                ('itemprop', 'name'),
            ]
            for attr, value in title_fallbacks:
                tag = soup.find('meta', attrs={attr: value})
                if tag and tag.get('content', ''):
                    title = tag['content'].strip()
                    break

        # extract description, in priority order
        description_fallbacks = [
            ('name', 'description'),
            ('property', 'og:description'),
            ('name', 'twitter:description'),
            ('itemprop', 'description'),
        ]
        for attr, value in description_fallbacks:
            tag = soup.find('meta', attrs={attr: value})
            if tag and tag.get('content', ''):
                description = tag['content'].strip()
                break

        return title, description


def remove_unencodable(text, encoding="utf-8"):
    if text is None:
        return None
    return text.encode(encoding, errors="ignore").decode(encoding)


def parse_to_iso8601(timestr: str) -> Tuple[str, float]:
    # Maps timezone abbreviations to IANA timezone names
    tz_abbrev_to_iana = {
        "CDT": "America/Chicago",
        "CST": "America/Chicago",
        "EDT": "America/New_York",
        "EST": "America/New_York",
        "MDT": "America/Denver",
        "MST": "America/Denver",
        "PDT": "America/Los_Angeles",
        "PST": "America/Los_Angeles",
        "GMT": "UTC",
        "UTC": "UTC",
    }

    # Try format 1: "Sat Jul 19 08:23:11 CDT 2025"
    m1 = re.match(r"^(\w{3}) (\w{3}) (\d{1,2}) (\d{2}:\d{2}:\d{2}) (\w{3}) (\d{4})$", timestr)
    if m1 and m1.group(5) in tz_abbrev_to_iana:
        _, month, day, time_str, tz_abbrev, year = m1.groups()
        tz = ZoneInfo(tz_abbrev_to_iana[tz_abbrev])
        dt = datetime.datetime.strptime(f"{month} {day} {year} {time_str}", "%b %d %Y %H:%M:%S")
        return dt.replace(tzinfo=tz).isoformat(), dt.timestamp()

    # Try format 2: "Sat, 19 Jul 2025 13:23:10 GMT"
    m2 = re.match(r"^\w{3}, (\d{1,2}) (\w{3}) (\d{4}) (\d{2}:\d{2}:\d{2}) (\w{3})$", timestr)
    if m2 and m2.group(5) in tz_abbrev_to_iana:
        day, month, year, time_str, tz_abbrev = m2.groups()
        tz = ZoneInfo(tz_abbrev_to_iana[tz_abbrev])
        dt = datetime.datetime.strptime(f"{day} {month} {year} {time_str}", "%d %b %Y %H:%M:%S")
        return dt.replace(tzinfo=tz).isoformat(), dt.timestamp()

    # Try format 3: ISO-8601, e.g. 2025-06-28T22:44:56.069000[Z|±HH:MM]
    try:
        # Python’s fromisoformat handles sub-second precision and offsets but not “Z”,
        # so normalise Z ➜ +00:00 for portability.
        iso_str = timestr.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:  # assume UTC when no offset provided
            dt = dt.replace(tzinfo=ZoneInfo("UTC"))
        return dt.isoformat(), dt.timestamp()
    except ValueError:
        pass

    raise ValueError(f"Unrecognized time format: {timestr}")


def documents_sort_unique(documents: List[Document], limit: Optional[int] = None) -> List[Document]:
    documents.sort(key=lambda x: (x.score or 0, x.meta.get("timestamp_float", 0)), reverse=True)

    # unique per (URL, method, status code)
    unique_keys = set()
    unique_docs = []
    for doc in documents:
        key = (doc.meta["url"], doc.meta.get("http_method", "GET"), doc.meta.get("status_code", 200))
        if key not in unique_keys:
            unique_keys.add(key)
            unique_docs.append(doc)

    if limit is not None:
        unique_docs = unique_docs[:limit]

    return unique_docs


def filter_hosts_and_addresses(input: Optional[List[str]] = None) -> List[str]:
    if not input:
        return []
    result = []
    for e in input:
        try:
            if e == "localhost" or validators.domain(e) == True or ipaddress.ip_address(e):  # noqa: E712
                result.append(e)
        except (ValueError, ValidationError):
            pass
    return result


def filter_ip_networks(input: Optional[List[str]] = None) -> List[str]:
    if not input:
        return []
    result = []
    for e in input:
        try:
            ipaddress.ip_address(e)
            result.append(e)
            continue
        except (ValueError, ValidationError):
            pass
        try:
            ipaddress.ip_network(e)
            result.append(e)
        except (ValueError, ValidationError):
            pass
    return result


async def stream_lines(byte_stream: AsyncGenerator[bytes, None]):
    buffer = b""
    async for chunk in byte_stream:
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            yield line.decode("utf-8", errors="replace").strip()
    if buffer:
        yield buffer.decode("utf-8", errors="replace").strip()


def query_to_netloc(query: str) -> Tuple[str | None, int | None]:
    port = None
    if query:
        query = query.lower()
        if "://" in query:
            try:
                parsed = urlparse_ext(query)
                query = parsed.hostname
                port = parsed.port
            except Exception:
                query = None
        elif ":" in query:
            try:
                query, _, port_str = query.rpartition(":")
                if query.startswith("[") and query.endswith("]"):
                    query = query[1:-1]
                try:
                    # IP literals (including unbracketed IPv6) pass; hostnames stay
                    # lenient (underscores and dotted quads pass), but spaces and
                    # other non-hostname characters reject.
                    try:
                        ipaddress.ip_address(query)
                        is_ip = True
                    except ValueError:
                        is_ip = False
                    if not is_ip and re.search(r"[^A-Za-z0-9._-]", query):
                        query = None
                    else:
                        port = int(port_str)
                        if port <= 0 or port > 65535:
                            port = None
                except (ValueError, ValidationError):
                    query = None

            except Exception:
                query = None
    return query, port


def munge_urls(query) -> Tuple[Optional[str], Optional[List[str]]]:
    """
    Munges URLs for query purposes. Returns variants with and without a trailing slash, with and without query string.
    :return: url prefix for starts with operators, list of URLs for 'in' operators
    """
    if not query.strip():
        return "", []
    if "://" not in query:
        return query, [query]
    query_url = query
    urls_munged = [query]
    url_prefix = None
    if '?' in query_url:
        query_url = query_url.split('?')[0]
        urls_munged.append(query_url)
        url_prefix = query_url + "?"
    if query_url.endswith('/'):
        urls_munged.append(query_url[:-1])
        if not url_prefix:
            url_prefix = query_url
    else:
        urls_munged.append(query_url + '/')
        if not url_prefix:
            url_prefix = query_url + '/'
    return url_prefix, urls_munged


def unix_command_image() -> str:
    from shyhurricane.command_image import unix_command_image as image

    return image()


def get_state_path(db: str, state_name: str) -> Path:
    from shyhurricane.data_paths import state_path

    path = state_path(state_name)
    os.makedirs(path, mode=0o755, exist_ok=True)
    return path


def get_log_timestamp() -> str:
    """Return the current UTC minute for a run's log filenames."""
    return datetime.datetime.now(datetime.UTC).strftime("%Y%m%d%H%M")


def get_log_path(db: str, log_name: str) -> Path:
    path = Path(get_state_path(db, "logs"), log_name)
    return path


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


_word_re = re.compile(r"\w+")

def collapse_first_repeated_sequence(s: str) -> str:
    """
    Remove duplicate sequences at the beginning of a string.
    Example:
        This is a duplicate. This is a duplicate. This is a duplicate. This is a duplicate.
        ->
        This is a duplicate.
    """
    # Tokenize words and keep spans into original string
    words: List[str] = []
    spans: List[Tuple[int, int]] = []
    for m in _word_re.finditer(s):
        words.append(m.group(0))
        spans.append((m.start(), m.end()))
    n = len(words)
    if n < 2:
        return s

    # Find first immediately repeated block starting at i of size k
    for i in range(n - 1):
        max_k = (n - i) // 2
        for k in range(1, max_k + 1):
            block = words[i:i+k]
            # Must repeat immediately
            if words[i+k:i+2*k] != block:
                continue
            # And from i to the end, it must be *only* repetitions of block
            tail = words[i:]
            if len(tail) % k != 0:
                continue
            reps = len(tail) // k
            if all(tail[j*k:(j+1)*k] == block for j in range(reps)):
                # OK to collapse: keep prefix + one copy of the block (+ its trailing punctuation)
                end = spans[i + k - 1][1]
                j = end
                # include trailing punctuation directly after the block (stop at whitespace or word char/_)
                while j < len(s) and not s[j].isspace() and not s[j].isalnum() and s[j] != '_':
                    j += 1
                return s[:j]
            # Otherwise, unrepeated words exist at the end → do not dedupe
            return s
    return s


def validate_container_file_path(path: str, message: Optional[str] = None):
    """
    Validates file paths for use in the unix_command container.
    :param path: the path to validate
    :param message: the message to include in the ValueError if validation fails
    :raise ValueError:
    """
    if not path or "../" in path or "/.." in path or path.startswith(".."):
        raise ValueError(message)
    if not path.startswith("/"):
        return
    if path.startswith("/tmp/") or path.startswith("/var/tmp/"):
        return
    raise ValueError(message)


def log_heap_stats():
    enabled = os.environ.get("ENABLE_HEAP_PROFILING", "false").strip().lower() in {"1", "true", "yes", "on"}
    if enabled and logger.isEnabledFor(logging.DEBUG):
        try:
            from guppy import hpy
            h = hpy()
            logger.debug(h.heap()[0:12])
        except ImportError:
            logger.debug("Install guppy3 for heap analysis")


def log_gpu_memory_summary():
    msg = []
    # CUDA (NVIDIA)
    if torch.cuda.is_available():
        msg.append("--- CUDA Devices ---")
        for i in range(torch.cuda.device_count()):
            name = torch.cuda.get_device_name(i)
            total, free = torch.cuda.mem_get_info(i)
            allocated = torch.cuda.memory_allocated(i)
            reserved = torch.cuda.memory_reserved(i)
            msg.append(f"GPU {i}: {name}")
            msg.append(f"  Free/Total: {free/1024**2:.2f} / {total/1024**2:.2f} MB")
            msg.append(f"  Allocated:  {allocated/1024**2:.2f} MB")
            msg.append(f"  Reserved:   {reserved/1024**2:.2f} MB")

    # MPS (Apple Silicon)
    elif getattr(torch.backends, "mps", None) and torch.backends.mps.is_available():
        if os.environ.get("ENABLE_HEAP_PROFILING", "false").strip().lower() not in {"1", "true", "yes", "on"}:
            return
        msg.append("--- MPS Device ---")
        try:
            stats = torch.mps.current_allocated_memory()
            driver = torch.mps.driver_allocated_memory()
            recommended_max = torch.mps.recommended_max_memory()
            msg.append(f"Allocated:        {stats/1024**2:.2f} MB")
            msg.append(f"Driver Allocated: {driver/1024**2:.2f} MB")
            msg.append(f"Recommended Max:  {recommended_max/1024**2:.2f} MB")
        except AttributeError:
            msg.append("PyTorch MPS backend available, but memory APIs unsupported in this version.")

    # XPU (Intel GPUs, via oneAPI)
    elif hasattr(torch, "xpu") and torch.xpu.is_available():
        msg.append("--- XPU Devices ---")
        for i in range(torch.xpu.device_count()):
            name = torch.xpu.get_device_name(i)
            allocated = torch.xpu.memory_allocated(i)
            reserved = torch.xpu.memory_reserved(i)
            msg.append(f"XPU {i}: {name}")
            msg.append(f"  Allocated: {allocated/1024**2:.2f} MB")
            msg.append(f"  Reserved:  {reserved/1024**2:.2f} MB")

    # DirectML (Windows)
    elif hasattr(torch, "directml") and torch.directml.is_available():
        msg.append("--- DirectML Devices ---")
        for i in range(torch.directml.device_count()):
            name = torch.directml.get_device_name(i)
            msg.append(f"DirectML {i}: {name}")
            # No standard memory query API yet
            msg.append("  (Memory statistics not available via PyTorch API)")

    else:
        msg.append("\nNo GPU or accelerator backend detected.")

    logger.info("\n".join(msg))


def batch_iterable(iterable, batch_size):
    it = iter(iterable)
    while batch := list(islice(it, batch_size)):
        yield batch


def _coerce_list_parts(parts: List[str], value: Any, element_type: Type) -> List[Any]:
    try:
        return [element_type(part) for part in parts]
    except (TypeError, ValueError) as error:
        raise ValueError(f"Invalid value {value!r}: cannot coerce each element to {element_type!r}") from error


def coerce_to_list(value: Any, element_type: Type = str) -> List[Any]:
    """
    Coerce a value to a list of elements, optionally coercing the values to the given type.
    1. Falsey values return [].
    2. Lists and Iterables are returned as lists, element types are unchanged.
    3. JSON array, i.e. "[1,2,3]", is parsed and returned, element types are unchanged.
    4. Comma-separated strings are split, element types are coerced.
    5. Other types are stringified and treated as a comma-separated list.
    Malformed JSON-array strings and elements that cannot be coerced to
    ``element_type`` raise a single ``ValueError`` naming the input value,
    instead of leaking a bare ``json.JSONDecodeError`` or coercion error.
    """
    if not value:
        return []

    # Already a list: leave as-is (assume caller gave correct element types)
    if isinstance(value, list):
        return value

    # Strings get special handling
    if isinstance(value, str):
        # JSON-style list string: parse and return as-is
        if value.startswith("[") and value.endswith("]"):
            try:
                return json.loads(value)
            except json.JSONDecodeError as error:
                raise ValueError(f"Invalid JSON array string {value!r}: {error}") from error

        # Comma-separated string: split and coerce each element
        return _coerce_list_parts(value.split(","), value, element_type)

    # Any other iterable: just turn into list
    if isinstance(value, Iterable):
        return list(value)

    # Fallback: stringify, split on commas, coerce each element
    return _coerce_list_parts(str(value).split(","), value, element_type)


def coerce_to_dict(value: Any, kv_sep: Optional[str] = None, element_sep: Optional[str] = None) -> Dict[str, Any]:
    if not value:
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        if value.startswith("{") and value.endswith("}"):
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                value = value[1:-1]
        for s_kv, s_el in [(kv_sep, element_sep), ("=", ","), (":", ",")]:
            if s_kv and s_el and s_kv in value:
                return {
                    k.strip().strip("\"'{}"): v.strip().strip("\"'")
                    for part in value.split(s_el)
                    if part.strip() and s_kv in part
                    for k, v in [part.split(s_kv, 1)]
                }
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        it = iter(value)
        return dict(zip_longest(it, it, fillvalue=None))
    return {str(value): ""}


def process_cpu_count() -> int:
    try:
        return os.process_cpu_count()
    except Exception:
        pass
    try:
        return len(os.sched_getaffinity(0))
    except Exception:
        pass
    return os.cpu_count()
