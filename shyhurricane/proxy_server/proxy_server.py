#
# Async HTTP replay proxy with HTTPS MITM.
# - CONNECT (HTTP/1.1) → TLS with ALPN (h2 preferred, http/1.1 fallback)
# - HTTP/2: handles GET/HEAD/POST/PUT (reads/ignores body)
# - HTTP/1.1 (inside TLS): handles GET/HEAD/POST/PUT (reads/ignores body)
# - Per-host leaf certs minted from an in-memory CA (cryptography)
#
import asyncio
import base64
import html
import ipaddress
import json
import re
import ssl
import contextlib
import logging
from asyncio import Server
from http import HTTPStatus
from os import PathLike
from pathlib import Path
from typing import Dict, Optional, Tuple, Set, Iterable, Union

from cachetools import TTLCache
from cryptography.hazmat._oid import ExtendedKeyUsageOID
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived, DataReceived, StreamEnded, ConnectionTerminated, WindowUpdated

from qdrant_client import AsyncQdrantClient
from qdrant_client.http import models as qm

from shyhurricane.db import create_qdrant_client, scroll_qdrant_collection
from shyhurricane.index.web_resources_pipeline import WEB_RESOURCE_VERSION
from shyhurricane.mcp_server import ServerContext
from shyhurricane.target_info import parse_target_info
from shyhurricane.utils import urlparse_ext

CRLF = b"\r\n"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
       "content-length", "content-encoding"}

logger = logging.getLogger(__name__)

# RFC 7230 section 3.2.6 token: header names must be a non-empty token.
# No ^/$ anchors: callers use fullmatch(), which (unlike match() with $)
# rejects a trailing CR or LF, since $ matches just before a final newline.
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


def _is_safe_header(name: str, value: str) -> bool:
    """Return True only for a header that can be serialized verbatim.

    Names must be valid tokens. Values may contain HTAB, visible ASCII,
    and obs-text (0x80-0xFF); CR, LF, NUL, other C0 controls, DEL, and
    characters unencodable in iso-8859-1 are rejected so a stored header
    cannot inject extra header lines into a replayed response.
    """
    if not isinstance(name, str) or not isinstance(value, str):
        return False
    if not _HEADER_NAME_RE.fullmatch(name):
        return False
    return all(ord(char) == 0x09 or 0x20 <= ord(char) <= 0x7E or 0x80 <= ord(char) <= 0xFF for char in value)


def _coerce_status(status, default=200) -> int:
    """Coerce a stored status to a safe HTTP status integer.

    Accepts an int or a decimal string in the 100-599 range. Anything
    else -- including CRLF-bearing strings, non-numeric values, bools,
    floats, None, and out-of-range numbers -- falls back to ``default``
    (itself validated, falling back to 200). Callers must interpolate
    only the returned int into a status line or ``:status`` header.
    """
    def _parse(candidate):
        if isinstance(candidate, bool):
            return None
        if isinstance(candidate, int):
            return candidate
        if isinstance(candidate, str):
            try:
                return int(candidate.strip(), 10)
            except ValueError:
                return None
        return None

    parsed = _parse(status)
    if parsed is not None and 100 <= parsed <= 599:
        return parsed
    fallback = _parse(default)
    if fallback is not None and 100 <= fallback <= 599:
        return fallback
    return 200


#
# Qdrant Store to serve up the indexed content.
#
class ContentStore:
    def __init__(self, qdrant_client: AsyncQdrantClient, default_status=200):
        self.qdrant_client = qdrant_client
        self.default_status = default_status
        self.recommend_urls_cache = TTLCache(maxsize=100, ttl=60)

    @staticmethod
    def _record_meta(record):
        """Return a record's meta dict, or None for malformed stored records."""
        payload = getattr(record, "payload", None)
        if not isinstance(payload, dict):
            return None
        meta = payload.get("meta")
        return meta if isinstance(meta, dict) else None

    async def lookup(self, url: str, method: str = "GET") -> Optional[Tuple[int, Dict[str, str], bytes]]:
        filters = qm.Filter(
            must=[
                qm.FieldCondition(key="meta.version", match=qm.MatchValue(value=WEB_RESOURCE_VERSION)),
                qm.FieldCondition(key="meta.url", match=qm.MatchValue(value=url)),
                qm.FieldCondition(key="meta.http_method", match=qm.MatchValue(value=method)),
            ]
        )
        records, *_ = await self.qdrant_client.scroll(
            collection_name="content",
            scroll_filter=filters,
            limit=10,
            with_payload=["content", "meta"],
            with_vectors=False,
            order_by=qm.OrderBy(key="meta.timestamp_float", direction=qm.Direction.DESC),
        )
        for record in records:
            payload = getattr(record, "payload", None)
            if not isinstance(payload, dict):
                continue
            if "content" not in payload or "meta" not in payload:
                continue
            body_text = payload["content"]
            meta = payload["meta"]
            if not isinstance(meta, dict) or not isinstance(body_text, (str, bytes)):
                continue

            try:
                headers = json.loads(meta.get("response_headers") or "{}")
            except Exception:
                headers = {}
            if not isinstance(headers, dict):
                headers = {}

            status = _coerce_status(meta.get("status_code", self.default_status), default=self.default_status)

            transfer_encoding = next(
                (v for k, v in headers.items() if k.lower() == "content-transfer-encoding"), "")
            if str(transfer_encoding).lower() == "base64":
                try:
                    body = base64.b64decode(body_text)
                except Exception:
                    body = body_text if isinstance(body_text, bytes) else (body_text or "").encode(
                        "utf-8", errors="replace")
                headers = {k: v for k, v in headers.items() if k.lower() != "content-transfer-encoding"}
            else:
                # FIXME: check encoding in Content-Type
                body = body_text if isinstance(body_text, bytes) else (body_text or "").encode(
                    "utf-8", errors="replace")

            return status, {str(k): str(v) for k, v in headers.items()}, body
        return None

    async def recommend_urls(self, requested_url: str) -> Set[str]:
        netloc = set()
        urls_in_domain = set()
        urls_with_path = set()

        try:
            requested_target_info = parse_target_info(requested_url)
            requested_url_parsed = urlparse_ext(requested_url)
            cache_key = requested_target_info.netloc
            domains_only = False
            metadatas = self.recommend_urls_cache.get(cache_key, None)
            if metadatas is None:
                filters = qm.Filter(
                    must=[
                        qm.FieldCondition(key="meta.version", match=qm.MatchValue(value=WEB_RESOURCE_VERSION)),
                        qm.FieldCondition(key="meta.netloc", match=qm.MatchValue(value=cache_key)),
                        qm.FieldCondition(key="meta.http_method", match=qm.MatchValue(value="GET")),
                    ]
                )
                metadatas = []
                async for record in scroll_qdrant_collection(qdrant_client=self.qdrant_client, index="content",
                                                             scroll_filter=filters, fields=["meta"],
                                                             newest_limit=1000):
                    if len(metadatas) >= 1000:
                        break
                    meta = self._record_meta(record)
                    if meta is not None:
                        metadatas.append(meta)
                self.recommend_urls_cache[cache_key] = metadatas
        except (ValueError, TypeError, AttributeError):
            requested_url_parsed = None
            domains_only = True
            metadatas = []

        if len(metadatas) == 0:
            domains_only = True
            metadatas = self.recommend_urls_cache.get('domains', None)
            if metadatas is None:
                requested_url_parsed = None
                filters = qm.Filter(
                    must=[
                        qm.FieldCondition(key="meta.version", match=qm.MatchValue(value=WEB_RESOURCE_VERSION)),
                        qm.FieldCondition(key="meta.http_method", match=qm.MatchValue(value="GET")),
                    ]
                )
                metadatas = []
                async for record in scroll_qdrant_collection(qdrant_client=self.qdrant_client, index="content",
                                                             scroll_filter=filters, fields=["meta"],
                                                             newest_limit=10000):
                    if len(metadatas) >= 10000:
                        break
                    meta = self._record_meta(record)
                    if meta is not None:
                        metadatas.append(meta)
                self.recommend_urls_cache['domains'] = metadatas

        for md in metadatas:
            if not isinstance(md, dict):
                continue
            netloc_value = md.get("netloc")
            if not isinstance(netloc_value, str) or not netloc_value:
                continue
            if domains_only:
                netloc.add(netloc_value)
                continue
            url = md.get("url")
            if not isinstance(url, str) or not url:
                continue
            netloc.add(netloc_value)
            urls_in_domain.add(url)
            if requested_url_parsed:
                try:
                    parsed_url = urlparse_ext(url)
                    if parsed_url.path.startswith(requested_url_parsed.path):
                        urls_with_path.add(url)
                except ValueError:
                    pass

        recommended = set()
        for value in netloc:
            try:
                recommended.add(parse_target_info(value).to_url())
            except (ValueError, TypeError, AttributeError):
                continue
        return urls_with_path or urls_in_domain or recommended


_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")


def _normalize_cert_host(host) -> Tuple[str, Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]]:
    """Validate and normalize a host for certificate minting.

    Accepts a DNS name, an IPv4 literal, or an IPv6 literal (bare or
    bracketed, as produced by split_authority). Returns (normalized_host,
    ip_address) where ip_address is None for DNS names. Raises ValueError
    for anything else, including path separators, ``..``, empty labels,
    underscores, control characters, and overlong names.
    """
    if not isinstance(host, str) or not host:
        raise ValueError(f"invalid host for certificate minting: {host!r}")
    if any(ord(char) <= 32 or ord(char) == 127 for char in host) or "/" in host or "\\" in host:
        raise ValueError(f"invalid host for certificate minting: {host!r}")
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]") and len(host) >= 3):
            raise ValueError(f"invalid host for certificate minting: {host!r}")
        inner = host[1:-1]
        if not inner or "%" in inner:
            raise ValueError(f"invalid host for certificate minting: {host!r}")
        try:
            address = ipaddress.IPv6Address(inner)
        except ValueError:
            raise ValueError(f"invalid host for certificate minting: {host!r}") from None
        return str(address), address
    if ":" in host:
        if "%" in host:
            raise ValueError(f"invalid host for certificate minting: {host!r}")
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError(f"invalid host for certificate minting: {host!r}") from None
        return str(address), address
    if len(host) > 253:
        raise ValueError(f"invalid host for certificate minting: {host!r}")
    labels = host.split(".")
    if any(not label or len(label) > 63 or not _DNS_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"invalid host for certificate minting: {host!r}")
    if all(label.isdigit() for label in labels):
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError:
            raise ValueError(f"invalid host for certificate minting: {host!r}") from None
        return str(address), address
    return host, None


def _cert_paths_for_host(cert_dir, host: str) -> Tuple[Path, Path]:
    """Resolve cert/key paths for a validated host, contained in cert_dir."""
    root = Path(cert_dir).resolve()
    cert_path = (root / f"{host}.pem").resolve()
    key_path = (root / f"{host}.key").resolve()
    if cert_path.parent != root or key_path.parent != root:
        raise ValueError(f"certificate path for host {host!r} escapes cert_dir")
    return cert_path, key_path


def have_cryptography() -> bool:
    try:
        import cryptography  # noqa
        return True
    except Exception:
        return False


class CertAuthority:
    """
    TLS CA + per-host certs
    """

    def __init__(self, cert_dir: PathLike, ca_cn="Replay MITM CA", ca_days=3650):
        if not have_cryptography():
            raise RuntimeError("cryptography is required for per-host certs")
        self.cert_dir = cert_dir
        self.ca_cert = Path(cert_dir, "ca.pem")
        self.ca_key = Path(cert_dir, "ca.key")
        self._contexts: Dict[str, ssl.SSLContext] = {}
        self._create_ca(ca_cn, ca_days)
        self.base_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tune_ctx_for_h2(self.base_ctx)
        self.base_ctx.load_cert_chain(self.ca_cert, self.ca_key)
        self.base_ctx.set_servername_callback(self._sni_cb)

    def _tune_ctx_for_h2(self, ctx: ssl.SSLContext) -> ssl.SSLContext:
        # Force TLS 1.2+ (HTTP/2 forbids TLS < 1.2)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # Some older LibreSSL builds + h2 negotiate more reliably without TLS 1.3:
        # comment out the next line if your client supports TLS 1.3 cleanly.
        # ctx.maximum_version = ssl.TLSVersion.TLSv1_2

        # HTTP/2 cipher suite constraints (no RC4, no 3DES, no CBC, etc.)
        # Prefer AEAD suites that most stacks share.
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:@STRENGTH")

        # ALPN: offer h2 first, then http/1.1
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except NotImplementedError as e:
            logger.error("h2 not supported", exc_info=e)
            pass  # ALPN not available; HTTP/2 won't be negotiated

        # Misc hardening / compatibility
        ctx.options |= ssl.OP_NO_COMPRESSION
        return ctx

    def _create_ca(self, cn: str, days: int):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = datetime.datetime.now(datetime.UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256())
        )
        with open(self.ca_key, "wb") as f:
            f.write(key.private_bytes(encoding=serialization.Encoding.PEM,
                                      format=serialization.PrivateFormat.TraditionalOpenSSL,
                                      encryption_algorithm=serialization.NoEncryption()))
        with open(self.ca_cert, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    def mint_ctx_for_host(self, host: str) -> ssl.SSLContext:
        # Validate before any cache lookup or file access: SNI/CONNECT hosts
        # are attacker-controlled and must not be able to escape cert_dir.
        normalized, ip_address = _normalize_cert_host(host)
        if normalized in self._contexts:
            return self._contexts[normalized]
        cert_path, key_path = _cert_paths_for_host(self.cert_dir, normalized)
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        import datetime
        with open(self.ca_key, "rb") as f:
            ca_key = load_pem_private_key(f.read(), password=None)
        with open(self.ca_cert, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.UTC)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, normalized)])
        if ip_address is not None:
            san = x509.SubjectAlternativeName([x509.IPAddress(ip_address)])
        else:
            san = x509.SubjectAlternativeName([x509.DNSName(normalized)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(san, critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(encoding=serialization.Encoding.PEM,
                                      format=serialization.PrivateFormat.TraditionalOpenSSL,
                                      encryption_algorithm=serialization.NoEncryption()))
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            with open(self.ca_cert, "rb") as caf:
                f.write(caf.read())

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._tune_ctx_for_h2(ctx)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self._contexts[normalized] = ctx
        return ctx

    def _sni_cb(self, sslobj: ssl.SSLObject, server_name: str, ctx: ssl.SSLContext):
        host = server_name or "localhost"
        try:
            sslobj.context = self.mint_ctx_for_host(host)
        except ValueError as exc:
            # Invalid SNI: keep the base context and write no files.
            logger.warning(f"refusing to mint cert for invalid SNI host {server_name!r}: {exc}")
        except Exception:
            pass


class QuietReaderProtocol(asyncio.StreamReaderProtocol):
    def eof_received(self) -> bool:  # type: ignore[override]
        # Under SSL, returning True has no effect and triggers a warning.
        # Return False to keep asyncio quiet.
        return False


def split_authority(target: str) -> Tuple[str, str]:
    """Split an authority-form target into (host, port), tolerating bare hosts and IPv6."""
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        return host, rest.removeprefix(":")
    host, sep, port = target.partition(":")
    return host, port if sep else ""


class ReplayProxy:
    def __init__(self, store: ContentStore, ca: CertAuthority):
        self.store = store
        self.ca = ca

    @staticmethod
    async def read_line(reader: asyncio.StreamReader, timeout=30.0) -> bytes:
        return await asyncio.wait_for(reader.readline(), timeout)

    @staticmethod
    async def _safe_close(writer: asyncio.StreamWriter):
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()

    @staticmethod
    async def drain_with_timeout(writer: asyncio.StreamWriter, timeout: float = 0.5) -> None:
        try:
            await asyncio.wait_for(writer.drain(), timeout=timeout)
        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
            # peer isn't reading / transport already closing; just move on
            pass
        except Exception:
            # defensive: don't let rare SSL errors wedge the loop
            pass

    @staticmethod
    async def read_headers(reader: asyncio.StreamReader, timeout=30.0) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        while True:
            line = await ReplayProxy.read_line(reader, timeout)
            if not line or line == CRLF:
                break
            try:
                k, v = line.decode("iso-8859-1").rstrip("\r\n").split(":", 1)
                headers[k.strip()] = v.strip()
            except ValueError:
                pass
        return headers

    @staticmethod
    async def _body_chunks(reader: asyncio.StreamReader, headers: Dict[str, str], chunk_size: int = 65536):
        """Yield request-body bytes in bounded slices, consuming the whole body.

        Streaming keeps memory flat regardless of body size: callers either
        discard each slice (the replay proxy never uses request bodies) or
        join slices only when a body is genuinely needed. Nothing is failed
        or truncated on oversize bodies; malformed size lines and EOF stop
        the stream, matching the previous tolerant behaviour.
        """
        lowered = {k.lower(): v for k, v in headers.items()}
        te = lowered.get("transfer-encoding", "").lower()
        if "chunked" in te:
            while True:
                line = await ReplayProxy.read_line(reader)
                if not line:
                    return
                try:
                    size = int(line.strip().split(b";", 1)[0], 16)
                except Exception:
                    return
                if size == 0:
                    # consume trailing CRLF and optional trailer headers
                    _ = await ReplayProxy.read_line(reader)
                    return
                remaining = size
                while remaining > 0:
                    chunk = await reader.read(min(chunk_size, remaining))
                    if not chunk:
                        return
                    remaining -= len(chunk)
                    yield chunk
                _ = await ReplayProxy.read_line(reader)  # CRLF after chunk
            return
        try:
            remaining = int(lowered.get("content-length", "0"))
        except Exception:
            remaining = 0
        while remaining > 0:
            chunk = await reader.read(min(chunk_size, remaining))
            if not chunk:
                return
            remaining -= len(chunk)
            yield chunk

    @staticmethod
    async def read_body_http11(reader: asyncio.StreamReader, headers: Dict[str, str],
                               chunk_size: int = 65536) -> bytes:
        """Collect a request body in bounded chunks (callers that only need it)."""
        return b"".join([chunk async for chunk in ReplayProxy._body_chunks(reader, headers, chunk_size)])

    @staticmethod
    async def drain_body_http11(reader: asyncio.StreamReader, headers: Dict[str, str],
                                chunk_size: int = 65536) -> int:
        """Consume and discard a request body in bounded chunks; return bytes discarded."""
        total = 0
        async for chunk in ReplayProxy._body_chunks(reader, headers, chunk_size):
            total += len(chunk)
        return total

    @staticmethod
    def not_found_html(url: str, recommended_urls: Iterable[str]) -> str:
        page = (
            "<html><head><title>Not Found</title></head>\n"
            f"<body><h1>Not Found</h1><p>{html.escape(url, quote=True)} not found. Try one of these:</p><ul>\n"
        )
        for ru in recommended_urls:
            escaped_ru = html.escape(ru, quote=True)
            page += f'<li><a href="{escaped_ru}">{escaped_ru}</a></li>\n'
        page += "</ul></body></html>\n"
        return page

    @staticmethod
    async def send_simple(writer: asyncio.StreamWriter, status: int, body: bytes):
        reason = HTTPStatus(status).phrase if status in HTTPStatus._value2member_map_ else "OK"
        content_type = "text/plain"
        if body.startswith(b"<html>"):
            content_type = "text/html"
        head = f"HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        writer.write(head.encode("ascii") + body)
        await ReplayProxy.drain_with_timeout(writer)

    @staticmethod
    async def upgrade_to_tls(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, ssl_context: ssl.SSLContext
                             ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
        loop = asyncio.get_running_loop()

        # 1) make sure buffered bytes are flushed to the transport
        try:
            await ReplayProxy.drain_with_timeout(writer)
        except Exception:
            pass

        # 2) pause reading on the current transport to avoid races
        old_transport = writer.transport
        try:
            old_transport.pause_reading()
        except Exception:
            pass

        # 3) build a *new* reader/protocol for the TLS transport
        new_reader = asyncio.StreamReader(limit=2 ** 20)
        protocol = QuietReaderProtocol(new_reader)

        # 4) do the TLS upgrade (server-side)
        new_transport = await loop.start_tls(old_transport, protocol, ssl_context, server_side=True)

        # 5) wrap a writer around the new transport
        new_writer = asyncio.StreamWriter(new_transport, protocol, new_reader, loop)

        # 6) ALPN result (for h2/http1.1 switch)
        sslobj = new_transport.get_extra_info("ssl_object")
        alpn = (sslobj.selected_alpn_protocol() if sslobj else None) or "http/1.1"

        return new_reader, new_writer, alpn

    @staticmethod
    async def _h2_send_response(conn, reader, transport, stream_id: int,
                                status: int, resp_headers: dict[str, str], body: bytes) -> None:
        """
        HTTP/2 handling
        """
        status = _coerce_status(status)
        # Build single response header block
        hdr_out: list[tuple[str, str]] = [(":status", str(status))]
        sent_ct = False
        for k, v in resp_headers.items():
            name = str(k)
            value = str(v)
            lk = name.lower()
            if lk in HOP:
                continue
            if not _is_safe_header(name, value):
                # Drop corrupt stored headers rather than fail the whole
                # response; h2 outbound validation does not reject CR/LF
                # or control characters, so this check is the guard here.
                logger.warning(f"dropping stored response header with invalid name or value: {name!r}")
                continue
            if lk == "content-type":
                sent_ct = True
            hdr_out.append((lk, value))
        if not sent_ct:
            hdr_out.append(("content-type", "application/octet-stream"))

        if not body:
            conn.send_headers(stream_id, hdr_out, end_stream=True)
            transport.write(conn.data_to_send())
            return

        # Send headers, then DATA with proper chunking & flow control
        conn.send_headers(stream_id, hdr_out, end_stream=False)
        transport.write(conn.data_to_send())

        view = memoryview(body)
        offset = 0
        while offset < len(view):
            # Ensure we don't exceed frame size or flow-control window
            max_frame = conn.max_outbound_frame_size
            win = conn.local_flow_control_window(stream_id)
            if win == 0:
                # wait for WINDOW_UPDATE
                data = await asyncio.wait_for(reader.read(65535), 60.0)
                if not data:
                    break
                for ev in conn.receive_data(data):
                    # just process flow-control/window updates
                    if isinstance(ev, WindowUpdated):
                        pass
                    elif isinstance(ev, ConnectionTerminated):
                        return
                transport.write(conn.data_to_send())
                continue

            n = min(max_frame, win, len(view) - offset)
            conn.send_data(stream_id, view[offset:offset + n], end_stream=False)
            offset += n
            transport.write(conn.data_to_send())

        # Finish stream
        conn.end_stream(stream_id)
        transport.write(conn.data_to_send())

    @staticmethod
    async def handle_h2_connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str,
                                   store: ContentStore):
        conn = H2Connection(config=H2Configuration(client_side=False, header_encoding="iso-8859-1"))
        conn.initiate_connection()
        transport = writer.transport
        transport.write(conn.data_to_send())
        await ReplayProxy.drain_with_timeout(writer)

        try:
            # We handle a single request (typical nuclei flow). If you need multiplexing, extend this loop.
            request: Dict[str, str] = {}

            while True:
                data = await reader.read(65535)
                if not data:
                    break
                for event in conn.receive_data(data):
                    if isinstance(event, RequestReceived):
                        request = {k.lower(): v for k, v in event.headers}
                    elif isinstance(event, DataReceived):
                        # Discard POST/PUT data as frames arrive (not used for
                        # lookup); acknowledging keeps flow control moving
                        # without buffering the whole body in memory.
                        conn.acknowledge_received_data(len(event.data), event.stream_id)
                    elif isinstance(event, StreamEnded):
                        try:
                            # Build URL
                            method = (request.get(":method", "GET") or "GET").upper()
                            path = request.get(":path", "/")
                            authority = request.get(":authority", host)
                            url = f"https://{authority}{path}"

                            res = await store.lookup(url, method=method)
                            if not res:
                                logger.info(f"proxy HTTP/2 404 {url}")
                                not_found_body = ReplayProxy.not_found_html(url, await store.recommend_urls(url))
                                not_found_body_bytes = not_found_body.encode("iso-8859-1")
                                await ReplayProxy._h2_send_response(conn, reader, transport, event.stream_id, 404,
                                                                    {"content-type": "text/html"}, not_found_body_bytes)
                            else:
                                status, h, b = res
                                logger.info(f"proxy HTTP/2 {status} {url}")
                                await ReplayProxy._h2_send_response(conn, reader, transport, event.stream_id, status, h,
                                                                    b)
                        except ConnectionResetError:
                            pass
                        except TimeoutError:
                            pass
                        except Exception as e:
                            logger.error("proxy HTTP/2 500", exc_info=e)
                            await ReplayProxy._h2_send_response(conn, reader, transport, event.stream_id, 500,
                                                                {"content-type": "text/plain"},
                                                                b"Internal Server Error\n")
                        finally:
                            # Politely end the connection and flush; then **stop reading**
                            conn.close_connection()  # send GOAWAY
                            transport.write(conn.data_to_send())
                            # hard close to avoid TLS unwrap races
                            with contextlib.suppress(Exception):
                                transport.abort()
                        return
                    elif isinstance(event, ConnectionTerminated):
                        return
                transport.write(conn.data_to_send())
        except Exception as e:
            transport.write(conn.data_to_send())
            logger.error(f"proxy {host}", exc_info=e)

    @staticmethod
    async def handle_inner_http11(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str,
                                  store: ContentStore):
        """
        HTTP/1.1-inside-TLS fallback
        """
        line = await ReplayProxy.read_line(reader)
        if not line:
            writer.close()
            await writer.wait_closed()
            return
        parts = line.decode("iso-8859-1").rstrip("\r\n").split()
        if len(parts) < 3:
            writer.close()
            await writer.wait_closed()
            return
        method, path, _ = parts[0].upper(), parts[1], parts[2]
        headers = await ReplayProxy.read_headers(reader)
        # Stream and discard body for POST/PUT (never buffered in full)
        if method in ("POST", "PUT", "PATCH"):
            await ReplayProxy.drain_body_http11(reader, headers)

        url = f"https://{host}{path}"
        await ReplayProxy.write_http11_response(url, method, writer, store)

    @staticmethod
    async def write_http11_response(url: str, method: str, writer: asyncio.StreamWriter, store: ContentStore):
        res = await store.lookup(url, method=method)
        if not res:
            logger.info(f"proxy HTTP/1.1 404 {url}")
            await ReplayProxy.send_simple(writer, 404,
                                          ReplayProxy.not_found_html(url, await store.recommend_urls(url)).encode(
                                              "iso-8859-1"))
            writer.close()
            await writer.wait_closed()
            return
        status, hdrs, body = res
        status = _coerce_status(status)
        reason = HTTPStatus(status).phrase if status in HTTPStatus._value2member_map_ else "OK"
        writer.write(f"HTTP/1.1 {status} {reason}\r\n".encode("ascii"))
        sent = set()
        for k, v in hdrs.items():
            name = str(k)
            value = str(v)
            lk = name.lower()
            if lk in HOP:
                continue
            if not _is_safe_header(name, value):
                # Drop corrupt stored headers (e.g. embedded CRLF) instead
                # of writing them verbatim; the rest of the response replays.
                logger.warning(f"dropping stored response header with invalid name or value: {name!r}")
                continue
            if lk == "content-type":
                sent.add(lk)
            writer.write(f"{name}: {value}\r\n".encode("iso-8859-1"))
        if "content-type" not in sent:
            writer.write(b"Content-Type: application/octet-stream\r\n")
        writer.write(f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii"))
        if body:
            writer.write(body)
        await ReplayProxy.drain_with_timeout(writer)
        writer.close()
        await writer.wait_closed()
        logger.info(f"proxy HTTP/1.1 {status} {url}")

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        url = "?"
        is_tls = False
        try:
            line = await ReplayProxy.read_line(reader)
            if not line:
                writer.close()
                await writer.wait_closed()
                return
            first = line.decode("iso-8859-1").rstrip("\r\n")
            parts = first.split()
            if len(parts) < 3:
                writer.close()
                await writer.wait_closed()
                return
            method, target, _ = parts[0].upper(), parts[1], parts[2]

            if method == "CONNECT":
                _ = await ReplayProxy.read_headers(reader)  # drain CONNECT headers
                host, _port = split_authority(target)
                # Mint (and validate) before acknowledging: an invalid host
                # falls through to the outer handler, which returns 500 and
                # closes the connection without a 200 or any file write.
                leaf_ctx = self.ca.mint_ctx_for_host(host)
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await ReplayProxy.drain_with_timeout(writer)
                tls_reader, tls_writer, alpn = await ReplayProxy.upgrade_to_tls(reader, writer, leaf_ctx)
                is_tls = True
                if alpn == "h2":
                    await ReplayProxy.handle_h2_connection(tls_reader, tls_writer, target, self.store)
                else:
                    await ReplayProxy.handle_inner_http11(tls_reader, tls_writer, target, self.store)
                return

            # Plain HTTP proxying (HTTP/1.1 absolute-form or origin-form with Host)
            lowered_target = target.lower()
            if lowered_target.startswith("http://") or lowered_target.startswith("https://"):
                scheme, _, rest = target.partition("://")
                url = f"{scheme.lower()}://{rest}"
                headers = await ReplayProxy.read_headers(reader)
            else:
                headers = await ReplayProxy.read_headers(reader)
                host = next((v for k, v in headers.items() if k.lower() == "host"), "")
                url = f"http://{host}{target}"

            # Stream and discard body for POST/PUT/PATCH over plain HTTP
            if method in ("POST", "PUT", "PATCH"):
                await ReplayProxy.drain_body_http11(reader, headers)

            await ReplayProxy.write_http11_response(url, method, writer, self.store)

        except ConnectionResetError:
            pass
        except TimeoutError:
            pass

        except Exception as e:
            logger.error(f"proxy {url}", exc_info=e)
            try:
                logger.info(f"proxy HTTP/1.1 500 {url}")
                await ReplayProxy.send_simple(writer, 500, b"Internal Server Error\n")
            except Exception:
                pass

        finally:
            if not is_tls:
                await ReplayProxy._safe_close(writer)


async def run_proxy_server(db: str, host: str, port: int, cert_dir: PathLike, server_context: ServerContext) -> Server:
    client = await create_qdrant_client(db)
    store = ContentStore(client)

    ca = CertAuthority(cert_dir=cert_dir)
    proxy = ReplayProxy(store, ca)
    server = await asyncio.start_server(proxy.handle, host, port, start_serving=True)
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    logger.info(f"replay proxy listening on {addrs}, CA cert is at {ca.ca_cert} (CONNECT→TLS ALPN: h2/http1.1)")

    # TODO: allow for randomly chosen port, get host and port from server.sockets
    server_context.proxy_host = host
    server_context.proxy_port = port
    server_context.proxy_ca_cert_path = ca.ca_cert

    return server
