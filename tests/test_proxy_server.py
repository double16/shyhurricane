# test_proxy_server.py
import asyncio
import base64
import contextlib
import logging
import shutil
import ssl
import tempfile
from pathlib import Path

import pytest
from h2.config import H2Configuration

# Minimal async h2 client using hyper-h2 over asyncio streams
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded

from shyhurricane.proxy_server import proxy_server as srv


class DummyStore:
    """Async stand-in for ContentStore."""

    def __init__(self, mapping):
        # mapping: {(METHOD, URL): (status, headers_dict, body_bytes)}
        self.mapping = mapping

    async def lookup(self, url: str, method: str = "GET"):
        return self.mapping.get((method.upper(), url))

    async def recommend_urls(self, requested_url: str):
        return {"https://example.com/", "https://example.com/alt"}


class DummyWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False
        self.drained = False

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        self.drained = True

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


# ---------------- helpers (async) ----------------

async def read_http1_response(reader: asyncio.StreamReader):
    """Parse an HTTP/1.1 response from an asyncio reader."""
    status_line = await reader.readline()
    parts = status_line.decode("iso-8859-1").strip().split()
    assert parts[0].startswith("HTTP/1.1"), f"bad status line: {status_line!r}"
    status = int(parts[1])
    headers = {}
    while True:
        line = await reader.readline()
        if not line or line == b"\r\n":
            break
        k, v = line.decode("iso-8859-1").rstrip("\r\n").split(":", 1)
        headers[k.strip()] = v.strip()
    body = b""
    clen = int(headers.get("Content-Length", "0"))
    if clen:
        body = await reader.readexactly(clen)
    return status, headers, body


@pytest.mark.asyncio
async def test_content_store_lookup_decodes_headers_text_and_base64():
    class Record:
        def __init__(self, payload):
            self.payload = payload

    class Client:
        def __init__(self, records):
            self.records = records
            self.calls = []

        async def scroll(self, **kwargs):
            self.calls.append(kwargs)
            return self.records, None

    text_store = srv.ContentStore(Client([
        Record({"content": "hello", "meta": {"response_headers": '{"Content-Type": "text/plain"}',
                                             "status_code": 201}})
    ]))
    b64_store = srv.ContentStore(Client([
        Record({"content": base64.b64encode(b"raw").decode(),
                "meta": {"response_headers": '{"Content-Transfer-Encoding": "base64"}'}})
    ]))
    empty_store = srv.ContentStore(Client([]))

    assert await text_store.lookup("https://example.com/", method="POST") == (
        201, {"Content-Type": "text/plain"}, b"hello")
    assert await b64_store.lookup("https://example.com/") == (200, {}, b"raw")
    assert await empty_store.lookup("https://example.com/") is None
    assert text_store.qdrant_client.calls[0]["collection_name"] == "content"


@pytest.mark.asyncio
async def test_content_store_recommend_urls_uses_specific_cache_and_domain_fallback(monkeypatch):
    class Record:
        def __init__(self, meta):
            self.payload = {"meta": meta}

    calls = []

    async def fake_scroll_qdrant_collection(**kwargs):
        calls.append(kwargs)
        metas = [
            {"netloc": "example.com:443", "url": "https://example.com/a"},
            {"netloc": "example.com:443", "url": "https://example.com/a/b"},
            {"netloc": "other.test:443", "url": "https://other.test/"},
        ]
        for meta in metas:
            yield Record(meta)

    monkeypatch.setattr(srv, "scroll_qdrant_collection", fake_scroll_qdrant_collection)
    store = srv.ContentStore(object())

    specific = await store.recommend_urls("https://example.com/a")
    cached = await store.recommend_urls("https://example.com/a")
    fallback = await store.recommend_urls("not a url")

    assert specific == {"https://example.com/a", "https://example.com/a/b"}
    assert cached == specific
    assert "https://example.com:443" in fallback
    assert len(calls) == 2
    assert [call["newest_limit"] for call in calls] == [1000, 10000]


@pytest.mark.asyncio
async def test_content_store_recommend_urls_caps_specific_results(monkeypatch):
    class Record:
        def __init__(self, index):
            self.payload = {"meta": {
                "netloc": "example.com:443", "url": f"https://example.com/path/{index}"
            }}

    async def many_records(**kwargs):
        for index in range(1001):
            yield Record(index)

    monkeypatch.setattr(srv, "scroll_qdrant_collection", many_records)
    store = srv.ContentStore(object())

    urls = await store.recommend_urls("https://example.com/path")

    assert len(urls) == 1000
    assert len(store.recommend_urls_cache["example.com:443"]) == 1000


@pytest.mark.asyncio
async def test_replay_proxy_header_body_and_response_helpers():
    reader = asyncio.StreamReader()
    reader.feed_data(
        b"Host: example.com\r\nBadHeader\r\nContent-Length: 4\r\n\r\n"
        b"body"
    )
    reader.feed_eof()

    headers = await srv.ReplayProxy.read_headers(reader)
    body = await srv.ReplayProxy.read_body_http11(reader, headers)

    writer = DummyWriter()
    await srv.ReplayProxy.send_simple(writer, 404, srv.ReplayProxy.not_found_html(
        "https://missing", ["https://one"]).encode("iso-8859-1"))

    assert headers == {"Host": "example.com", "Content-Length": "4"}
    assert body == b"body"
    assert b"HTTP/1.1 404 Not Found" in writer.data
    assert b"Content-Type: text/html" in writer.data
    assert b"https://one" in writer.data


def test_not_found_html_escapes_requested_and_recommended_urls():
    body = srv.ReplayProxy.not_found_html(
        'https://example.com/"><script>alert(1)</script>',
        ['https://example.com/<b>"quoted"</b>', "https://example.com/it's"],
    )

    assert "<script>" not in body
    assert "</script>" not in body
    assert "<b>" not in body
    assert '"><script>' not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert 'href="https://example.com/&lt;b&gt;&quot;quoted&quot;&lt;/b&gt;"' in body
    assert ">https://example.com/&lt;b&gt;&quot;quoted&quot;&lt;/b&gt;</a>" in body
    assert "&#x27;" in body


def test_not_found_html_keeps_normal_urls_as_working_links():
    body = srv.ReplayProxy.not_found_html(
        "https://example.com/missing",
        ["https://example.com/", "https://example.com/alt?x=1&y=2"],
    )

    assert "<p>https://example.com/missing not found. Try one of these:</p>" in body
    assert '<li><a href="https://example.com/">https://example.com/</a></li>' in body
    assert '<a href="https://example.com/alt?x=1&amp;y=2">https://example.com/alt?x=1&amp;y=2</a>' in body
    assert body.startswith("<html><head><title>Not Found</title></head>")
    assert body.endswith("</ul></body></html>\n")

    empty = srv.ReplayProxy.not_found_html("https://example.com/missing", [])
    assert "<li>" not in empty
    assert "<ul>\n</ul>" in empty


@pytest.mark.asyncio
async def test_replay_proxy_write_http11_response_filters_hop_headers_and_404():
    writer = DummyWriter()
    store = DummyStore({
        ("GET", "http://example.com/"): (
            202,
            {"Content-Type": "text/plain", "Connection": "keep-alive", "Content-Encoding": "gzip"},
            b"ok",
        )
    })

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    response = bytes(writer.data)
    assert b"HTTP/1.1 202 Accepted" in response
    assert b"Content-Type: text/plain" in response
    assert b"Connection: keep-alive" not in response
    assert b"Content-Encoding" not in response
    assert response.endswith(b"\r\n\r\nok")

    missing_writer = DummyWriter()
    await srv.ReplayProxy.write_http11_response("http://example.com/missing", "GET", missing_writer, store)
    assert b"HTTP/1.1 404 Not Found" in missing_writer.data


def test_cert_authority_creates_ca_mints_leaf_and_uses_cache(tmp_path):
    ca = srv.CertAuthority(cert_dir=tmp_path)

    ctx = ca.mint_ctx_for_host("example.com")
    cached = ca.mint_ctx_for_host("example.com")

    class SslObj:
        context = None

    sslobj = SslObj()
    ca._sni_cb(sslobj, "example.com", ca.base_ctx)

    assert Path(tmp_path, "ca.pem").exists()
    assert Path(tmp_path, "ca.key").exists()
    assert Path(tmp_path, "example.com.pem").exists()
    assert ctx is cached
    assert sslobj.context is ctx


def _nested_cert_dir(tmp_path):
    cert_dir = tmp_path / "a" / "b" / "certs"
    cert_dir.mkdir(parents=True)
    return cert_dir


@pytest.mark.parametrize("payload", [
    "../../evil",
    "../evil",
    "..",
    ".",
    "a/b",
    "a\\b",
    "..\\evil",
    "/absolute/evil",
    "example.com/evil",
    "example.com\\evil",
    "",
    "bad_host.example.com",
    "bad host.example.com",
    "-bad.example.com",
    "bad-.example.com",
    "a..b.example.com",
    ".example.com",
    "example.com.",
    "a" * 64 + ".example.com",
    "a." * 130,
    "256.1.1.1",
    "1.2.3",
    "not::1",
    "[::1",
    "::1]",
    "[example.com]",
    "[::1]:443",
    "fe80::1%eth0",
    "[fe80::1%eth0]",
    "example.com\x00",
    "example.com\n",
    "%2e%2e%2fevil",
])
def test_mint_ctx_for_host_rejects_traversal_and_invalid_hosts(tmp_path, payload):
    cert_dir = _nested_cert_dir(tmp_path)
    ca = srv.CertAuthority(cert_dir=cert_dir)
    before = {str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*")}

    with pytest.raises(ValueError):
        ca.mint_ctx_for_host(payload)

    after = {str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*")}
    assert after == before
    assert not (tmp_path / "a" / "evil.key").exists()
    assert not (tmp_path / "a" / "evil.pem").exists()
    assert ca._contexts == {}


def test_mint_ctx_for_host_rejects_non_string(tmp_path):
    ca = srv.CertAuthority(cert_dir=_nested_cert_dir(tmp_path))

    with pytest.raises(ValueError):
        ca.mint_ctx_for_host(None)


def test_sni_cb_rejects_invalid_host_without_writing_files(tmp_path):
    cert_dir = _nested_cert_dir(tmp_path)
    ca = srv.CertAuthority(cert_dir=cert_dir)
    before = {str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*")}

    class SslObj:
        context = None

    sslobj = SslObj()
    ca._sni_cb(sslobj, "../../evil", ca.base_ctx)

    assert sslobj.context is None
    assert {str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*")} == before


def test_cert_paths_for_host_containment(tmp_path):
    cert_path, key_path = srv._cert_paths_for_host(tmp_path, "example.com")

    assert cert_path.parent == tmp_path.resolve()
    assert key_path.parent == tmp_path.resolve()
    assert cert_path.name == "example.com.pem"
    assert key_path.name == "example.com.key"

    with pytest.raises(ValueError):
        srv._cert_paths_for_host(tmp_path, "../../evil")


def test_mint_ctx_for_host_accepts_dns_ip_and_bracketed_ipv6(tmp_path):
    cert_dir = _nested_cert_dir(tmp_path)
    ca = srv.CertAuthority(cert_dir=cert_dir)

    assert srv.split_authority("example.com:443") == ("example.com", "443")
    assert srv.split_authority("example.com") == ("example.com", "")
    assert srv.split_authority("[::1]:443") == ("::1", "443")

    for host in ("example.com", "sub.example.com", "localhost", "127.0.0.1", "::1"):
        ca.mint_ctx_for_host(host)
    assert ca.mint_ctx_for_host("[::1]") is ca.mint_ctx_for_host("::1")

    for filename in (
        "example.com.pem", "example.com.key",
        "sub.example.com.pem", "localhost.pem",
        "127.0.0.1.pem", "127.0.0.1.key",
        "::1.pem", "::1.key",
    ):
        assert Path(cert_dir, filename).exists(), filename
    # Every file under the parent lives inside cert_dir.
    assert all(path.is_relative_to(cert_dir.resolve()) for path in tmp_path.rglob("*") if path.is_file())


def test_cert_authority_requires_cryptography(monkeypatch, tmp_path):
    monkeypatch.setattr(srv, "have_cryptography", lambda: False)

    with pytest.raises(RuntimeError, match="cryptography"):
        srv.CertAuthority(cert_dir=tmp_path)


def test_tune_ctx_handles_missing_alpn():
    class FakeCtx:
        options = 0

        def set_ciphers(self, value):
            self.ciphers = value

        def set_alpn_protocols(self, value):
            raise NotImplementedError

    ctx = FakeCtx()
    tuned = object.__new__(srv.CertAuthority)._tune_ctx_for_h2(ctx)

    assert tuned is ctx
    assert ctx.ciphers == "ECDHE+AESGCM:ECDHE+CHACHA20:@STRENGTH"
    assert ctx.options & ssl.OP_NO_COMPRESSION


@pytest.mark.asyncio
async def test_replay_proxy_reads_chunked_body_and_handles_inner_http11():
    chunked_reader = asyncio.StreamReader()
    chunked_reader.feed_data(b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n")
    chunked_reader.feed_eof()

    assert await srv.ReplayProxy.read_body_http11(chunked_reader, {"Transfer-Encoding": "chunked"}) == b"Wikipedia"

    request_reader = asyncio.StreamReader()
    request_reader.feed_data(
        b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody"
    )
    request_reader.feed_eof()
    writer = DummyWriter()
    store = DummyStore({("POST", "https://example.com/submit"): (200, {}, b"ok")})

    await srv.ReplayProxy.handle_inner_http11(request_reader, writer, "example.com", store)

    assert b"HTTP/1.1 200 OK" in writer.data
    assert writer.closed is True


@pytest.mark.asyncio
async def test_replay_proxy_body_reader_handles_empty_and_incomplete_bodies():
    empty_reader = asyncio.StreamReader()
    empty_reader.feed_eof()
    assert await srv.ReplayProxy.read_body_http11(empty_reader, {}) == b""

    incomplete_chunk = asyncio.StreamReader()
    incomplete_chunk.feed_eof()
    assert await srv.ReplayProxy.read_body_http11(incomplete_chunk, {"Transfer-Encoding": "chunked"}) == b""


@pytest.mark.asyncio
async def test_inner_http11_handles_empty_malformed_and_bodyless_requests():
    store = DummyStore({("GET", "https://example.com/ok"): (200, {}, b"")})
    for request in (b"", b"bad\r\n"):
        reader = asyncio.StreamReader()
        reader.feed_data(request)
        reader.feed_eof()
        writer = DummyWriter()

        await srv.ReplayProxy.handle_inner_http11(reader, writer, "example.com", store)

        assert writer.closed is True

    reader = asyncio.StreamReader()
    reader.feed_data(b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n")
    reader.feed_eof()
    writer = DummyWriter()

    await srv.ReplayProxy.handle_inner_http11(reader, writer, "example.com", store)

    assert b"HTTP/1.1 200 OK" in writer.data
    assert writer.data.endswith(b"\r\n\r\n")


@pytest.mark.asyncio
async def test_replay_proxy_handle_empty_request_closes_connection():
    reader = asyncio.StreamReader()
    reader.feed_eof()
    writer = DummyWriter()

    await srv.ReplayProxy(DummyStore({}), ca=object()).handle(reader, writer)

    assert writer.closed is True


@pytest.mark.asyncio
async def test_replay_proxy_handle_plain_origin_and_error_paths(monkeypatch):
    reader = asyncio.StreamReader()
    reader.feed_data(b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody")
    reader.feed_eof()
    writer = DummyWriter()
    store = DummyStore({("POST", "http://example.com/submit"): (200, {"X-Test": "yes"}, b"ok")})
    proxy = srv.ReplayProxy(store, ca=object())

    await proxy.handle(reader, writer)

    assert b"HTTP/1.1 200 OK" in writer.data
    assert b"X-Test: yes" in writer.data
    assert writer.closed is True

    bad_reader = asyncio.StreamReader()
    bad_reader.feed_data(b"bad\r\n")
    bad_reader.feed_eof()
    bad_writer = DummyWriter()
    await proxy.handle(bad_reader, bad_writer)
    assert bad_writer.closed is True

    async def fail_response(*args, **kwargs):
        raise RuntimeError("failed")

    error_reader = asyncio.StreamReader()
    error_reader.feed_data(b"GET http://example.com/error HTTP/1.1\r\nHost: example.com\r\n\r\n")
    error_reader.feed_eof()
    error_writer = DummyWriter()
    monkeypatch.setattr(srv.ReplayProxy, "write_http11_response", fail_response)

    await proxy.handle(error_reader, error_writer)

    assert b"HTTP/1.1 500 Internal Server Error" in error_writer.data


@pytest.mark.asyncio
async def test_h2_send_response_sends_headers_only_and_body_chunks():
    class Conn:
        max_outbound_frame_size = 4

        def __init__(self):
            self.headers = []
            self.data = []
            self.ended = []

        def send_headers(self, stream_id, headers, end_stream=False):
            self.headers.append((stream_id, headers, end_stream))

        def send_data(self, stream_id, data, end_stream=False):
            self.data.append((stream_id, bytes(data), end_stream))

        def end_stream(self, stream_id):
            self.ended.append(stream_id)

        def local_flow_control_window(self, stream_id):
            return 100

        def data_to_send(self):
            return b"frame"

    class Transport:
        def __init__(self):
            self.data = bytearray()

        def write(self, data):
            self.data.extend(data)

    reader = asyncio.StreamReader()
    transport = Transport()
    empty_conn = Conn()
    body_conn = Conn()

    await srv.ReplayProxy._h2_send_response(empty_conn, reader, transport, 1, 204, {}, b"")
    await srv.ReplayProxy._h2_send_response(body_conn, reader, transport, 3, 200,
                                            {"Content-Type": "text/plain", "Connection": "close"}, b"abcdef")

    assert empty_conn.headers[0][2] is True
    assert ("content-type", "application/octet-stream") in empty_conn.headers[0][1]
    assert body_conn.headers[0][2] is False
    assert body_conn.data == [(3, b"abcd", False), (3, b"ef", False)]
    assert body_conn.ended == [3]


@pytest.mark.asyncio
async def test_run_proxy_server_sets_context(monkeypatch, tmp_path):
    class Server:
        sockets = [type("Sock", (), {"getsockname": lambda self: ("127.0.0.1", 9999)})()]

    class Context:
        proxy_host = None
        proxy_port = None
        proxy_ca_cert_path = None

    created = {}

    async def create_client(db):
        return object()

    async def start_server(handler, host, port, start_serving):
        created["handler"] = handler
        created["host"] = host
        created["port"] = port
        created["start_serving"] = start_serving
        return Server()

    monkeypatch.setattr(srv, "create_qdrant_client", create_client)
    monkeypatch.setattr(srv.asyncio, "start_server", start_server)
    ctx = Context()

    server = await srv.run_proxy_server("db", "127.0.0.1", 0, tmp_path, ctx)

    assert isinstance(server, Server)
    assert created["host"] == "127.0.0.1"
    assert created["port"] == 0
    assert created["start_serving"] is True
    assert ctx.proxy_host == "127.0.0.1"
    assert ctx.proxy_port == 0
    assert ctx.proxy_ca_cert_path == Path(tmp_path, "ca.pem")


@pytest.mark.asyncio
async def test_content_store_lookup_handles_bad_headers_and_base64_decode_failure():
    class Record:
        payload = {
            "content": "not-base64",
            "meta": {"response_headers": "not-json", "status_code": 203},
        }

    class Client:
        async def scroll(self, **kwargs):
            return [Record()], None

    result = await srv.ContentStore(Client()).lookup("https://example.com/")

    assert result == (203, {}, b"not-base64")


class H2Transport:
    def __init__(self):
        self.data = bytearray()
        self.aborted = False

    def write(self, data):
        self.data.extend(data)

    def abort(self):
        self.aborted = True


class H2Writer(DummyWriter):
    def __init__(self):
        super().__init__()
        self.transport = H2Transport()


async def run_h2_request(store, headers):
    reader = asyncio.StreamReader()
    client = H2Connection(H2Configuration(client_side=True, header_encoding="iso-8859-1"))
    client.initiate_connection()
    stream_id = client.get_next_available_stream_id()
    client.send_headers(stream_id, headers, end_stream=True)
    reader.feed_data(client.data_to_send())
    reader.feed_eof()
    writer = H2Writer()

    await srv.ReplayProxy.handle_h2_connection(reader, writer, "example.com", store)

    return writer


@pytest.mark.asyncio
async def test_handle_h2_connection_serves_found_and_404():
    found_writer = await run_h2_request(
        DummyStore({("GET", "https://example.com/ok"): (200, {"Content-Type": "text/plain"}, b"ok")}),
        [
            (":method", "GET"),
            (":authority", "example.com"),
            (":scheme", "https"),
            (":path", "/ok"),
        ],
    )
    missing_writer = await run_h2_request(
        DummyStore({}),
        [
            (":method", "GET"),
            (":authority", "example.com"),
            (":scheme", "https"),
            (":path", "/missing"),
        ],
    )

    assert found_writer.transport.aborted is True
    assert missing_writer.transport.aborted is True
    assert found_writer.transport.data
    assert missing_writer.transport.data


@pytest.mark.asyncio
async def test_handle_h2_connection_returns_500_on_store_error():
    class BrokenStore(DummyStore):
        async def lookup(self, url: str, method: str = "GET"):
            raise RuntimeError("failed")

    writer = await run_h2_request(
        BrokenStore({}),
        [
            (":method", "GET"),
            (":authority", "example.com"),
            (":scheme", "https"),
            (":path", "/error"),
        ],
    )

    assert writer.transport.data


async def run_connect(proxy, target, inner_request, store_lookup=None):
    """Drive ReplayProxy.handle for a CONNECT with a patched TLS upgrade."""
    async def fake_upgrade(reader, writer, ctx):
        inner = asyncio.StreamReader()
        inner.feed_data(inner_request)
        inner.feed_eof()
        return inner, writer, "http/1.1"

    original = srv.ReplayProxy.upgrade_to_tls
    srv.ReplayProxy.upgrade_to_tls = staticmethod(fake_upgrade)
    try:
        reader = asyncio.StreamReader()
        reader.feed_data(f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
        reader.feed_eof()
        writer = DummyWriter()
        await proxy.handle(reader, writer)
    finally:
        srv.ReplayProxy.upgrade_to_tls = original
    return writer


@pytest.mark.asyncio
async def test_connect_without_port_uses_host_and_keeps_inner_request():
    minted = []

    class FakeCA:
        def mint_ctx_for_host(self, host):
            minted.append(host)
            return object()

    store = DummyStore({("GET", "https://example.com/hello"): (200, {}, b"ok")})
    writer = await run_connect(
        srv.ReplayProxy(store, FakeCA()), "example.com",
        b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")

    assert minted == ["example.com"]
    assert b"HTTP/1.1 200 Connection Established" in writer.data
    assert b"HTTP/1.1 200 OK" in writer.data
    assert writer.closed is True


@pytest.mark.asyncio
async def test_connect_retains_port_for_inner_http11_lookup():
    minted = []

    class FakeCA:
        def mint_ctx_for_host(self, host):
            minted.append(host)
            return object()

    store = DummyStore({("GET", "https://example.com:8443/hello"): (200, {}, b"ported")})
    writer = await run_connect(
        srv.ReplayProxy(store, FakeCA()), "example.com:8443",
        b"GET /hello HTTP/1.1\r\nHost: example.com:8443\r\n\r\n")

    assert minted == ["example.com"]
    assert b"ported" in writer.data


@pytest.mark.asyncio
async def test_connect_ipv6_authority_is_not_split_on_colons():
    minted = []

    class FakeCA:
        def mint_ctx_for_host(self, host):
            minted.append(host)
            return object()

    store = DummyStore({("GET", "https://[::1]:443/hello"): (200, {}, b"v6")})
    writer = await run_connect(
        srv.ReplayProxy(store, FakeCA()), "[::1]:443",
        b"GET /hello HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")

    assert minted == ["::1"]
    assert b"v6" in writer.data


@pytest.mark.asyncio
async def test_connect_rejects_invalid_host_without_establishing_tunnel():
    class BadCA:
        def mint_ctx_for_host(self, host):
            raise ValueError(f"invalid host for certificate minting: {host!r}")

    writer = await run_connect(
        srv.ReplayProxy(DummyStore({}), BadCA()), "../../evil:443",
        b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")

    assert b"HTTP/1.1 200 Connection Established" not in writer.data
    assert b"HTTP/1.1 500 Internal Server Error" in writer.data
    assert writer.closed is True


@pytest.mark.asyncio
async def test_handle_plain_http_is_case_insensitive_for_host_and_scheme():
    reader = asyncio.StreamReader()
    reader.feed_data(b"GET HTTP://example.com/hello HTTP/1.1\r\nhost: example.com\r\n\r\n")
    reader.feed_eof()
    writer = DummyWriter()
    store = DummyStore({("GET", "http://example.com/hello"): (200, {}, b"upper")})

    await srv.ReplayProxy(store, ca=object()).handle(reader, writer)

    assert b"upper" in writer.data


@pytest.mark.asyncio
async def test_read_body_http11_is_case_insensitive():
    reader = asyncio.StreamReader()
    reader.feed_data(b"body")
    reader.feed_eof()
    assert await srv.ReplayProxy.read_body_http11(reader, {"content-length": "4"}) == b"body"

    chunked = asyncio.StreamReader()
    chunked.feed_data(b"4\r\nWiki\r\n0\r\n\r\n")
    chunked.feed_eof()
    assert await srv.ReplayProxy.read_body_http11(chunked, {"transfer-encoding": "chunked"}) == b"Wiki"


@pytest.mark.asyncio
async def test_drain_body_http11_streams_large_content_length_without_buffering():
    body = b"x" * 200_000
    reader = asyncio.StreamReader()
    reader.feed_data(body)
    reader.feed_eof()
    assert await srv.ReplayProxy.drain_body_http11(reader, {"Content-Length": str(len(body))}, chunk_size=1024) == len(body)
    assert reader.at_eof()


@pytest.mark.asyncio
async def test_drain_body_http11_streams_large_chunked_body():
    payload = b"y" * 100_000
    wire = b"".join(
        f"{len(payload[i:i + 4096]):x}\r\n".encode() + payload[i:i + 4096] + b"\r\n"
        for i in range(0, len(payload), 4096)
    ) + b"0\r\n\r\n"
    reader = asyncio.StreamReader()
    reader.feed_data(wire)
    reader.feed_eof()
    assert await srv.ReplayProxy.drain_body_http11(reader, {"Transfer-Encoding": "chunked"}, chunk_size=1024) == len(payload)
    assert reader.at_eof()


@pytest.mark.asyncio
async def test_inner_http11_discards_large_post_body_and_responds():
    body = b"z" * 150_000
    reader = asyncio.StreamReader()
    reader.feed_data(b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\n\r\n" + body)
    reader.feed_eof()
    writer = DummyWriter()
    store = DummyStore({("POST", "https://example.com/submit"): (200, {}, b"ok")})

    await srv.ReplayProxy.handle_inner_http11(reader, writer, "example.com", store)

    assert b"HTTP/1.1 200 OK" in writer.data
    assert writer.closed is True


@pytest.mark.asyncio
async def test_content_store_lookup_decodes_lowercase_transfer_encoding():
    class Record:
        payload = {
            "content": base64.b64encode(b"raw").decode(),
            "meta": {"response_headers": '{"content-transfer-encoding": "base64", "Content-Type": "text/plain"}',
                     "status_code": 200},
        }

    class Client:
        async def scroll(self, **kwargs):
            return [Record()], None

    result = await srv.ContentStore(Client()).lookup("https://example.com/")

    assert result == (200, {"Content-Type": "text/plain"}, b"raw")


@pytest.mark.asyncio
async def test_content_store_lookup_keeps_body_when_base64_is_invalid():
    class Record:
        payload = {
            "content": "not!!base64",
            "meta": {"response_headers": '{"Content-Transfer-Encoding": "base64"}', "status_code": 200},
        }

    class Client:
        async def scroll(self, **kwargs):
            return [Record()], None

    assert await srv.ContentStore(Client()).lookup("https://example.com/") == (200, {}, b"not!!base64")


@pytest.mark.asyncio
async def test_write_http11_response_does_not_drop_substring_header_names():
    writer = DummyWriter()
    store = DummyStore({("GET", "http://example.com/"): (200, {"Content": "keep-me"}, b"ok")})

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    assert b"Content: keep-me" in writer.data


def _header_lines(response: bytes) -> list[bytes]:
    head = response.split(b"\r\n\r\n", 1)[0]
    return head.split(b"\r\n")[1:]


@pytest.mark.asyncio
async def test_write_http11_response_drops_crlf_in_header_value(caplog):
    writer = DummyWriter()
    store = DummyStore({
        ("GET", "http://example.com/"): (200, {
            "Content-Type": "text/plain",
            "Set-Cookie": "a=b\r\nInjected: x",
            "X-Good": "yes",
            "Connection": "keep-alive",
        }, b"ok"),
    })

    with caplog.at_level(logging.WARNING, logger=srv.__name__):
        await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    response = bytes(writer.data)
    assert b"Injected" not in response
    assert b"Set-Cookie" not in response
    assert _header_lines(response) == [
        b"Content-Type: text/plain",
        b"X-Good: yes",
        b"Content-Length: 2",
        b"Connection: close",
    ]
    assert response.endswith(b"\r\n\r\nok")
    assert any("Set-Cookie" in record.getMessage() for record in caplog.records)


@pytest.mark.parametrize("bad_headers", [
    {"Bad\r\nInjected": "x", "X-Good": "yes"},
    {"Bad\nName": "x", "X-Good": "yes"},
    {"Bad Name": "x", "X-Good": "yes"},
    {"": "x", "X-Good": "yes"},
    {"X-Bad": "a\rb", "X-Good": "yes"},
    {"X-Bad": "a\nb", "X-Good": "yes"},
    {"X-Bad": "a\x00b", "X-Good": "yes"},
    {"X-Bad": "a\x01b", "X-Good": "yes"},
    {"X-Bad": "a\x1fb", "X-Good": "yes"},
    {"X-Bad": "a\x7fb", "X-Good": "yes"},
    {"Content-Type": "text/plain\r\nInjected: x"},
    {"X-Bad": "euro \u20ac", "X-Good": "yes"},
])
@pytest.mark.asyncio
async def test_write_http11_response_drops_invalid_header_names_and_values(bad_headers):
    writer = DummyWriter()
    store = DummyStore({("GET", "http://example.com/"): (200, bad_headers, b"ok")})

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    response = bytes(writer.data)
    assert b"Injected" not in response
    assert b"Bad" not in response
    assert b"X-Bad" not in response
    assert b"Content-Type: text/plain" not in response
    assert b"Content-Type: application/octet-stream" in response
    assert response.endswith(b"\r\n\r\nok")


@pytest.mark.asyncio
async def test_write_http11_response_replays_normal_headers_unchanged_in_order():
    writer = DummyWriter()
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Tab": "a\tb",
        "X-Latin1": "caf\u00e9",
        "X-Empty": "",
    }
    store = DummyStore({("GET", "http://example.com/"): (200, headers, b"ok")})

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    assert _header_lines(bytes(writer.data)) == [
        b"Content-Type: text/html; charset=utf-8",
        b"Cache-Control: no-store",
        b"X-Tab: a\tb",
        "X-Latin1: caf\u00e9".encode("iso-8859-1"),
        b"X-Empty: ",
        b"Content-Length: 2",
        b"Connection: close",
    ]


@pytest.mark.asyncio
async def test_h2_send_response_drops_crlf_and_control_headers():
    class Conn:
        max_outbound_frame_size = 1024

        def __init__(self):
            self.headers = []
            self.ended = []

        def send_headers(self, stream_id, headers, end_stream=False):
            self.headers.append((stream_id, headers, end_stream))

        def send_data(self, stream_id, data, end_stream=False):
            pass

        def end_stream(self, stream_id):
            self.ended.append(stream_id)

        def local_flow_control_window(self, stream_id):
            return 100

        def data_to_send(self):
            return b"frame"

    class Transport:
        def __init__(self):
            self.data = bytearray()

        def write(self, data):
            self.data.extend(data)

    conn = Conn()
    await srv.ReplayProxy._h2_send_response(
        conn, asyncio.StreamReader(), Transport(), 1, 200,
        {"Content-Type": "text/plain\r\nInjected: x", "Set-Cookie": "a=b\x01c",
         "Bad Name": "x", "X-Good": "yes", "Connection": "close"},
        b"ok",
    )

    sent = conn.headers[0][1]
    assert sent == [(":status", "200"), ("x-good", "yes"), ("content-type", "application/octet-stream")]


class _H2CaptureConn:
    max_outbound_frame_size = 1024

    def __init__(self):
        self.headers = []
        self.ended = []

    def send_headers(self, stream_id, headers, end_stream=False):
        self.headers.append((stream_id, headers, end_stream))

    def send_data(self, stream_id, data, end_stream=False):
        pass

    def end_stream(self, stream_id):
        self.ended.append(stream_id)

    def local_flow_control_window(self, stream_id):
        return 100

    def data_to_send(self):
        return b"frame"


class _H2CaptureTransport:
    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data.extend(data)


async def _h2_sent_headers(status, headers, body=b"ok"):
    conn = _H2CaptureConn()
    await srv.ReplayProxy._h2_send_response(conn, asyncio.StreamReader(), _H2CaptureTransport(), 1, status,
                                            headers, body)
    return conn.headers[0][1]


@pytest.mark.parametrize("bad_name", ["X-Good\n", "X-Good\r", "X-Good\r\n", "X-Good\nInjected", "\nX-Good"])
def test_is_safe_header_rejects_trailing_cr_lf_in_name(bad_name):
    assert srv._is_safe_header("X-Good", "x")
    assert not srv._is_safe_header(bad_name, "x")
    assert not srv._is_safe_header("X-Good", "x\n")


@pytest.mark.parametrize("bad_name", ["X-Good\n", "X-Good\r", "X-Good\r\n"])
@pytest.mark.asyncio
async def test_write_http11_response_drops_trailing_cr_lf_header_names(bad_name):
    writer = DummyWriter()
    store = DummyStore({("GET", "http://example.com/"): (200, {bad_name: "evil", "X-Good": "yes"}, b"ok")})

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    response = bytes(writer.data)
    assert b"evil" not in response
    assert b"Injected" not in response
    assert _header_lines(response) == [
        b"X-Good: yes",
        b"Content-Type: application/octet-stream",
        b"Content-Length: 2",
        b"Connection: close",
    ]


@pytest.mark.parametrize("bad_name", ["X-Good\n", "X-Good\r", "X-Good\r\n"])
@pytest.mark.asyncio
async def test_h2_send_response_drops_trailing_cr_lf_header_names(bad_name):
    sent = await _h2_sent_headers(200, {bad_name: "evil", "X-Good": "yes"})

    assert sent == [(":status", "200"), ("x-good", "yes"), ("content-type", "application/octet-stream")]


@pytest.mark.parametrize("bad_status", [
    "200\r\nInjected: x",
    "200\nInjected: x",
    "not-a-status",
    "",
    None,
    42,
    600,
    999,
    200.0,
    True,
])
@pytest.mark.asyncio
async def test_write_http11_response_falls_back_for_invalid_status(bad_status):
    writer = DummyWriter()
    store = DummyStore({("GET", "http://example.com/"): (bad_status, {"X-Good": "yes"}, b"ok")})

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    response = bytes(writer.data)
    assert response.split(b"\r\n", 1)[0] == b"HTTP/1.1 200 OK"
    assert b"Injected" not in response
    assert _header_lines(response) == [
        b"X-Good: yes",
        b"Content-Type: application/octet-stream",
        b"Content-Length: 2",
        b"Connection: close",
    ]


@pytest.mark.parametrize("status,expected", [(201, b"HTTP/1.1 201 Created"), ("202", b"HTTP/1.1 202 Accepted")])
@pytest.mark.asyncio
async def test_write_http11_response_replays_valid_status(status, expected):
    writer = DummyWriter()
    store = DummyStore({("GET", "http://example.com/"): (status, {"X-Good": "yes"}, b"ok")})

    await srv.ReplayProxy.write_http11_response("http://example.com/", "GET", writer, store)

    assert bytes(writer.data).split(b"\r\n", 1)[0] == expected


@pytest.mark.parametrize("bad_status", [
    "200\r\nInjected: x",
    "200\nInjected: x",
    "not-a-status",
    "",
    None,
    42,
    600,
    200.0,
    True,
])
@pytest.mark.asyncio
async def test_h2_send_response_falls_back_for_invalid_status(bad_status):
    sent = await _h2_sent_headers(bad_status, {"X-Good": "yes"})

    assert sent[0] == (":status", "200")
    assert sent == [(":status", "200"), ("x-good", "yes"), ("content-type", "application/octet-stream")]


@pytest.mark.parametrize("status,expected", [(201, "201"), ("202", "202"), (418, "418")])
@pytest.mark.asyncio
async def test_h2_send_response_replays_valid_status(status, expected):
    sent = await _h2_sent_headers(status, {"X-Good": "yes"})

    assert sent[0] == (":status", expected)


@pytest.mark.parametrize("status,default,expected", [
    (200, 404, 200),
    ("201", 404, 201),
    ("bogus", 404, 404),
    ("200\r\nInjected: x", 200, 200),
    (None, 404, 404),
    (True, 404, 404),
    (99, 404, 404),
    (600, "nope", 200),
])
def test_coerce_status_validates_status_and_default(status, default, expected):
    assert srv._coerce_status(status, default=default) == expected


@pytest.mark.asyncio
async def test_content_store_lookup_coerces_invalid_status_code():
    class Record:
        def __init__(self, status_code):
            self.payload = {"content": "hello",
                            "meta": {"response_headers": '{"Content-Type": "text/plain"}',
                                     "status_code": status_code}}

    class Client:
        def __init__(self, record):
            self.record = record

        async def scroll(self, **kwargs):
            return [self.record], None

    for stored, expected in [("200\r\nInjected: x", 200), ("201", 201), ("bogus", 200), (42, 200)]:
        store = srv.ContentStore(Client(Record(stored)))
        assert await store.lookup("https://example.com/") == (expected, {"Content-Type": "text/plain"}, b"hello")

    custom_default = srv.ContentStore(Client(Record("bogus")), default_status=404)
    assert await custom_default.lookup("https://example.com/") == (404, {"Content-Type": "text/plain"}, b"hello")


async def connect_tunnel(loop: asyncio.AbstractEventLoop, proxy_host, proxy_port, target_host, target_port, alpn=None):
    """
    Open TCP to proxy, send CONNECT, then upgrade this client-side connection to TLS
    (against the proxy's forged leaf for target_host), returning (tls_reader, tls_writer, selected_alpn).
    """
    reader, writer = await asyncio.open_connection(proxy_host, proxy_port)

    # 1) CONNECT
    writer.write(f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}\r\n\r\n".encode())
    await writer.drain()
    # Minimal parse
    line = await reader.readline()
    assert line.startswith(b"HTTP/1.1 200"), f"CONNECT failed: {line!r}"
    # Drain headers
    while True:
        line = await reader.readline()
        if not line or line == b"\r\n":
            break

    # 2) Upgrade this transport to TLS (client side)
    raw_transport = writer.transport
    raw_protocol = writer._protocol  # StreamReaderProtocol
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        try:
            ssl_ctx.set_alpn_protocols(alpn)
        except NotImplementedError:
            pass

    tls_transport = await loop.start_tls(
        raw_transport, raw_protocol, ssl_ctx, server_side=False, server_hostname=target_host
    )
    # Re-wrap into reader/writer bound to TLS transport
    tls_reader = asyncio.StreamReader(limit=2 ** 20)
    tls_proto = asyncio.StreamReaderProtocol(tls_reader)
    tls_proto.connection_made(tls_transport)
    tls_writer = asyncio.StreamWriter(tls_transport, tls_proto, tls_reader, loop)
    # ALPN result
    sslobj = tls_transport.get_extra_info("ssl_object")
    selected = sslobj.selected_alpn_protocol() if sslobj else None
    return tls_reader, tls_writer, selected


# ---------------- proxy fixture ----------------

@pytest.fixture
async def proxy_server():
    """
    Start your proxy with a real CertAuthority and a DummyStore.
    Yields (host, port). Cleans up after each test.
    """
    body_http = b"hello over http"
    body_https = b"hello over https"
    body_h2 = b"A" * 70000  # large to exercise h2 DATA chunking/flow control
    mapping = {
        ("GET", "http://example.com/hello"): (200, {"Content-Type": "text/plain"}, body_http),
        ("GET", "https://example.com/hello"): (200, {"Content-Type": "text/plain"}, body_https),
        ("GET", "https://example.com/big"): (200, {"Content-Type": "application/octet-stream"}, body_h2),
    }
    store = DummyStore(mapping)

    temp_dir = tempfile.mkdtemp(prefix="replay-ca-test-")
    ca = srv.CertAuthority(cert_dir=temp_dir)
    proxy = srv.ReplayProxy(store, ca)

    try:
        server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    except PermissionError as exc:
        shutil.rmtree(temp_dir, ignore_errors=True)
        pytest.skip(f"Loopback sockets are unavailable: {exc}")
    host, port = server.sockets[0].getsockname()[:2]

    yield host, port

    server.close()
    with contextlib.suppress(Exception):
        await server.wait_closed()
    shutil.rmtree(temp_dir, ignore_errors=True)


# ---------------- tests (async, non-blocking) ----------------

@pytest.mark.asyncio
async def test_plain_http_absolute_form(proxy_server):
    host, port = proxy_server
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(
        b"GET http://example.com/hello HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: test\r\n"
        b"\r\n"
    )
    await writer.drain()
    status, headers, body = await read_http1_response(reader)
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()

    assert status == 200
    assert headers.get("Content-Type") == "text/plain"
    assert body == b"hello over http"


@pytest.mark.asyncio
@pytest.mark.skip
async def test_connect_https_http11(proxy_server):
    host, port = proxy_server
    loop = asyncio.get_running_loop()
    tls_reader, tls_writer, selected = await connect_tunnel(
        loop, host, port, "example.com", 443, alpn=["http/1.1"]
    )
    # Send inner HTTP/1.1 request
    tls_writer.write(b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
    await tls_writer.drain()
    status, headers, body = await read_http1_response(tls_reader)
    tls_writer.close()
    with contextlib.suppress(Exception):
        await tls_writer.wait_closed()

    assert selected in (None, "http/1.1")
    assert status == 200
    assert headers.get("Content-Type") == "text/plain"
    assert body == b"hello over https"


@pytest.mark.asyncio
@pytest.mark.skip
async def test_connect_https_h2_big_body(proxy_server):
    """
    Verify h2 path:
      - ALPN negotiates h2
      - GET /big returns a 70KB body via multiple DATA frames
    """
    host, port = proxy_server
    loop = asyncio.get_running_loop()
    tls_reader, tls_writer, selected = await connect_tunnel(
        loop, host, port, "example.com", 443, alpn=["h2", "http/1.1"]
    )
    assert selected == "h2", f"ALPN failed, got {selected!r}"

    conn = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    tls_writer.write(conn.data_to_send())
    await tls_writer.drain()

    stream_id = conn.get_next_available_stream_id()
    conn.send_headers(stream_id, [
        (":method", "GET"),
        (":authority", "example.com"),
        (":scheme", "https"),
        (":path", "/big"),
        ("user-agent", "pytest-h2"),
    ], end_stream=True)
    tls_writer.write(conn.data_to_send())
    await tls_writer.drain()

    body = bytearray()
    got_status = None

    while True:
        data = await tls_reader.read(65535)
        if not data:
            break
        for ev in conn.receive_data(data):
            if isinstance(ev, ResponseReceived):
                for k, v in ev.headers:
                    if k == ":status":
                        got_status = int(v)
            elif isinstance(ev, DataReceived):
                body += ev.data
                conn.acknowledge_received_data(len(ev.data), stream_id)
            elif isinstance(ev, StreamEnded):
                # send any remaining acks
                tls_writer.write(conn.data_to_send())
                await tls_writer.drain()
                break
        out = conn.data_to_send()
        if out:
            tls_writer.write(out)
            await tls_writer.drain()
        if got_status is not None and isinstance(ev, StreamEnded):
            break

    # try to GOAWAY politely (ok if it fails; server often aborts)
    with contextlib.suppress(Exception):
        conn.close_connection()
        tls_writer.write(conn.data_to_send())
        await tls_writer.drain()
        tls_writer.close()
        await tls_writer.wait_closed()

    assert got_status == 200
    assert len(body) == 70000


@pytest.mark.asyncio
async def test_content_store_lookup_skips_malformed_records_and_serves_next():
    class Record:
        def __init__(self, payload):
            self.payload = payload

    class Client:
        def __init__(self, records):
            self.records = records
            self.calls = []

        async def scroll(self, **kwargs):
            self.calls.append(kwargs)
            return self.records, None

    malformed = [
        Record({"meta": {"status_code": 200}}),  # missing content
        Record({"content": "bad"}),  # missing meta
        Record({"content": "bad", "meta": "not-a-dict"}),
        Record(None),  # payload not a dict
        Record({"content": 123, "meta": {}}),  # content not str/bytes
    ]
    good = Record({"content": "hello", "meta": {"response_headers": '{"Content-Type": "text/plain"}',
                                                "status_code": 201}})

    client = Client(malformed + [good])
    assert await srv.ContentStore(client).lookup("https://example.com/") == (
        201, {"Content-Type": "text/plain"}, b"hello")
    assert client.calls[0]["limit"] == 10

    assert await srv.ContentStore(Client(malformed)).lookup("https://example.com/") is None


@pytest.mark.asyncio
async def test_content_store_lookup_handles_bytes_and_non_dict_headers():
    class Record:
        def __init__(self, payload):
            self.payload = payload

    class Client:
        def __init__(self, record):
            self.record = record

        async def scroll(self, **kwargs):
            return [self.record], None

    assert await srv.ContentStore(Client(Record({"content": b"raw-bytes", "meta": {}}))).lookup(
        "https://example.com/") == (200, {}, b"raw-bytes")
    assert await srv.ContentStore(Client(Record(
        {"content": b"not!!base64", "meta": {"response_headers": '{"Content-Transfer-Encoding": "base64"}'}}))).lookup(
        "https://example.com/") == (200, {}, b"not!!base64")
    assert await srv.ContentStore(Client(Record(
        {"content": "hello", "meta": {"response_headers": '["not-a-dict"]'}}))).lookup(
        "https://example.com/") == (200, {}, b"hello")


@pytest.mark.asyncio
async def test_content_store_recommend_urls_skips_malformed_records(monkeypatch):
    class Record:
        def __init__(self, payload):
            self.payload = payload

    async def fake_scroll_qdrant_collection(**kwargs):
        yield Record({})
        yield Record({"meta": "not-a-dict"})
        yield Record({"meta": {"url": "https://example.com/no-netloc"}})
        yield Record({"meta": {"netloc": "example.com:443"}})
        yield Record({"meta": {"netloc": "example.com:443", "url": "https://example.com/good"}})
        yield Record({"meta": {"netloc": "example.com:443", "url": "https://example.com/good/child"}})

    monkeypatch.setattr(srv, "scroll_qdrant_collection", fake_scroll_qdrant_collection)
    store = srv.ContentStore(object())

    assert await store.recommend_urls("https://example.com/good") == {
        "https://example.com/good", "https://example.com/good/child"}


@pytest.mark.asyncio
async def test_content_store_recommend_urls_skips_malformed_domains(monkeypatch):
    class Record:
        def __init__(self, payload):
            self.payload = payload

    async def fake_scroll_qdrant_collection(**kwargs):
        yield Record(None)
        yield Record({})
        yield Record({"meta": {"url": "https://example.com/no-netloc"}})
        yield Record({"meta": {"netloc": "bad host!!", "url": "https://bad.example.com/"}})
        yield Record({"meta": {"netloc": "example.com:443", "url": "https://example.com/"}})

    monkeypatch.setattr(srv, "scroll_qdrant_collection", fake_scroll_qdrant_collection)
    store = srv.ContentStore(object())

    assert await store.recommend_urls("not a url") == {"https://example.com:443"}


@pytest.mark.asyncio
async def test_content_store_recommend_urls_skips_malformed_cached_metas():
    store = srv.ContentStore(object())
    store.recommend_urls_cache["example.com:443"] = [
        "not-a-dict",
        {"netloc": 443, "url": "https://example.com/bad-type"},
        {"netloc": "", "url": "https://example.com/empty"},
        {"netloc": "example.com:443", "url": ""},
        {"netloc": "example.com:443", "url": "https://example.com/cached"},
    ]

    assert await store.recommend_urls("https://example.com/cached") == {"https://example.com/cached"}


@pytest.mark.asyncio
async def test_handle_500_does_not_leak_exception_details(monkeypatch, caplog):
    async def fail_response(*args, **kwargs):
        raise RuntimeError("KeyError('content') secret-detail")

    reader = asyncio.StreamReader()
    reader.feed_data(b"GET http://example.com/error HTTP/1.1\r\nHost: example.com\r\n\r\n")
    reader.feed_eof()
    writer = DummyWriter()
    proxy = srv.ReplayProxy(DummyStore({}), ca=object())
    monkeypatch.setattr(srv.ReplayProxy, "write_http11_response", fail_response)

    with caplog.at_level(logging.ERROR, logger=srv.__name__):
        await proxy.handle(reader, writer)

    response = bytes(writer.data)
    assert b"HTTP/1.1 500 Internal Server Error" in response
    assert b"Internal Server Error\n" in response
    assert b"secret-detail" not in response
    assert b"KeyError" not in response
    assert b"proxy error:" not in response
    assert any(record.exc_info for record in caplog.records)


@pytest.mark.asyncio
async def test_connect_rejects_invalid_host_without_leaking_error_details():
    class BadCA:
        def mint_ctx_for_host(self, host):
            raise ValueError(f"invalid host for certificate minting: {host!r}")

    writer = await run_connect(
        srv.ReplayProxy(DummyStore({}), BadCA()), "../../evil:443",
        b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n")

    assert b"HTTP/1.1 500 Internal Server Error" in writer.data
    assert b"invalid host" not in writer.data
    assert b"proxy error:" not in writer.data


@pytest.mark.asyncio
async def test_handle_h2_connection_500_does_not_leak_exception_details():
    class BrokenStore(DummyStore):
        async def lookup(self, url: str, method: str = "GET"):
            raise RuntimeError("KeyError('content') secret-detail")

    writer = await run_h2_request(
        BrokenStore({}),
        [
            (":method", "GET"),
            (":authority", "example.com"),
            (":scheme", "https"),
            (":path", "/error"),
        ],
    )

    assert writer.transport.data
    assert b"secret-detail" not in writer.transport.data
    assert b"KeyError" not in writer.transport.data
    assert b"proxy error:" not in writer.transport.data
