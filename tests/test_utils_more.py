import asyncio
import datetime
import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from haystack import Document

import shyhurricane.utils as utils


@pytest.mark.parametrize("value", [None, "false", "0", "off", "no", "invalid", "", "1", "true", "TRUE", "yes", "on", " On "])
def test_mps_memory_logging_requires_heap_profiling(monkeypatch, caplog, value):
    if value is None:
        monkeypatch.delenv("ENABLE_HEAP_PROFILING", raising=False)
    else:
        monkeypatch.setenv("ENABLE_HEAP_PROFILING", value)
    memory = Mock(return_value=1024**2)
    monkeypatch.setattr(utils, "torch", SimpleNamespace(
        cuda=SimpleNamespace(is_available=lambda: False),
        backends=SimpleNamespace(mps=SimpleNamespace(is_available=lambda: True)),
        mps=SimpleNamespace(
            current_allocated_memory=memory,
            driver_allocated_memory=memory,
            recommended_max_memory=memory,
        ),
    ))
    with caplog.at_level(logging.INFO, logger=utils.logger.name):
        utils.log_gpu_memory_summary()
    enabled = value is not None and value.strip().lower() in {"1", "true", "yes", "on"}
    assert memory.call_count == (3 if enabled else 0)
    assert ("--- MPS Device ---" in caplog.text) == enabled
    if enabled:
        assert "Allocated:        1.00 MB" in caplog.text
        assert "Driver Allocated: 1.00 MB" in caplog.text
        assert "Recommended Max:  1.00 MB" in caplog.text
    else:
        assert caplog.text == ""


def test_url_domain_http_and_sort_helpers():
    parsed = utils.urlparse_ext("https://[::1]/path?q=1")
    assert parsed.netloc == "[::1]:443"
    assert utils.extract_domain("127.0.0.1") == ""
    assert utils.extract_domain("internal") == "internal"

    request = "POST /x HTTP/1.1\nHost: example.com\nAccept: a\nAccept: b\n\nbody\nHTTP/1.1 201 Created\nX: y\n\nok"
    method, path, version, headers, body, response = utils.parse_http_request(request)
    status, response_headers, response_body = utils.parse_http_response("HTTP/1.1 200 OK\nSet-Cookie: a\nSet-Cookie: b\n\nbody")

    assert (method, path, version) == ("POST", "/x", "HTTP/1.1")
    assert headers["Accept"] == "a, b"
    assert body == "body"
    assert response.startswith("HTTP/1.1 201")
    assert status == 200
    assert response_headers["Set-Cookie"] == "a, b"
    assert response_body == "body"

    docs = [
        Document(content="a", meta={"url": "u", "http_method": "GET"}, score=0.1),
        Document(content="b", meta={"url": "u", "http_method": "GET"}, score=0.9),
        Document(content="c", meta={"url": "v", "http_method": "POST"}, score=0.2),
    ]
    assert [doc.content for doc in utils.documents_sort_unique(docs, limit=1)] == ["b"]


def test_soup_filter_path_and_encoding_helpers(monkeypatch, tmp_path):
    html = """
    <html><head>
      <meta property="og:title" content="OG title">
      <meta name="twitter:description" content="Twitter desc">
    </head></html>
    """
    title, description = utils.BeautifulSoupExtractor().extract(html)

    monkeypatch.setattr(utils.os.path, "exists", lambda path: False)
    state_path = utils.get_state_path("db:name", "state")

    assert title == "OG title"
    assert description == "Twitter desc"
    assert utils.remove_unencodable("a\udcffb") == "ab"
    assert state_path == tmp_path / "application_data/state"
    assert utils.get_log_path("db:name", "log.txt").name == "log.txt"
    assert utils.b64(b"ok") == "b2s="


def test_urlparse_ext_keeps_brackets_for_ipv6_with_userinfo():
    parsed = utils.urlparse_ext("http://user@[::1]:8080/p")
    assert parsed.netloc == "[::1]:8080"
    assert parsed.hostname == "::1"
    assert parsed.port == 8080


def test_soup_extractor_prefers_name_description_over_lower_priority_metas():
    html = """
    <html><head>
      <meta name="description" content="Plain desc">
      <meta property="og:description" content="OG desc">
      <meta name="twitter:description" content="Twitter desc">
      <meta itemprop="description" content="itemprop desc">
    </head></html>
    """
    assert utils.BeautifulSoupExtractor().extract(html)[1] == "Plain desc"


def test_soup_extractor_extracts_description_when_title_present():
    html = """
    <html><head><title>Page title</title>
      <meta name="description" content="Page desc">
    </head></html>
    """
    assert utils.BeautifulSoupExtractor().extract(html) == ("Page title", "Page desc")


def test_soup_extractor_uses_og_description_when_plain_description_absent():
    html = """
    <html><head>
      <meta property="og:description" content="OG desc">
      <meta name="twitter:description" content="Twitter desc">
      <meta itemprop="description" content="itemprop desc">
    </head></html>
    """
    assert utils.BeautifulSoupExtractor().extract(html)[1] == "OG desc"


def test_parse_to_iso8601_unknown_timezone_abbreviation_raises_value_error():
    with pytest.raises(ValueError):
        utils.parse_to_iso8601("Sat Jul 19 08:23:11 XYZ 2025")
    with pytest.raises(ValueError):
        utils.parse_to_iso8601("Sat, 19 Jul 2025 13:23:10 XYZ")


def test_query_to_netloc_rejects_hosts_with_spaces_or_extra_colons():
    assert utils.query_to_netloc("not a host:80") == (None, None)
    assert utils.query_to_netloc("example.com:80:90") == (None, None)
    assert utils.query_to_netloc("bad_domain:80") == ("bad_domain", 80)


def test_port_zero_rejected_by_urlparse_ext_but_host_scoped_by_query_to_netloc():
    with pytest.raises(ValueError):
        utils.urlparse_ext("http://example.com:0/")
    # Host-scoped, not a (None, None) wildcard, matching negative/>65535 ports.
    assert utils.query_to_netloc("example.com:0") == ("example.com", None)
    assert utils.query_to_netloc("[::1]:0") == ("::1", None)


def test_format_detectors_require_object_containers():
    assert utils.is_katana_jsonl('{"request": "endpoint", "response": {}, "timestamp": "t"}') is False
    assert utils.is_har_json('{"log": "entries"}') is False
    assert utils.is_katana_jsonl(
        '{"request": {"endpoint": "https://example.com/"}, "response": {}, "timestamp": "t"}') is True
    assert utils.is_har_json('{"log": {"entries": []}}') is True


def test_time_hosts_networks_stream_and_query_edges():
    assert utils.parse_to_iso8601("Sat Jul 19 08:23:11 CDT 2025")[0].endswith("-05:00")
    assert utils.parse_to_iso8601("Sat, 19 Jul 2025 13:23:10 GMT")[0].endswith("+00:00")
    with pytest.raises(ValueError):
        utils.parse_to_iso8601("not a time")

    assert utils.filter_hosts_and_addresses(["localhost", "example.com", "127.0.0.1", "bad host"]) == [
        "localhost", "example.com", "127.0.0.1"]
    assert utils.filter_ip_networks(["127.0.0.1", "192.168.0.0/24", "example.com"]) == [
        "127.0.0.1", "192.168.0.0/24"]

    async def chunks():
        yield b"one\nt"
        yield b"wo\nthree"

    assert asyncio.run(_collect(utils.stream_lines(chunks()))) == ["one", "two", "three"]
    assert utils.query_to_netloc("example.com:8443") == ("example.com", 8443)
    assert utils.query_to_netloc("not a host") == ("not a host", None)


async def _collect(agen):
    return [item async for item in agen]


def test_logging_hardware_and_coerce_fallbacks(monkeypatch, caplog):
    caplog.set_level(logging.INFO)

    class Cuda:
        @staticmethod
        def is_available():
            return True

        @staticmethod
        def device_count():
            return 1

        @staticmethod
        def get_device_name(index):
            return "GPU"

        @staticmethod
        def mem_get_info(index):
            return 1024, 2048

        @staticmethod
        def memory_allocated(index):
            return 512

        @staticmethod
        def memory_reserved(index):
            return 256

    monkeypatch.setattr(utils.torch, "cuda", Cuda())
    utils.log_gpu_memory_summary()
    assert "CUDA Devices" in caplog.text

    monkeypatch.setattr(utils.os, "process_cpu_count", lambda: (_ for _ in ()).throw(RuntimeError()), raising=False)
    monkeypatch.setattr(utils.os, "sched_getaffinity", lambda pid: {1, 2, 3}, raising=False)
    assert utils.process_cpu_count() == 3
    monkeypatch.setattr(utils.os, "sched_getaffinity", lambda pid: (_ for _ in ()).throw(RuntimeError()), raising=False)
    monkeypatch.setattr(utils.os, "cpu_count", lambda: 7)
    assert utils.process_cpu_count() == 7

    assert utils.coerce_to_list((1, 2), int) == [1, 2]
    assert utils.coerce_to_list(5, int) == [5]
    assert utils.coerce_to_dict(["a", "1", "b"]) == {"a": "1", "b": None}
    assert utils.coerce_to_dict("a:1,b:2") == {"a": "1", "b": "2"}


def test_log_timestamp_uses_utc_and_minute_precision(monkeypatch):
    class Clock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is datetime.UTC
            return cls(2026, 1, 2, 3, 4, 59, tzinfo=tz)

    monkeypatch.setattr(utils.datetime, "datetime", Clock)
    assert utils.get_log_timestamp() == "202601020304"


@pytest.mark.parametrize("value", [None, "false", "0", "off", "no", "invalid", ""])
def test_heap_profiling_disabled_never_imports_guppy(monkeypatch, value):
    import builtins

    if value is None:
        monkeypatch.delenv("ENABLE_HEAP_PROFILING", raising=False)
    else:
        monkeypatch.setenv("ENABLE_HEAP_PROFILING", value)
    original = builtins.__import__
    def guarded(name, *args, **kwargs):
        assert name != "guppy", "Disabled profiling imported guppy"
        return original(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(utils.logger, "isEnabledFor", lambda level: True)
    utils.log_heap_stats()


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on", " On "])
@pytest.mark.parametrize("debug", [False, True])
def test_heap_profiling_requires_opt_in_and_debug(monkeypatch, value, debug):
    import sys
    from types import SimpleNamespace
    from unittest.mock import Mock

    heap = Mock()
    heap.heap.return_value = list(range(20))
    factory = Mock(return_value=heap)
    monkeypatch.setenv("ENABLE_HEAP_PROFILING", value)
    monkeypatch.setitem(sys.modules, "guppy", SimpleNamespace(hpy=factory))
    monkeypatch.setattr(utils.logger, "isEnabledFor", lambda level: debug)
    utils.log_heap_stats()
    assert factory.call_count == int(debug)
    assert heap.heap.call_count == int(debug)


def test_heap_profiling_missing_optional_module(monkeypatch, caplog):
    import sys

    monkeypatch.setenv("ENABLE_HEAP_PROFILING", "true")
    monkeypatch.setitem(sys.modules, "guppy", None)
    with caplog.at_level(logging.DEBUG, logger=utils.logger.name):
        utils.log_heap_stats()
    assert "Install guppy3" in caplog.text
