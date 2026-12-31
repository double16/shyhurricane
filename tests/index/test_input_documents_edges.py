import copy
import json
import logging

import pytest

from shyhurricane.index.input_documents import HarDocument, HttpRawDocument, KatanaDocument, IngestableRequestResponse


def test_ingestable_request_response_to_katana_includes_optional_fields():
    rr = IngestableRequestResponse(
        url="https://example.com/",
        timestamp="2025-08-06T12:03:55Z",
        method="POST",
        request_headers={"X-Test": "yes"},
        request_body="body",
        response_code=201,
        response_headers={"Content-Type": "text/plain"},
        response_body="ok",
        response_rtt=0.25,
        technologies=["nginx"],
        forms=[{"action": "/login"}],
    )

    data = json.loads(rr.to_katana())

    assert data["request"]["method"] == "POST"
    assert data["response"]["rtt"] == 0.25
    assert data["response"]["technologies"] == ["nginx"]
    assert data["response"]["forms"] == [{"action": "/login"}]


def test_har_document_invalid_missing_and_header_edges():
    parser = HarDocument()

    assert parser.run("not-json")["request_responses"] == []
    assert parser.run({})["request_responses"] == []
    assert parser.run({"log": {"entries": [{"request": {}}, {"request": {"url": "bad"}, "response": {}}]}})[
               "request_responses"] == []
    assert parser.parse_headers([
        {"name": "accept", "value": "text/html"},
        {"name": "Accept", "value": "application/json"},
        {"name": "", "value": "ignored"},
    ]) == {"Accept": "text/html;application/json"}


def test_har_document_defaults_timestamp_and_handles_missing_time():
    result = HarDocument().run({"log": {"entries": [{
        "request": {"url": "https://example.com/", "method": "get", "headers": []},
        "response": {"status": 204, "headers": []},
    }]}})["request_responses"][0]

    assert result.url == "https://example.com/"
    assert result.method == "GET"
    assert result.response_code == 204
    assert result.response_rtt is None


def test_http_raw_document_bytes_absolute_url_missing_host_and_bad_response():
    parser = HttpRawDocument()
    absolute = (
        b"GET https://example.com/path HTTP/1.1\r\nHost: ignored\r\n\r\n"
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
    )
    no_host = "GET /path HTTP/1.1\r\n\r\nHTTP/1.1 200 OK\r\n\r\nok"
    bad_response = "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\nnot http"

    result = parser.run(absolute)["request_responses"][0]

    assert result.url == "https://example.com/path"
    assert parser.run(no_host)["request_responses"] == []
    assert parser.run(bad_response)["request_responses"] == []


def test_katana_document_dict_multiline_invalid_and_missing_fields():
    parser = KatanaDocument()
    entry = {
        "timestamp": "2025-08-06T12:03:55Z",
        "request": {"endpoint": "https://example.com/", "method": "post",
                    "headers": {"user_agent": "agent", "raw": "remove"}},
        "response": {"status_code": 200, "headers": {"content_type": "text/html", "raw": "remove"},
                     "body": "ok", "technologies": "nginx"},
    }

    parsed = parser.run(entry)["request_responses"][0]
    multiline = parser.run(json.dumps(entry, indent=2))["request_responses"][0]

    assert parsed.method == "POST"
    assert parsed.request_headers == {"User-Agent": "agent"}
    assert parsed.response_headers == {"Content-Type": "text/html"}
    assert parsed.technologies == ["nginx"]
    assert multiline.url == "https://example.com/"
    assert parser.run('{"request": bad')["request_responses"] == []
    assert parser.run({"response": {}})["request_responses"] == []
    assert parser.run({"request": {}, "response": {}})["request_responses"] == []
    assert parser.run({"request": {"endpoint": "https://example.com/"}, "response": {}})["request_responses"] == []
    assert parser.run({"timestamp": "now", "request": {"endpoint": "not a url"}, "response": {"status_code": 200}})[
               "request_responses"] == []


def _katana_entry(url: str = "https://example.com/") -> dict:
    return {
        "timestamp": "2025-08-06T12:03:55Z",
        "request": {"endpoint": url, "method": "get", "headers": {}},
        "response": {"status_code": 200, "headers": {}, "body": "ok"},
    }


def _bad_katana_entry(kind: str) -> dict:
    entry = _katana_entry("https://example.com/bad")
    if kind == "missing_request":
        del entry["request"]
    elif kind == "missing_response":
        del entry["response"]
    elif kind == "missing_status_code":
        entry["response"] = {"headers": {}}
    elif kind == "missing_endpoint":
        entry["request"] = {"method": "GET", "headers": {}}
    elif kind == "malformed_url":
        entry["request"]["endpoint"] = "not a url"
    elif kind == "missing_timestamp":
        del entry["timestamp"]
    elif kind == "non_object_request":
        entry["request"] = None
    elif kind == "request_headers_none":
        entry["request"]["headers"] = None
    elif kind == "request_headers_list":
        entry["request"]["headers"] = []
    elif kind == "request_headers_string":
        entry["request"]["headers"] = "x-test: y"
    elif kind == "response_headers_none":
        entry["response"]["headers"] = None
    elif kind == "response_headers_list":
        entry["response"]["headers"] = []
    elif kind == "method_none":
        entry["request"]["method"] = None
    elif kind == "method_int":
        entry["request"]["method"] = 123
    elif kind == "request_body_dict":
        entry["request"]["body"] = {"field": "value"}
    elif kind == "response_body_int":
        entry["response"]["body"] = 123
    elif kind == "timestamp_int":
        entry["timestamp"] = 12345
    elif kind == "status_code_bad_string":
        entry["response"]["status_code"] = "not-a-code"
    elif kind == "status_code_dict":
        entry["response"]["status_code"] = {"code": 200}
    elif kind == "status_code_none":
        entry["response"]["status_code"] = None
    elif kind == "header_value_non_string":
        entry["request"]["headers"] = {"x-test": 123}
    elif kind == "capture_provenance_list":
        entry["capture_provenance"] = ["source"]
    elif kind == "rtt_dict":
        entry["response"]["rtt"] = {"value": 1}
    elif kind == "forms_dict":
        entry["response"]["forms"] = {"field": "value"}
    elif kind == "technologies_dict_items":
        entry["response"]["technologies"] = [{"name": "nginx"}]
    else:  # pragma: no cover - parametrize ids are fixed
        raise ValueError(kind)
    return entry


@pytest.mark.parametrize("kind", [
    "missing_request", "missing_response", "missing_status_code",
    "missing_endpoint", "malformed_url", "missing_timestamp", "non_object_request",
])
def test_katana_document_skips_bad_entry_and_keeps_valid_entries(kind: str):
    parser = KatanaDocument()
    text = "\n".join(json.dumps(entry) for entry in [
        _katana_entry("https://example.com/first"),
        _bad_katana_entry(kind),
        _katana_entry("https://example.com/last"),
    ])

    results = parser.run(text)["request_responses"]

    assert [result.url for result in results] == [
        "https://example.com/first", "https://example.com/last"]
    assert results[0].method == "GET"
    assert results[0].response_code == 200


@pytest.mark.parametrize("kind", [
    "request_headers_none", "request_headers_list", "request_headers_string",
    "response_headers_none", "response_headers_list",
    "method_none", "method_int",
    "request_body_dict", "response_body_int",
    "timestamp_int",
    "status_code_bad_string", "status_code_dict", "status_code_none",
    "header_value_non_string",
    "capture_provenance_list",
    "rtt_dict", "forms_dict", "technologies_dict_items",
])
def test_katana_document_skips_malformed_field_types_and_keeps_valid_entries(kind: str):
    parser = KatanaDocument()
    text = "\n".join(json.dumps(entry) for entry in [
        _katana_entry("https://example.com/first"),
        _bad_katana_entry(kind),
        _katana_entry("https://example.com/last"),
    ])

    results = parser.run(text)["request_responses"]

    assert [result.url for result in results] == [
        "https://example.com/first", "https://example.com/last"]


@pytest.mark.parametrize("kind", [
    "request_headers_none", "request_headers_list", "request_headers_string",
    "method_none", "method_int", "request_body_dict", "timestamp_int",
    "status_code_bad_string", "header_value_non_string", "capture_provenance_list",
])
def test_katana_document_single_malformed_field_type_returns_empty(kind: str):
    assert KatanaDocument().run(json.dumps(_bad_katana_entry(kind)))["request_responses"] == []


@pytest.mark.parametrize("kind", [
    "missing_request", "missing_response", "missing_status_code",
    "missing_endpoint", "malformed_url", "missing_timestamp", "non_object_request",
])
def test_katana_document_single_bad_entry_returns_empty(kind: str):
    assert KatanaDocument().run(json.dumps(_bad_katana_entry(kind)))["request_responses"] == []


def test_katana_document_all_bad_batch_returns_empty():
    text = "\n".join(json.dumps(_bad_katana_entry(kind)) for kind in (
        "missing_request", "missing_status_code", "malformed_url"))
    text += "\n{not json"

    assert KatanaDocument().run(text)["request_responses"] == []


def test_katana_document_single_valid_entry_unchanged():
    result = KatanaDocument().run(json.dumps(_katana_entry()))["request_responses"][0]

    assert result.url == "https://example.com/"
    assert result.timestamp == "2025-08-06T12:03:55Z"
    assert result.method == "GET"
    assert result.response_code == 200
    assert result.response_body == "ok"


def test_katana_document_skips_non_object_and_malformed_json_lines():
    text = "\n".join([
        json.dumps(_katana_entry("https://example.com/first")),
        json.dumps("just a string"),
        "{not json",
        json.dumps(_katana_entry("https://example.com/last")),
    ])

    results = KatanaDocument().run(text)["request_responses"]

    assert [result.url for result in results] == [
        "https://example.com/first", "https://example.com/last"]


def test_katana_document_logs_skipped_entries(caplog):
    parser = KatanaDocument()
    text = "\n".join(json.dumps(entry) for entry in [
        _katana_entry("https://example.com/first"),
        _bad_katana_entry("missing_request"),
        _bad_katana_entry("malformed_url"),
        _katana_entry("https://example.com/last"),
    ])

    with caplog.at_level(logging.WARNING, logger="shyhurricane.index.input_documents"):
        assert len(parser.run(text)["request_responses"]) == 2

    assert "Missing request" in caplog.text
    assert "Malformed URL: not a url" in caplog.text


def test_katana_document_logs_missing_status_code_and_endpoint(caplog):
    parser = KatanaDocument()
    text = "\n".join(json.dumps(entry) for entry in [
        _bad_katana_entry("missing_status_code"),
        _bad_katana_entry("missing_endpoint"),
    ])

    with caplog.at_level(logging.INFO, logger="shyhurricane.index.input_documents"):
        assert parser.run(text)["request_responses"] == []

    assert "No status_code" in caplog.text
    assert "No endpoint" in caplog.text


def test_katana_document_bad_entry_does_not_mutate_valid_entries():
    first = _katana_entry("https://example.com/first")
    snapshot = copy.deepcopy(first)

    KatanaDocument().run("\n".join(json.dumps(entry) for entry in (
        first, _bad_katana_entry("missing_request"), _katana_entry("https://example.com/last"))))

    assert first == snapshot
