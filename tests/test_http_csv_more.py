import base64
import csv
import io

import pytest

from shyhurricane.http_csv import http_csv_generator, is_http_csv, parse_headers


def generate(rows):
    buffer = io.StringIO()
    csv.writer(buffer).writerows(rows)
    buffer.seek(0)
    return list(http_csv_generator(buffer))


def b64(text):
    return base64.b64encode(text.encode()).decode()


REQUEST = "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"
RESPONSE = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
TIME = "2024-01-01 10:00:00"
URL = "http://example.com/x"
REQUEST_HEADERS = "Host: example.com\r\nUser-Agent: test\r\nAccept: text/html"
RESPONSE_HEADERS = "Content-Type: text/html\r\nServer: test\r\nX-Test: 1"


def test_is_http_csv_detection_edges():
    assert is_http_csv("Time,Request.Headers,Response.Headers", None) is True
    assert is_http_csv("", None) is False
    assert is_http_csv("", '{"request": true}') is False
    assert is_http_csv("", "a,b,c,d,e") is True
    assert is_http_csv("ordinary text", None) is False


def test_parse_headers_combines_duplicates_and_rejects_bad_names():
    headers = parse_headers("Host: example.com\nAccept: text/html\nAccept: application/json\n")

    assert headers == {"Host": "example.com", "Accept": "text/html, application/json"}

    with pytest.raises(ValueError, match="Invalid HTTP header"):
        parse_headers("Bad Header: value")


def test_http_csv_generator_parses_base64_request_and_response():
    request = base64.b64encode(
        b"POST /submit HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\nAccept: */*\r\n\r\nbody"
    ).decode()
    response = base64.b64encode(
        b"HTTP/1.1 201 Created\r\nDate: Sun, 29 Jun 2025 03:44:52 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
    ).decode()
    rows = [
        "URL,Request,Response,Response.RTT\n",
        f"https://example.com/submit,{request},{response},0.25\n",
    ]

    results = list(http_csv_generator(rows))

    assert len(results) == 1
    result = results[0]
    assert result.url == "https://example.com/submit"
    assert result.method == "POST"
    assert result.response_code == 201
    assert result.request_body == "body"
    assert result.response_body == "ok"
    assert result.response_rtt == 0.25


def test_http_csv_generator_skips_incomplete_rows():
    assert list(http_csv_generator(["https://example.com,GET\n"])) == []


def test_http_csv_generator_defaults_missing_timestamp_to_ingestion_time():
    results = generate([[URL, b64(REQUEST), b64(RESPONSE)]])

    assert len(results) == 1
    assert results[0].timestamp
    assert results[0].method == "GET"
    assert results[0].response_code == 200


def test_http_csv_generator_uses_plain_method_column():
    results = generate([[TIME, URL, "POST", "200", REQUEST_HEADERS, RESPONSE_HEADERS]])

    assert len(results) == 1
    assert results[0].method == "POST"
    assert results[0].response_code == 200


def test_http_csv_generator_does_not_treat_status_column_as_method():
    results = generate([[TIME, URL, "200", REQUEST_HEADERS, RESPONSE_HEADERS]])

    assert len(results) == 1
    assert results[0].method == "GET"
    assert results[0].response_code == 200


def test_http_csv_generator_parses_base64_response_after_plain_request_headers():
    results = generate([[TIME, URL, REQUEST_HEADERS, b64(RESPONSE)]])

    assert len(results) == 1
    assert results[0].response_code == 200
    assert results[0].response_headers == {"Content-Type": "text/plain"}
    assert results[0].response_body == "ok"
    assert results[0].request_headers == {"Host": "example.com", "User-Agent": "test", "Accept": "text/html"}


def test_http_csv_generator_keeps_first_response_header_column():
    results = generate([
        [TIME, URL, "GET", "200", REQUEST_HEADERS, RESPONSE_HEADERS, "X-Third: 1\r\nA: 2\r\nB: 3"]
    ])

    assert len(results) == 1
    assert results[0].response_headers == {
        "Content-Type": "text/html", "Server": "test", "X-Test": "1"
    }
