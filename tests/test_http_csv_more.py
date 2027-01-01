import base64
import csv
import io

import pytest

from shyhurricane.http_csv import _looks_like_header_block, http_csv_generator, is_http_csv, parse_headers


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


def test_http_csv_generator_accepts_two_header_request_and_one_header_response():
    results = generate([
        [TIME, URL, "200", "Host: example.com\r\nUser-Agent: test", "Content-Type: text/html"]
    ])

    assert len(results) == 1
    assert results[0].url == URL
    assert results[0].method == "GET"
    assert results[0].response_code == 200
    assert results[0].request_headers == {"Host": "example.com", "User-Agent": "test"}
    assert results[0].response_headers == {"Content-Type": "text/html"}


def test_http_csv_generator_accepts_one_header_blocks():
    results = generate([[TIME, URL, "200", "Host: example.com", "Content-Type: text/html"]])

    assert len(results) == 1
    assert results[0].request_headers == {"Host": "example.com"}
    assert results[0].response_headers == {"Content-Type": "text/html"}
    assert results[0].response_code == 200


def test_http_csv_generator_accepts_one_header_blocks_with_start_lines():
    results = generate([
        [TIME, URL, "200", "GET /x HTTP/1.1\r\nHost: example.com",
         "HTTP/1.1 200 OK\r\nContent-Type: text/html"]
    ])

    assert len(results) == 1
    assert results[0].request_headers == {"Host": "example.com"}
    assert results[0].response_headers == {"Content-Type": "text/html"}
    assert results[0].response_code == 200


def test_http_csv_generator_keeps_three_header_control():
    results = generate([[TIME, URL, "200", REQUEST_HEADERS, RESPONSE_HEADERS]])

    assert len(results) == 1
    assert results[0].request_headers == {"Host": "example.com", "User-Agent": "test", "Accept": "text/html"}
    assert results[0].response_headers == {"Content-Type": "text/html", "Server": "test", "X-Test": "1"}
    assert results[0].response_code == 200


def test_http_csv_generator_base64_with_single_header_each_still_yields():
    results = generate([
        [URL, b64("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n"),
         b64("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok")]
    ])

    assert len(results) == 1
    assert results[0].method == "GET"
    assert results[0].request_headers == {"Host": "example.com"}
    assert results[0].response_headers == {"Content-Type": "text/plain"}
    assert results[0].response_code == 200
    assert results[0].response_body == "ok"


def test_http_csv_generator_skips_row_with_no_header_like_content():
    assert generate([[TIME, URL, "200", "plain body text", "more plain text"]]) == []
    assert generate([[TIME, URL, "200", "", ""]]) == []
    assert generate([[TIME, URL, "200 OK", "Host: example.com", "Content-Type: text/html"]]) == []


def test_http_csv_generator_skips_body_fragments_as_header_blocks():
    assert generate([[TIME, URL, "200", "note: hello\nplain body", "Content-Type: text/html"]]) == []
    assert generate([[TIME, URL, "200", "plain line\nHost: example.com", "Content-Type: text/html"]]) == []


def test_looks_like_header_block_requires_header_shape_for_small_blocks():
    assert _looks_like_header_block("", {}) is False
    assert _looks_like_header_block("just text", {}) is False
    assert _looks_like_header_block("Host: example.com", {"Host": "example.com"}) is True
    assert _looks_like_header_block(
        "GET /x HTTP/1.1\r\nHost: example.com", {"Host": "example.com"}
    ) is True
    assert _looks_like_header_block(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html", {"Content-Type": "text/html"}
    ) is True
    assert _looks_like_header_block("Host: example.com\r\n\r\nbody text", {"Host": "example.com"}) is True
    assert _looks_like_header_block("Host: example.com\r\nplain body", {"Host": "example.com"}) is False
    assert _looks_like_header_block("plain line\r\nHost: example.com", {"Host": "example.com"}) is False
    assert _looks_like_header_block("Bad Header: value", {"Bad Header": "value"}) is False
    assert _looks_like_header_block(
        "not a header\r\nA: 1\r\nB: 2\r\nC: 3", {"A": "1", "B": "2", "C": "3"}
    ) is True


def test_http_csv_generator_keeps_first_response_header_column():
    results = generate([
        [TIME, URL, "GET", "200", REQUEST_HEADERS, RESPONSE_HEADERS, "X-Third: 1\r\nA: 2\r\nB: 3"]
    ])

    assert len(results) == 1
    assert results[0].response_headers == {
        "Content-Type": "text/html", "Server": "test", "X-Test": "1"
    }
