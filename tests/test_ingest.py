import base64
import io
import json
import runpy
from pathlib import Path
from unittest.mock import Mock

import pytest

import ingest


def setup_cli(monkeypatch, text):
    monkeypatch.setattr(ingest.sys, "stdin", io.TextIOWrapper(io.BytesIO(text.encode())))
    post = Mock()
    get = Mock()
    monkeypatch.setattr(ingest.requests, "post", post)
    monkeypatch.setattr(ingest.requests, "get", get)
    return post, get


def xml_item():
    return (
        "<item><url>https://example.com/</url><time>2026-06-02T00:00:00Z</time>"
        "<request><![CDATA[GET / HTTP/1.1\nHost: example.com\n\n]]></request>"
        "<response><![CDATA[HTTP/1.1 200 OK\n\nhello]]></response></item>"
    )


@pytest.mark.parametrize("url", ["http://localhost:8000", "http://localhost:8000/"])
def test_xml_posts_katana(monkeypatch, url):
    post, get = setup_cli(monkeypatch, "<items>" + xml_item() * 2 + "</items>")
    assert ingest.main(["--mcp-url", url, "--burp-xml"]) == 0
    assert get.call_count == 1
    assert get.call_args.args == ("http://localhost:8000/health",)
    assert get.call_args.kwargs == {"timeout": ingest.REQUEST_TIMEOUT_SECONDS}
    assert post.call_count == 2
    assert all(call.args == ("http://localhost:8000/index",) for call in post.call_args_list)
    assert all(call.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS for call in post.call_args_list)
    assert all(call.kwargs["data"] != "{}" for call in post.call_args_list)
    payload = json.loads(post.call_args.kwargs["data"])
    assert payload["request"]["endpoint"] == "https://example.com/"
    assert payload["response"]["body"] == "hello"


def test_health_probe_does_not_enqueue(monkeypatch):
    post, get = setup_cli(monkeypatch, "")
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 0
    assert get.call_args.args == ("http://localhost/health",)
    post.assert_not_called()


def test_skips_bad_item_and_post_failure(monkeypatch, capsys):
    post, get = setup_cli(monkeypatch, "<items><item/>" + xml_item() * 2 + "</items>")
    post.side_effect = [RuntimeError("unavailable"), Mock()]
    # A failed POST makes the run exit non-zero even though the other item queued.
    assert ingest.main(["--mcp-url", "http://localhost", "--burp-xml"]) == 1
    assert get.call_count == 1
    assert post.call_count == 2
    stderr = capsys.readouterr().err
    assert "Skipping XML item 1" in stderr
    assert "unavailable" in stderr
    assert "Queued for indexing" in stderr


def test_verification_failure(monkeypatch):
    post, get = setup_cli(monkeypatch, "<items/>")
    get.return_value.raise_for_status.side_effect = RuntimeError("failed")
    assert ingest.main(["--mcp-url", "http://localhost", "--burp-xml"]) == 1
    assert get.call_count == 1
    post.assert_not_called()


def test_bad_xml(monkeypatch, capsys):
    setup_cli(monkeypatch, "<wrong/>")
    assert ingest.main(["--mcp-url", "http://localhost", "--burp-xml"]) == 1
    assert "Error reading input" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [[], ["--burp-xml", "--csv"], ["--burp-xml", "--katana"]])
def test_format_validation(monkeypatch, flags):
    post, get = setup_cli(monkeypatch, "")
    with pytest.raises(SystemExit) as error:
        ingest.main(["--mcp-url", "http://localhost", *flags])
    assert error.value.code == 2
    post.assert_not_called()
    get.assert_not_called()


def test_katana_regression(monkeypatch):
    payload = json.dumps({"request": {"endpoint": "https://example.com/"}})
    post, get = setup_cli(monkeypatch, "invalid\n" + payload + "\n")
    # The good line is still posted, but the malformed line makes the run fail.
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert get.call_count == 1
    assert post.call_count == 1
    assert post.call_args.kwargs["data"] == payload
    assert post.call_args.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS


def test_csv_regression(monkeypatch):
    request = base64.b64encode(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").decode()
    response = base64.b64encode(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello").decode()
    post, get = setup_cli(monkeypatch, f"https://example.com/,2026-06-02T00:00:00Z,{request},{response}\n")
    assert ingest.main(["--mcp-url", "http://localhost", "--csv"]) == 0
    assert get.call_count == 1
    assert post.call_count == 1
    assert json.loads(post.call_args.kwargs["data"])["response"]["body"] == "hello"


@pytest.mark.parametrize("outside_repository", [False, True])
def test_script_entrypoint(monkeypatch, tmp_path, outside_repository):
    script_path = Path(ingest.__file__).resolve()
    monkeypatch.chdir(tmp_path if outside_repository else script_path.parent)
    setup_cli(monkeypatch, "<items/>")
    monkeypatch.setattr(ingest.sys, "argv", ["ingest.py", "--mcp-url", "http://localhost", "--burp-xml"])
    with pytest.raises(SystemExit) as error:
        runpy.run_path(str(script_path), run_name="__main__")
    assert error.value.code == 0


@pytest.mark.parametrize("failure", [False, True])
def test_issues_routes_findings_and_exchanges_independently(monkeypatch, capsys, failure):
    xml = (
        '<issues exportTime="2026-06-02T00:00:00Z"><issue><name>Test</name>'
        '<host>https://example.com</host><path>/</path><requestresponse>'
        '<request><![CDATA[GET / HTTP/1.1\nHost: example.com\n\n]]></request>'
        '<response><![CDATA[HTTP/1.1 200 OK\n\nhello]]></response>'
        '</requestresponse></issue></issues>'
    )
    post, get = setup_cli(monkeypatch, xml)
    post.side_effect = [RuntimeError("unavailable") if failure else Mock(), Mock()]
    # A failed finding POST makes the run exit non-zero even though the exchange queued.
    assert ingest.main(["--mcp-url", "http://localhost", "--burp-xml"]) == (1 if failure else 0)
    assert get.call_count == 1
    assert post.call_args_list[0].args == ("http://localhost/findings",)
    assert post.call_args_list[0].kwargs["headers"] == {"Content-Type": "application/json"}
    assert all(call.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS for call in post.call_args_list)
    assert json.loads(post.call_args_list[0].kwargs["data"])["metadata"]["affected_method"] == "GET"
    assert post.call_args_list[1].args == ("http://localhost/index",)
    stderr = capsys.readouterr().err
    assert ("unavailable" if failure else "Queued for finding") in stderr


def katana_line(endpoint="https://example.com/"):
    return json.dumps({"request": {"endpoint": endpoint}})


def test_post_reports_success_and_failure(monkeypatch):
    post, _ = setup_cli(monkeypatch, "")
    assert ingest._post("http://localhost/index", "{}", "https://example.com/") is True
    assert post.call_args.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS
    assert post.call_args.kwargs["headers"] == {}

    post.side_effect = RuntimeError("unavailable")
    assert ingest._post("http://localhost/findings", "{}", "https://example.com/", "application/json") is False
    assert post.call_args.kwargs["headers"] == {"Content-Type": "application/json"}
    assert post.call_args.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS


def test_health_probe_uses_timeout_and_timeout_failure_exits_nonzero(monkeypatch):
    _, get = setup_cli(monkeypatch, "")
    get.side_effect = ingest.requests.Timeout("stalled")
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert get.call_args.kwargs == {"timeout": ingest.REQUEST_TIMEOUT_SECONDS}


def test_stalled_server_post_timeout_exits_nonzero(monkeypatch):
    post, get = setup_cli(monkeypatch, katana_line() + "\n" + katana_line("https://example.com/other") + "\n")
    post.side_effect = ingest.requests.Timeout("stalled")
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert get.call_args.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS
    assert post.call_count == 2
    assert all(call.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS for call in post.call_args_list)


def test_all_posts_failing_exits_nonzero(monkeypatch, capsys):
    post, _ = setup_cli(monkeypatch, "<items>" + xml_item() * 2 + "</items>")
    post.side_effect = RuntimeError("unavailable")
    assert ingest.main(["--mcp-url", "http://localhost", "--burp-xml"]) == 1
    assert post.call_count == 2
    assert all(call.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS for call in post.call_args_list)
    assert "2 failed or skipped" in capsys.readouterr().err


def test_some_posts_succeed_some_fail_exits_nonzero(monkeypatch, capsys):
    post, _ = setup_cli(monkeypatch, katana_line() + "\n" + katana_line("https://example.com/other") + "\n")
    post.side_effect = [Mock(), RuntimeError("unavailable")]
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert post.call_count == 2
    stderr = capsys.readouterr().err
    assert "Queued for indexing" in stderr
    assert "unavailable" in stderr
    assert "1 succeeded, 1 failed or skipped" in stderr


def test_csv_post_failure_exits_nonzero(monkeypatch):
    request = base64.b64encode(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").decode()
    response = base64.b64encode(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello").decode()
    post, _ = setup_cli(monkeypatch, f"https://example.com/,2026-06-02T00:00:00Z,{request},{response}\n")
    post.side_effect = RuntimeError("unavailable")
    assert ingest.main(["--mcp-url", "http://localhost", "--csv"]) == 1
    assert post.call_count == 1
    assert post.call_args.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS


def test_malformed_katana_line_skipped_but_fails_run(monkeypatch, capsys):
    post, _ = setup_cli(monkeypatch, "invalid\n" + katana_line() + "\n")
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert post.call_count == 1
    stderr = capsys.readouterr().err
    assert "Skipping malformed katana line" in stderr
    assert "1 succeeded, 1 failed or skipped" in stderr


@pytest.mark.parametrize("line", ['{"unexpected": true}', "42", '["request"]'])
def test_unrecognized_katana_line_fails_run(monkeypatch, line):
    post, _ = setup_cli(monkeypatch, line + "\n" + katana_line() + "\n")
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert post.call_count == 1


def test_katana_bad_request_shape_fails_run(monkeypatch, capsys):
    post, _ = setup_cli(monkeypatch, json.dumps({"request": "not-a-dict"}) + "\n" + katana_line() + "\n")
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert post.call_count == 1
    assert "Skipping katana line" in capsys.readouterr().err


def test_katana_blank_lines_and_finding_post_failure(monkeypatch):
    finding = json.dumps({"target": "https://example.com/", "title": "Issue", "markdown": "Evidence"})
    post, _ = setup_cli(monkeypatch, "\n" + finding + "\n" + katana_line() + "\n")
    post.side_effect = [RuntimeError("unavailable"), Mock()]
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 1
    assert post.call_count == 2
    assert post.call_args_list[0].args == ("http://localhost/findings",)


def test_katana_finding_post_uses_timeout_and_succeeds(monkeypatch):
    post, _ = setup_cli(
        monkeypatch, json.dumps({"target": "https://example.com/", "title": "Issue", "markdown": "Evidence"}) + "\n"
    )
    assert ingest.main(["--mcp-url", "http://localhost", "--katana"]) == 0
    assert post.call_args.args == ("http://localhost/findings",)
    assert post.call_args.kwargs["timeout"] == ingest.REQUEST_TIMEOUT_SECONDS
    assert post.call_args.kwargs["headers"] == {"Content-Type": "application/json"}
