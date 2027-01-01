import queue
from unittest.mock import AsyncMock

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import shyhurricane.mcp_server.tools.directory_buster as directory
from shyhurricane.mcp_server.tools.find_wordlists import FindWordlistsResult
from shyhurricane.rate_limit import get_rate_limit_requests_per_second
from shyhurricane.task_queue import DirBustingResultItem


async def noop(*args, **kwargs):
    return None


class LifespanContext:
    app_context_id = "ctx-1"
    work_path = "/work"


class RequestContext:
    lifespan_context = LifespanContext()


class Ctx:
    request_context = RequestContext()

    def __init__(self):
        self.messages = []
        self.progress = []

    async def report_progress(self, progress, total=None, message=None):
        self.messages.append(message)
        self.progress.append((progress, total, message))


class Queue:
    def __init__(self, items=None):
        self.items = list(items or [])
        self.put_items = []

    def put(self, item, block=True):
        self.put_items.append(item)

    def get(self, timeout):
        if not self.items:
            raise queue.Empty
        return self.items.pop(0)


class ServerContext:
    open_world = True
    mcp_session_volume = "volume"

    def __init__(self, results=None):
        self.task_queue = Queue()
        self.dir_busting_result_queue = Queue(results)


def patch_context(monkeypatch, server_context):
    async def get_fake_server_context():
        return server_context

    monkeypatch.setattr(directory, "get_server_context", get_fake_server_context)
    monkeypatch.setattr(directory, "log_tool_history", noop)
    monkeypatch.setattr(directory, "get_additional_hosts", lambda ctx, additional=None: additional or {})
    monkeypatch.setattr(directory, "get_additional_http_headers", lambda ctx, headers=None: headers or {})
    monkeypatch.setattr(directory, "get_rate_limit_requests_per_second", lambda url, override=None: 7)


def test_dirbuster_instructions():
    assert directory.dirbuster_instructions([], False) == directory.dirbuster_results_instructions_not_found
    assert directory.dirbuster_instructions([], True) == directory.dirbuster_results_instructions_pending
    assert directory.dirbuster_instructions(["https://example.com/admin"], False) == (
        directory.dirbuster_results_instructions_found
    )
    assert directory.dirbuster_instructions(["https://example.com/admin"], True).endswith(
        directory.dirbuster_results_instructions_has_more
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("target,rate,expected", [
    (" https://example.com/ ", None, 5), ("http://target.local/", None, None),
    ("https://example.com/", 0, 0), ("http://target.local/", 0, 0),
    ("https://example.com/", 12, 12), ("http://target.local/", 12, 12),
])
async def test_directory_buster_resolves_and_logs_rate(monkeypatch, target, rate, expected):
    server = ServerContext([DirBustingResultItem("ctx-1", None)])
    patch_context(monkeypatch, server)
    history = AsyncMock()
    monkeypatch.setattr(directory, "log_tool_history", history)
    monkeypatch.setattr(directory, "get_rate_limit_requests_per_second", get_rate_limit_requests_per_second)
    await directory.directory_buster(Ctx(), target, rate_limit_requests_per_second=rate)
    assert server.task_queue.put_items[0].rate_limit_requests_per_second == expected
    assert history.call_args.kwargs["rate_limit_requests_per_second"] == expected
    assert server.task_queue.put_items[0].uri == target.strip()


@pytest.mark.asyncio
async def test_validate_wordlist_accepts_existing_local_file(monkeypatch):
    class Result:
        return_code = 0

    async def run_command(*args, **kwargs):
        return Result()

    monkeypatch.setattr(directory, "_run_unix_command", run_command)

    assert await directory.validate_wordlist(None, "/tmp/words.txt") == "/tmp/words.txt"


@pytest.mark.asyncio
async def test_validate_wordlist_accepts_existing_var_tmp_file(monkeypatch):
    class Result:
        return_code = 0

    commands = []

    async def run_command(*args, **kwargs):
        commands.append(args[1])
        return Result()

    monkeypatch.setattr(directory, "_run_unix_command", run_command)

    assert await directory.validate_wordlist(None, "/var/tmp/words.txt") == "/var/tmp/words.txt"
    assert commands == ["test -s /var/tmp/words.txt"]


@pytest.mark.asyncio
async def test_validate_wordlist_accepts_existing_relative_file(monkeypatch):
    class Result:
        return_code = 0

    async def run_command(*args, **kwargs):
        return Result()

    monkeypatch.setattr(directory, "_run_unix_command", run_command)

    assert await directory.validate_wordlist(None, "words.txt") == "words.txt"


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [
    "/tmp/x'; touch /tmp/pwned; echo '",
    '/tmp/x"; touch /tmp/pwned; echo "',
    "/tmp/$(touch /tmp/pwned).txt",
    "/tmp/`touch /tmp/pwned`.txt",
    "/tmp/x; touch /tmp/pwned",
    "/tmp/x && touch /tmp/pwned",
    "/tmp/x | touch /tmp/pwned",
    "/tmp/x > /tmp/pwned",
    "/tmp/word list.txt",
    "/tmp/x\ntouch /tmp/pwned",
    "/tmp/*.txt",
    "/tmp/x\\y.txt",
    "x'; touch /tmp/pwned; echo '",
    "/usr/share/x'; touch /tmp/pwned; echo '",
])
async def test_validate_wordlist_rejects_shell_injection_without_executing(monkeypatch, payload):
    class Result:
        return_code = 0

    calls = []

    async def run_command(*args, **kwargs):
        calls.append(args)
        return Result()

    async def find_wordlists(ctx, name):
        calls.append((ctx, name))
        return FindWordlistsResult(paths=["/usr/share/wordlists/words.txt"])

    monkeypatch.setattr(directory, "_run_unix_command", run_command)
    monkeypatch.setattr(directory, "find_wordlists", find_wordlists)

    assert await directory.validate_wordlist(None, payload) is None
    assert calls == []


@pytest.mark.asyncio
async def test_validate_wordlist_corrects_to_found_wordlist(monkeypatch):
    class Result:
        return_code = 1

    async def run_command(*args, **kwargs):
        return Result()

    async def find_wordlists(ctx, name):
        return FindWordlistsResult(paths=["/usr/share/wordlists/words.txt"])

    monkeypatch.setattr(directory, "_run_unix_command", run_command)
    monkeypatch.setattr(directory, "find_wordlists", find_wordlists)

    assert await directory.validate_wordlist(None, "/tmp/words.txt") == "/usr/share/wordlists/words.txt"


@pytest.mark.asyncio
async def test_validate_wordlist_uses_default_when_no_candidates_exist(monkeypatch):
    async def find_wordlists(ctx, name):
        return FindWordlistsResult(paths=[])

    monkeypatch.setattr(directory, "find_wordlists", find_wordlists)

    assert await directory.validate_wordlist(None, "/usr/share/missing.txt") is None


@pytest.mark.asyncio
async def test_validate_wordlist_accepts_catalog_match(monkeypatch):
    async def find_wordlists(ctx, name):
        return FindWordlistsResult(paths=["/usr/share/words.txt"])

    monkeypatch.setattr(directory, "find_wordlists", find_wordlists)

    assert await directory.validate_wordlist(None, "/usr/share/words.txt") == "/usr/share/words.txt"


@pytest.mark.asyncio
async def test_directory_buster_queues_work_and_collects_results(monkeypatch):
    other = DirBustingResultItem("other", "https://other.test")
    done = DirBustingResultItem("ctx-1", None)
    found = DirBustingResultItem("ctx-1", "https://example.com/admin")
    server_context = ServerContext([other, found, done])
    patch_context(monkeypatch, server_context)

    async def validate_wordlist(ctx, wordlist):
        return wordlist

    monkeypatch.setattr(directory, "validate_wordlist", validate_wordlist)

    ctx = Ctx()
    result = await directory.directory_buster(
        ctx,
        " https://example.com/FUZZ ",
        depth=9,
        wordlist="/tmp/words.txt",
        extensions=".php",
        ignored_response_codes="404",
        cookies="a=b",
        params="x=1",
        request_headers="X-Test: yes",
        timeout_seconds=30,
    )

    queued = server_context.task_queue.put_items[0]
    assert queued.uri == "https://example.com/FUZZ"
    assert queued.depth == 5
    assert queued.extensions == ["php"]
    assert queued.ignored_response_codes == [404]
    assert queued.cookies == {"a": "b"}
    assert queued.params == {"x": "1"}
    assert queued.rate_limit_requests_per_second == 7
    assert server_context.dir_busting_result_queue.put_items[0].context_id == "other"
    assert result.urls == ["https://example.com/admin"]
    assert result.scan_complete is True
    assert ctx.messages == ["Found: https://example.com/admin"]
    assert ctx.progress == [(1, None, "Found: https://example.com/admin")]


@pytest.mark.asyncio
async def test_directory_buster_returns_pending_when_result_queue_is_empty(monkeypatch):
    server_context = ServerContext()
    patch_context(monkeypatch, server_context)

    result = await directory.directory_buster(
        Ctx(), "https://example.com/", user_agent=" agent ", timeout_seconds=30
    )

    assert server_context.task_queue.put_items[0].user_agent == "agent"
    assert result.urls == []
    assert result.scan_complete is False


@pytest.mark.asyncio
@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "file://example.com/secret",
    "ftp://example.com/file",
    "javascript:alert(1)",
    "data:text/html,hello",
    "not a url",
    "://example.com/",
    "//example.com/",
    "http://",
    "http://example.com:99999/",
    "http://example.com:abc/",
    "example.com:99999",
    "example.com:abc",
    "",
    "   ",
])
async def test_directory_buster_rejects_non_http_and_malformed_urls_without_queueing(monkeypatch, url):
    server_context = ServerContext()
    patch_context(monkeypatch, server_context)
    monkeypatch.setattr(directory, "validate_wordlist", AsyncMock(side_effect=AssertionError("must not run")))
    monkeypatch.setattr(directory, "ensure_work_path", AsyncMock(side_effect=AssertionError("must not run")))

    with pytest.raises(ToolError, match="valid HTTP or HTTPS URL"):
        await directory.directory_buster(Ctx(), url, wordlist="/tmp/words.txt", timeout_seconds=30)

    assert server_context.task_queue.put_items == []


@pytest.mark.asyncio
@pytest.mark.parametrize("url", [
    "https://example.com/",
    "http://example.com:8080/path?q=1",
    "https://[2001:db8::1]:8443/x",
    "http://target.local/path/FUZZ",
    "https://example.com/FUZZ",
])
async def test_directory_buster_queues_valid_http_urls_unchanged(monkeypatch, url):
    server_context = ServerContext()
    patch_context(monkeypatch, server_context)

    result = await directory.directory_buster(Ctx(), url, timeout_seconds=30)

    assert server_context.task_queue.put_items[0].uri == url
    assert result.starting_url == url


@pytest.mark.asyncio
@pytest.mark.parametrize("url,expected", [
    ("example.com", "http://example.com"),
    ("example.com:8080/path", "http://example.com:8080/path"),
    ("example.com/FUZZ", "http://example.com/FUZZ"),
    ("[2001:db8::1]:8443", "http://[2001:db8::1]:8443"),
])
async def test_directory_buster_normalizes_bare_hosts_to_http(monkeypatch, url, expected):
    server_context = ServerContext()
    patch_context(monkeypatch, server_context)

    await directory.directory_buster(Ctx(), url, timeout_seconds=30)

    assert server_context.task_queue.put_items[0].uri == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("finished", [True, False])
async def test_directory_pages_collect_beyond_page_size(monkeypatch, finished):
    from shyhurricane.mcp_server.tools.get_result_page import get_result_page

    items = [DirBustingResultItem("ctx-1", f"https://example.com/{i}") for i in range(3)]
    if finished:
        items.append(DirBustingResultItem("ctx-1", None))
    server_context = ServerContext(items)
    patch_context(monkeypatch, server_context)
    monkeypatch.setattr(directory, "validate_wordlist", noop)
    first = await directory.directory_buster(Ctx(), "https://example.com/", limit=1, timeout_seconds=30)
    assert first.urls == ["https://example.com/0"]
    assert first.pagination.total_items == 3
    assert first.scan_complete is finished
    second = (await get_result_page(None, first.pagination.next_page_token)).result
    assert second.urls == ["https://example.com/1"]
    assert second.scan_complete is finished
    assert len(server_context.task_queue.put_items) == 1
