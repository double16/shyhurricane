import importlib
import json

from shyhurricane.task_queue.dir_busting_worker import _do_busting, dir_busting_worker
from shyhurricane.task_queue.types import DirBustingQueueItem

worker = importlib.import_module("shyhurricane.task_queue.dir_busting_worker")


class Queue:
    def __init__(self):
        self.items = []

    def put(self, item):
        self.items.append(item)

    def put_nowait(self, item):
        self.items.append(item)


class Stdout:
    def __init__(self, lines):
        self.lines = list(lines)

    def fileno(self):
        return 1

    def readline(self):
        if not self.lines:
            return ""
        return self.lines.pop(0)


class Proc:
    def __init__(self, lines=None, return_code=0, timeout_on_wait=False, immediate_return=False):
        self.stdout = Stdout(lines or [])
        self.return_code = return_code
        self.timeout_on_wait = timeout_on_wait
        self.immediate_return = immediate_return
        self.poll_count = 0

    def wait(self, timeout=None):
        if self.timeout_on_wait:
            raise worker.subprocess.TimeoutExpired("cmd", timeout)
        return self.return_code

    def poll(self):
        self.poll_count += 1
        if self.poll_count <= len(self.stdout.lines):
            return None
        return self.return_code


def katana_line(url="https://example.com/admin"):
    return json.dumps({
        "timestamp": "2025-08-06T11:40:23.555247-05:00",
        "request": {"endpoint": url, "method": "GET", "headers": {}, "body": ""},
        "response": {"status_code": 200, "headers": {"Content-Type": "text/html"}, "body": "ok"},
    }) + "\n"


_BLOCKING = object()
_EOF = object()


class ChunkedStdout:
    def __init__(self, chunks):
        self.chunks = list(chunks)

    def fileno(self):
        return 1

    def readline(self):
        if not self.chunks:
            return ""
        chunk = self.chunks.pop(0)
        if chunk is _BLOCKING:
            raise BlockingIOError("no data available")
        if chunk is _EOF:
            raise EOFError("end of stream")
        return chunk


class ChunkedProc:
    def __init__(self, chunks, return_code=0, timeout_on_wait=False):
        self.stdout = ChunkedStdout(chunks)
        self._chunk_count = len(chunks)
        self.return_code = return_code
        self.timeout_on_wait = timeout_on_wait
        self.poll_count = 0

    def wait(self, timeout=None):
        if self.timeout_on_wait:
            raise worker.subprocess.TimeoutExpired("cmd", timeout)
        return self.return_code

    def poll(self):
        self.poll_count += 1
        if self.poll_count <= self._chunk_count:
            return None
        return self.return_code


class _RunningProc:
    def __init__(self, running_polls, return_code=0):
        self._running_polls = running_polls
        self.return_code = return_code
        self.poll_count = 0

    def wait(self, timeout=None):
        return self.return_code

    def poll(self):
        self.poll_count += 1
        return None if self.poll_count <= self._running_polls else self.return_code


def _run_with_mitmdump(monkeypatch, mitmdump_proc, running_polls=None):
    if running_polls is None:
        running_polls = len(mitmdump_proc.stdout.chunks)

    def popen(cmd, **kwargs):
        if cmd[:3] == ["docker", "run", "--rm"]:
            return mitmdump_proc
        if cmd[:2] == ["docker", "exec"]:
            return _RunningProc(running_polls)
        return Proc(return_code=0)

    monkeypatch.setattr(worker.subprocess, "Popen", popen)
    monkeypatch.setattr(worker.os, "set_blocking", lambda fd, blocking: None)
    monkeypatch.setattr(worker.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(worker.uuid, "uuid4", lambda: type("U", (), {"hex": "abc"})())
    monkeypatch.setattr(worker, "unix_command_image", lambda: "image")
    ingest_queue = Queue()
    result_queue = Queue()
    _do_busting(ingest_queue, result_queue, DirBustingQueueItem("ctx", "https://example.com"))
    return ingest_queue, result_queue


def test_dir_busting_worker_delegates_to_do_busting(monkeypatch):
    calls = []
    monkeypatch.setattr(worker, "_do_busting", lambda **kwargs: calls.append(kwargs))
    item = DirBustingQueueItem("ctx", "https://example.com")
    ingest_queue = Queue()
    result_queue = Queue()

    dir_busting_worker(item, ingest_queue, result_queue)

    assert calls[0]["item"] is item
    assert calls[0]["ingest_queue"] is ingest_queue
    assert calls[0]["result_queue"] is result_queue


def test_do_busting_runs_success_path_and_queues_urls(monkeypatch):
    popen_calls = []

    def popen(cmd, **kwargs):
        popen_calls.append(cmd)
        if cmd[:3] == ["docker", "run", "--rm"]:
            return Proc(lines=["noise\n", katana_line()], timeout_on_wait=True)
        if cmd[:2] == ["docker", "exec"]:
            return Proc(return_code=0)
        return Proc(return_code=0)

    monkeypatch.setattr(worker.subprocess, "Popen", popen)
    monkeypatch.setattr(worker.os, "set_blocking", lambda fd, blocking: None)
    monkeypatch.setattr(worker.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(worker.uuid, "uuid4", lambda: type("U", (), {"hex": "abc"})())
    monkeypatch.setattr(worker, "unix_command_image", lambda: "image")
    ingest_queue = Queue()
    result_queue = Queue()
    item = DirBustingQueueItem(
        "ctx",
        "https://example.com/FUZZ",
        ignored_response_codes=[403],
        additional_hosts={"example.com": "127.0.0.1"},
        mcp_session_volume="volume",
        work_path="/work",
    )

    _do_busting(ingest_queue, result_queue, item)

    assert any("--add-host" in call for call in popen_calls)
    assert any("--workdir" in call for call in popen_calls)
    assert ingest_queue.items == [katana_line()]
    assert result_queue.items[0].url == "https://example.com/admin"
    assert result_queue.items[-1].url is None


def test_do_busting_handles_mitmdump_immediate_exit_and_buster_start_failure(monkeypatch):
    monkeypatch.setattr(worker.subprocess, "Popen", lambda *args, **kwargs: Proc(return_code=1))
    result_queue = Queue()
    _do_busting(Queue(), result_queue, DirBustingQueueItem("ctx", "https://example.com"))
    assert len(result_queue.items) == 1
    assert result_queue.items[0].url is None

    calls = []

    def popen(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["docker", "run", "--rm"]:
            return Proc(timeout_on_wait=True)
        return Proc(return_code=125)

    monkeypatch.setattr(worker.subprocess, "Popen", popen)
    monkeypatch.setattr(worker.time, "sleep", lambda seconds: None)
    result_queue = Queue()
    _do_busting(Queue(), result_queue, DirBustingQueueItem("ctx", "https://example.com"))
    assert len(result_queue.items) == 1
    assert result_queue.items[0].url is None


def test_do_busting_reassembles_partial_json_line(monkeypatch):
    line = katana_line()
    third = len(line) // 3
    chunks = [line[:third], _BLOCKING, line[third:2 * third], _BLOCKING, line[2 * third:]]
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(chunks, timeout_on_wait=True)
    )

    assert ingest_queue.items == [line]
    assert result_queue.items[0].url == "https://example.com/admin"
    assert result_queue.items[-1].url is None


def test_do_busting_reassembles_partial_line_in_drain(monkeypatch):
    line = katana_line()
    third = len(line) // 3
    chunks = [line[:third], line[third:2 * third], line[2 * third:]]
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(chunks, timeout_on_wait=True), running_polls=0
    )

    assert ingest_queue.items == [line]
    assert result_queue.items[0].url == "https://example.com/admin"


def test_do_busting_processes_complete_lines_in_one_chunk(monkeypatch):
    first = katana_line()
    second = katana_line("https://example.com/other")
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc([first + second], timeout_on_wait=True)
    )

    assert ingest_queue.items == [first, second]
    assert [item.url for item in result_queue.items[:-1]] == [
        "https://example.com/admin",
        "https://example.com/other",
    ]
    assert result_queue.items[-1].url is None


def test_do_busting_skips_malformed_complete_line_and_continues(monkeypatch):
    line = katana_line()
    chunks = ['{"request": not-json\n', line]
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(chunks, timeout_on_wait=True)
    )

    assert ingest_queue.items == [line]
    assert result_queue.items[0].url == "https://example.com/admin"


def test_do_busting_flushes_valid_unterminated_line_at_eof(monkeypatch):
    line = katana_line()[:-1]
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc([line], timeout_on_wait=True)
    )

    assert ingest_queue.items == [line]
    assert result_queue.items[0].url == "https://example.com/admin"


def test_do_busting_ignores_unterminated_non_request_fragment_at_eof(monkeypatch):
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(["noise"], timeout_on_wait=True)
    )

    assert ingest_queue.items == []
    assert len(result_queue.items) == 1
    assert result_queue.items[0].url is None


def test_do_busting_discards_truncated_fragment_at_eof(monkeypatch):
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(['{"request": "part1'], timeout_on_wait=True)
    )

    assert ingest_queue.items == []
    assert len(result_queue.items) == 1
    assert result_queue.items[0].url is None


def test_do_busting_tolerates_empty_reads_while_buster_runs(monkeypatch):
    line = katana_line()
    half = len(line) // 2
    chunks = ["", line[:half], line[half:]]
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(chunks, timeout_on_wait=True)
    )

    assert ingest_queue.items == [line]
    assert result_queue.items[0].url == "https://example.com/admin"


def test_do_busting_flushes_unterminated_line_on_blocking_io_in_drain(monkeypatch):
    line = katana_line()[:-1]
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc([line, _BLOCKING], timeout_on_wait=True), running_polls=0
    )

    assert ingest_queue.items == [line]
    assert result_queue.items[0].url == "https://example.com/admin"


def test_do_busting_tolerates_eof_error_from_stdout(monkeypatch):
    ingest_queue, result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc([_EOF], timeout_on_wait=True)
    )

    assert ingest_queue.items == []
    assert len(result_queue.items) == 1
    assert result_queue.items[0].url is None


def test_do_busting_discards_oversized_unterminated_line(monkeypatch):
    monkeypatch.setattr(worker, "_MAX_STDOUT_LINE_BYTES", 16)
    line = katana_line()
    ingest_queue, _result_queue = _run_with_mitmdump(
        monkeypatch, ChunkedProc(["x" * 32, line], timeout_on_wait=True)
    )

    assert ingest_queue.items == [line]
