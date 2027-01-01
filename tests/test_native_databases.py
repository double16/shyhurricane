import io
import json
import socket
from unittest.mock import MagicMock

import pytest

from shyhurricane import native_databases as native
from shyhurricane.db import qdrant_host_port
from shyhurricane.graph.database import memory_environment, resolve_uri


@pytest.mark.parametrize(("system", "arch", "asset"), [
    ("Darwin", "aarch64", "aarch64-apple-darwin.tar.gz"),
    ("Darwin", "x86_64", "x86_64-apple-darwin.tar.gz"),
    ("Linux", "arm64", "aarch64-unknown-linux-musl.tar.gz"),
    ("Linux", "amd64", "x86_64-unknown-linux-musl.tar.gz"),
    ("Windows", "AMD64", "x86_64-pc-windows-msvc.zip"),
])
def test_release_matrix(system, arch, asset):
    assert native.release("qdrant", system, arch)[1].endswith(asset)
    for database in ("neo4j", "qdrant"):
        assert len(bytes.fromhex(native.release(database, system, arch)[2])) == 32


def test_unknown_platform():
    with pytest.raises(ValueError, match="Configure QDRANT"):
        native.release("qdrant", "Windows", "ARM64")


def test_endpoints(monkeypatch, tmp_path):
    monkeypatch.setenv("QDRANT", "localhost:6333")
    monkeypatch.setenv("NEO4J", "bolt://localhost:7687")
    popen = MagicMock()
    monkeypatch.setattr(native.subprocess, "Popen", popen)
    with native.native_databases(tmp_path):
        assert qdrant_host_port("localhost:6333") == ("localhost", 6333)
        assert resolve_uri("bolt://localhost:7687") == "bolt://localhost:7687"
    popen.assert_not_called()
    for endpoint in ("/store", "localhost:0", "localhost:65536", "a b:42"):
        with pytest.raises(ValueError):
            qdrant_host_port(endpoint)
    with pytest.raises(ValueError):
        resolve_uri("/store")


def test_mixed_endpoints(monkeypatch, tmp_path, caplog):
    monkeypatch.delenv("QDRANT", raising=False)
    monkeypatch.setenv("NEO4J", "bolt://localhost:7687")
    process = MagicMock()
    caplog.set_level("INFO", logger=native.__name__)
    process.stdout = io.StringIO(
        '{"install_progress": "Downloading qdrant 1.20.2"}\n'
        '{"QDRANT": "127.0.0.1:6333"}\n'
    )
    popen = MagicMock(return_value=process)
    monkeypatch.setattr(native.subprocess, "Popen", popen)
    with native.native_databases(tmp_path):
        assert native.os.environ["QDRANT"] == "127.0.0.1:6333"
        assert popen.call_args.args[0][-1] == "qdrant"
    assert "QDRANT" not in native.os.environ
    process.stdin.close.assert_called_once()
    assert "Downloading qdrant 1.20.2" in caplog.messages


def test_startup_error(monkeypatch, tmp_path):
    monkeypatch.delenv("NEO4J", raising=False)
    process = MagicMock()
    process.stdout = io.StringIO('{"error": "cannot start"}\n')
    monkeypatch.setattr(native.subprocess, "Popen", MagicMock(return_value=process))
    with pytest.raises(RuntimeError, match="cannot start"), native.native_databases(tmp_path, qdrant=False):
        pytest.fail("Unexpected successful startup")
    process.wait.assert_called_once()


def test_bad_archive_checksum(monkeypatch, tmp_path):
    monkeypatch.setattr(native, "urlopen", lambda *args, **kwargs: io.BytesIO(b"invalid"))
    with pytest.raises(ValueError, match="Checksum mismatch"):
        native.install(tmp_path, "qdrant", "Darwin", "arm64")
    assert list((tmp_path / "releases").iterdir()) == []


def test_neo4j_memory(monkeypatch):
    monkeypatch.setenv("NEO4J_HEAP_SIZE", "2g")
    monkeypatch.setenv("NEO4J_PAGECACHE_SIZE", "512m")
    monkeypatch.setenv("NEO4J_TRANSACTION_MEMORY_LIMIT", "128m")
    assert memory_environment() == [
        "NEO4J_server_memory_heap_initial__size=2g",
        "NEO4J_server_memory_heap_max__size=2g",
        "NEO4J_server_memory_pagecache_size=512m",
        "NEO4J_dbms_memory_transaction_total_max=128m",
    ]


def test_install_and_reuse(monkeypatch, tmp_path):
    import hashlib
    import tarfile

    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        binary = tarfile.TarInfo("qdrant")
        binary.mode = 0o755
        binary.size = 2
        tar.addfile(binary, io.BytesIO(b"ok"))
    data = archive.getvalue()
    monkeypatch.setattr(native, "release", lambda *args: (
        "1", "https://example.com/qdrant.tar.gz", hashlib.sha256(data).hexdigest(),
    ))
    download = MagicMock(return_value=io.BytesIO(data))
    monkeypatch.setattr(native, "urlopen", download)
    stages = []
    installed = native.install(tmp_path, "qdrant", "Darwin", "arm64", progress=stages.append)
    assert (installed / "qdrant").read_bytes() == b"ok"
    assert native.install(tmp_path, "qdrant", "Darwin", "arm64", progress=stages.append) == installed
    assert [stage.split()[0] for stage in stages] == ["Downloading", "Verifying", "Installing", "Installed"]
    download.assert_called_once()


def test_qdrant_loopback_config(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    monkeypatch.setattr(native, "install", lambda *args: directory)
    monkeypatch.setattr(native, "ports", lambda count: [12345, 12346])
    monkeypatch.setenv("QDRANT__SERVICE__HOST", "0.0.0.0")
    popen = MagicMock()
    monkeypatch.setattr(native.subprocess, "Popen", popen)
    monkeypatch.setattr(native, "wait_ready", MagicMock())
    processes = []
    endpoint = native.start_database(tmp_path, "qdrant", processes, native.threading.Event())
    assert endpoint == "127.0.0.1:12345"
    assert processes == [popen.return_value]
    assert popen.call_args.kwargs["env"]["QDRANT__SERVICE__HOST"] == "127.0.0.1"
    assert native.yaml.safe_load((directory / "qdrant.yaml").read_text())["service"]["http_port"] == 12345


def test_neo4j_configuration(monkeypatch, tmp_path):
    monkeypatch.setattr(native, "java_environment", lambda: {})
    args, env = native.neo4j_command(tmp_path, tmp_path, 12345, False)
    assert args == [str(tmp_path / "bin" / "neo4j"), "console"]
    config = (tmp_path / "conf" / "neo4j.conf").read_text()
    assert "server.bolt.listen_address=127.0.0.1:12345" in config
    assert "server.memory.heap.initial_size=1g" in config
    assert env["NEO4J_CONF"] == str(tmp_path / "conf")


def test_child_exit_before_ready(tmp_path):
    process = MagicMock()
    process.poll.return_value = 2
    with pytest.raises(RuntimeError, match="did not become ready"):
        native.wait_ready("qdrant", "127.0.0.1:1", process, tmp_path / "console.log", native.threading.Event())


def test_distinct_ports():
    first, second = native.ports(2)
    assert first != second
    assert first > 0 and second > 0


def test_exclusive_database_lock(tmp_path):
    with native.database_lock(tmp_path):
        with pytest.raises(RuntimeError, match="Another process owns"), native.database_lock(tmp_path):
            pytest.fail("Acquired a second lock")
    with native.database_lock(tmp_path):
        assert (tmp_path / "databases" / "owner.lock").exists()


def test_supervisor_cleans_up_after_partial_failure(monkeypatch, tmp_path, capsys):
    request = MagicMock()
    monkeypatch.setattr(native, "guardian_request", request)
    monkeypatch.setattr(native.threading, "Thread", MagicMock())
    monkeypatch.setattr(native, "recover_database", MagicMock(side_effect=[
        ({"pid": 1}, "bolt://localhost:7687", True),
        ({"pid": 2}, "localhost:6333", False),
        RuntimeError("startup failed"),
    ]))
    with pytest.raises(RuntimeError, match="startup failed"):
        native.supervise(tmp_path, ["neo4j", "qdrant", "test"])
    request.assert_called_once_with({"pid": 1}, "stop")
    assert not capsys.readouterr().out


class _FakeQdrantResponse:
    def __init__(self, payload, status=200):
        self._payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._payload


def _qdrant_payloads(**overrides):
    payloads = {
        "http://127.0.0.1:1/readyz": b"readyz check passed",
        "http://127.0.0.1:1/": {"title": "Qdrant - Vector Search Engine", "version": "1.20.3"},
        "http://127.0.0.1:1/collections": {
            "result": {"collections": [{"name": "content"}]}, "status": "ok", "time": 0.001,
        },
    }
    payloads.update(overrides)
    return payloads


def _mock_qdrant(monkeypatch, payloads, statuses=None):
    statuses = statuses or {}

    def opener(url, **kwargs):
        return _FakeQdrantResponse(payloads[url], status=statuses.get(url, 200))

    opener_mock = MagicMock(side_effect=opener)
    monkeypatch.setattr(native, "urlopen", opener_mock)
    return opener_mock


def test_ready_checks_qdrant_endpoints(monkeypatch):
    opener = _mock_qdrant(monkeypatch, _qdrant_payloads())
    native.ready("qdrant", "127.0.0.1:1")
    assert [call.args[0] for call in opener.call_args_list] == [
        "http://127.0.0.1:1/readyz",
        "http://127.0.0.1:1/",
        "http://127.0.0.1:1/collections",
    ]


def test_ready_accepts_top_level_collections_shape(monkeypatch):
    _mock_qdrant(monkeypatch, _qdrant_payloads(**{
        "http://127.0.0.1:1/collections": {"collections": [], "status": "ok"},
    }))
    native.ready("qdrant", "127.0.0.1:1")


@pytest.mark.parametrize("payloads", [
    _qdrant_payloads(**{"http://127.0.0.1:1/": b"ok"}),
    _qdrant_payloads(**{"http://127.0.0.1:1/": {"title": "Something else", "version": "1.0.0"}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/": {"title": "Qdrant - Vector Search Engine"}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/": {"title": "Qdrant", "version": ""}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/collections": b"ok"}),
    _qdrant_payloads(**{"http://127.0.0.1:1/collections": {}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/collections": {"result": {}, "status": "ok"}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/collections": {"result": {"collections": "none"}, "status": "ok"}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/collections": {"result": {"collections": [{"name": 42}]}, "status": "ok"}}),
    _qdrant_payloads(**{"http://127.0.0.1:1/collections": {"result": {}, "status": {"error": "boom"}}}),
])
def test_ready_rejects_qdrant_impostor(monkeypatch, payloads):
    _mock_qdrant(monkeypatch, payloads)
    with pytest.raises(ValueError, match="Qdrant"):
        native.ready("qdrant", "127.0.0.1:1")


def test_ready_rejects_non_object_qdrant_json(monkeypatch):
    _mock_qdrant(monkeypatch, _qdrant_payloads(**{"http://127.0.0.1:1/": ["Qdrant"]}))
    with pytest.raises(ValueError, match="JSON object"):
        native.ready("qdrant", "127.0.0.1:1")


def test_ready_rejects_non_200_qdrant_root(monkeypatch):
    _mock_qdrant(monkeypatch, _qdrant_payloads(), statuses={"http://127.0.0.1:1/": 503})
    with pytest.raises(ValueError, match="HTTP 503"):
        native.ready("qdrant", "127.0.0.1:1")


def test_wait_ready_retries_impostor_then_succeeds(monkeypatch, tmp_path):
    probe = MagicMock(side_effect=[ValueError("Qdrant root endpoint did not identify a Qdrant server"), None])
    monkeypatch.setattr(native, "ready", probe)
    process = MagicMock()
    process.poll.return_value = None
    native.wait_ready("qdrant", "127.0.0.1:1", process, tmp_path / "console.log", MagicMock(
        is_set=MagicMock(return_value=False),
    ))
    assert probe.call_count == 2


def test_wait_ready_fails_when_child_exits_against_impostor(monkeypatch, tmp_path):
    probe = MagicMock(side_effect=ValueError("not Qdrant"))
    monkeypatch.setattr(native, "ready", probe)
    process = MagicMock()
    process.poll.side_effect = [None, 1]
    with pytest.raises(RuntimeError, match="did not become ready"):
        native.wait_ready("qdrant", "127.0.0.1:1", process, tmp_path / "console.log", MagicMock(
            is_set=MagicMock(return_value=False),
        ))
    probe.assert_called_once()


def test_start_database_launches_neo4j(monkeypatch, tmp_path):
    (tmp_path / "databases" / "neo4j").mkdir(parents=True)
    child = MagicMock()
    monkeypatch.setattr(native, "install", lambda *args: tmp_path)
    monkeypatch.setattr(native, "ports", lambda count: [7687])
    monkeypatch.setattr(native, "neo4j_command", lambda *args: (["neo4j"], {}))
    monkeypatch.setattr(native, "_port_available", lambda port: True)
    monkeypatch.setattr(native.subprocess, "Popen", MagicMock(return_value=child))
    monkeypatch.setattr(native, "wait_ready", MagicMock())
    processes = []
    assert native.start_database(tmp_path, "neo4j", processes, native.threading.Event()) == "bolt://127.0.0.1:7687"
    assert processes == [child]


def test_port_available_reflects_binding():
    port, = native.ports(1)
    assert native._port_available(port) is True
    with socket.socket() as bound:
        bound.bind(("127.0.0.1", port))
        assert native._port_available(port) is False
    assert native._port_available(port) is True


def _mock_qdrant_launch(monkeypatch, tmp_path, *, port_pairs, popen, wait_ready, port_available):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(native, "install", lambda *args: directory)
    pairs = iter(port_pairs)
    monkeypatch.setattr(native, "ports", lambda count: next(pairs))
    monkeypatch.setattr(native, "_port_available", port_available)
    monkeypatch.setattr(native.subprocess, "Popen", popen)
    monkeypatch.setattr(native, "wait_ready", wait_ready)
    return directory


def test_start_database_retries_when_allocated_port_taken(monkeypatch, tmp_path):
    child = MagicMock()
    popen = MagicMock(return_value=child)
    _mock_qdrant_launch(
        monkeypatch, tmp_path, port_pairs=[[12345, 12346], [23456, 23457]], popen=popen,
        wait_ready=MagicMock(), port_available=lambda port: port >= 20000,
    )
    processes = []
    endpoint = native.start_database(tmp_path, "qdrant", processes, native.threading.Event())
    assert endpoint == "127.0.0.1:23456"
    assert processes == [child]
    popen.assert_called_once()


def test_start_database_retries_when_child_exits_on_bind(monkeypatch, tmp_path):
    first = MagicMock()
    first.poll.return_value = 1
    second = MagicMock()
    second.poll.return_value = None
    _mock_qdrant_launch(
        monkeypatch, tmp_path, port_pairs=[[12345, 12346], [23456, 23457]],
        popen=MagicMock(side_effect=[first, second]),
        wait_ready=MagicMock(side_effect=[RuntimeError("did not become ready"), None]),
        port_available=lambda port: True,
    )
    processes = []
    assert native.start_database(tmp_path, "qdrant", processes, native.threading.Event()) == "127.0.0.1:23456"
    assert processes == [second]
    assert processes[0] is second
    assert first not in processes


def test_start_database_does_not_retry_running_child(monkeypatch, tmp_path):
    child = MagicMock()
    child.poll.return_value = None
    popen = MagicMock(return_value=child)
    _mock_qdrant_launch(
        monkeypatch, tmp_path, port_pairs=[[12345, 12346]], popen=popen,
        wait_ready=MagicMock(side_effect=RuntimeError("did not become ready")),
        port_available=lambda port: True,
    )
    with pytest.raises(RuntimeError, match="did not become ready"):
        native.start_database(tmp_path, "qdrant", [], native.threading.Event())
    popen.assert_called_once()


def test_start_database_does_not_retry_popen_failure(monkeypatch, tmp_path):
    _mock_qdrant_launch(
        monkeypatch, tmp_path, port_pairs=[[12345, 12346]],
        popen=MagicMock(side_effect=OSError("missing binary")),
        wait_ready=MagicMock(), port_available=lambda port: True,
    )
    with pytest.raises(OSError, match="missing binary"):
        native.start_database(tmp_path, "qdrant", [], native.threading.Event())


def test_start_database_gives_up_after_port_races(monkeypatch, tmp_path):
    popen = MagicMock()
    calls = []
    (tmp_path / "databases" / "qdrant").mkdir(parents=True)
    monkeypatch.setattr(native, "install", lambda *args: tmp_path / "databases" / "qdrant")
    monkeypatch.setattr(native, "ports", lambda count: calls.append(count) or [12345, 12346])
    monkeypatch.setattr(native, "_port_available", lambda port: False)
    monkeypatch.setattr(native.subprocess, "Popen", popen)
    monkeypatch.setattr(native, "wait_ready", MagicMock())
    with pytest.raises(RuntimeError, match="taken before launch"):
        native.start_database(tmp_path, "qdrant", [], native.threading.Event())
    assert calls == [2, 2, 2]
    popen.assert_not_called()


@pytest.mark.parametrize(("version", "accepted"), [
    ('openjdk version "20.0.2"', False),
    ('openjdk version "21.0.7"', True),
    ('java version "25"', True),
    ('openjdk version "27.0.1"', True),
    ("unknown version", False),
])
def test_java_validation(monkeypatch, version, accepted):
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setattr(native.shutil, "which", lambda name: name)
    command = MagicMock()
    monkeypatch.setattr(native.subprocess, "run", command)
    command.return_value.stderr = version
    command.return_value.stdout = ""
    if accepted:
        assert "JAVA_HOME" not in native.java_environment()
    else:
        with pytest.raises(ValueError, match="requires Java 21 or newer"):
            native.java_environment()


def test_windows_password_stays_out_of_command(monkeypatch, tmp_path):
    monkeypatch.setattr(native, "java_environment", lambda: {"NEO4J_PASSWORD": "secret&value"})
    (tmp_path / "logs").mkdir()
    runner = MagicMock()
    runner.return_value.returncode = 0
    monkeypatch.setattr(native.subprocess, "run", runner)
    command, env = native.neo4j_command(tmp_path, tmp_path, 12345, True)
    assert command[0] == "powershell.exe"
    assert "NEO4J_PASSWORD" not in env
    assert "secret&value" not in str(runner.call_args.args)
    assert runner.call_args.kwargs["env"]["NEO4J_INIT_PASSWORD"] == "secret&value"


def test_stop_process_escalates_after_timeout(monkeypatch):
    process = MagicMock(pid=123)
    process.wait.side_effect = [native.subprocess.TimeoutExpired("server", 20), 0]
    kill = MagicMock()
    monkeypatch.setattr(native.os, "killpg", kill, raising=False)
    native.stop_process(process)
    if native.os.name != "nt":
        assert [call.args for call in kill.call_args_list] == [
            (123, native.signal.SIGTERM), (123, native.signal.SIGKILL),
        ]


def test_ready_retries_then_succeeds(monkeypatch, tmp_path):
    probe = MagicMock(side_effect=[OSError, None])
    monkeypatch.setattr(native, "ready", probe)
    process = MagicMock()
    process.poll.return_value = None
    native.wait_ready("neo4j", "bolt://localhost:7687", process, tmp_path / "console.log", MagicMock(
        is_set=MagicMock(return_value=False),
    ))
    assert probe.call_count == 2


def test_unexpected_supervisor_exit(monkeypatch, tmp_path):
    monkeypatch.delenv("QDRANT", raising=False)
    process = MagicMock()
    process.stdout = io.StringIO("")
    process.wait.side_effect = [native.subprocess.TimeoutExpired("supervisor", 55), 0]
    monkeypatch.setattr(native.subprocess, "Popen", MagicMock(return_value=process))
    with pytest.raises(RuntimeError, match="exited before"), native.native_databases(tmp_path, neo4j=False):
        pytest.fail("Unexpected successful startup")
    process.kill.assert_called_once()


def test_supervise_publishes_endpoints(monkeypatch, tmp_path, capsys):
    request = MagicMock()
    event = native.threading.Event()
    event.set()
    monkeypatch.setattr(native.threading, "Event", lambda: event)
    monkeypatch.setattr(native.threading, "Thread", MagicMock())
    monkeypatch.setattr(native, "guardian_request", request)
    monkeypatch.setattr(native, "recover_database", lambda *args: ({"pid": 1}, "127.0.0.1:6333", False))
    native.supervise(tmp_path, ["qdrant"])
    request.assert_called_once_with({"pid": 1}, "stop")
    assert capsys.readouterr().out.strip() == '{"QDRANT": "127.0.0.1:6333"}'


def test_windows_job_contains_children(monkeypatch):
    import sys
    from types import SimpleNamespace

    job = object()
    api = SimpleNamespace(GetCurrentProcess=MagicMock(return_value="supervisor"))
    jobs = SimpleNamespace(
        CreateJobObject=MagicMock(return_value=job),
        QueryInformationJobObject=MagicMock(return_value={"BasicLimitInformation": {"LimitFlags": 1}}),
        SetInformationJobObject=MagicMock(),
        AssignProcessToJobObject=MagicMock(),
        JobObjectExtendedLimitInformation=9,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE=0x2000,
    )
    monkeypatch.setitem(sys.modules, "win32api", api)
    monkeypatch.setitem(sys.modules, "win32job", jobs)
    assert native.windows_job() is job
    jobs.AssignProcessToJobObject.assert_called_once_with(job, "supervisor")
    assert jobs.SetInformationJobObject.call_args.args[2]["BasicLimitInformation"]["LimitFlags"] == 0x2001


def test_failed_java_discovery(monkeypatch):
    monkeypatch.setenv("JAVA_HOME", "/nonexistent-jdk")
    monkeypatch.setattr(native.shutil, "which", lambda name: None)
    with pytest.raises(ValueError, match="Install Java 21"):
        native.java_environment()


def test_guardian_authentication():
    stream = io.BytesIO()
    token = "a1" * 32
    native.exchange(stream, token, ["nonce", "status"])
    stream.seek(0)
    assert native.exchange(stream, token) == ["nonce", "status"]
    stream.seek(0)
    with pytest.raises(ValueError, match="authentication"):
        native.exchange(stream, "b2" * 32)


def test_reattach_to_verified_guardian(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    record = {"version": 1, "directory": str(directory), "pid": 42, "created": 123}
    (directory / "runtime.json").write_text(json.dumps(record))
    process = MagicMock()
    process.create_time.return_value = 123
    process.cmdline.return_value = [
        "/old/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant",
    ]
    monkeypatch.setattr(native.psutil, "Process", lambda pid: process)
    status = {"endpoint": "127.0.0.1:6333", "pid": 43}
    monkeypatch.setattr(native, "guardian_request", MagicMock(return_value=status))
    monkeypatch.setattr(native, "ready", MagicMock())
    assert native.recover_database(tmp_path, "qdrant", native.threading.Event()) == (record, status["endpoint"], False)


@pytest.mark.parametrize("identity", ["missing", "reused", "different command", "inaccessible"])
@pytest.mark.parametrize("previous_boot", [True, False])
def test_recovery_verifies_stale_guardian(monkeypatch, tmp_path, identity, previous_boot):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    original = {"version": 1, "directory": str(directory), "pid": 42, "created": 123}
    replacement = {**original, "pid": 44, "created": 789}
    path.write_text(json.dumps(original))
    process = MagicMock()
    process.create_time.return_value = 456 if identity == "reused" else 123
    process.cmdline.return_value = [
        "/old/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "neo4j",
    ]
    if identity == "inaccessible":
        process.cmdline.side_effect = native.psutil.AccessDenied(42)
    lookup = MagicMock(return_value=process)
    if identity == "missing":
        lookup.side_effect = native.psutil.NoSuchProcess(42)
    monkeypatch.setattr(native.psutil, "Process", lookup)
    monkeypatch.setattr(native.psutil, "boot_time", lambda: 300 if previous_boot else 100)
    install = MagicMock()
    monkeypatch.setattr(native, "install", install)
    rpc = MagicMock(return_value={"endpoint": "127.0.0.1:6333"})
    monkeypatch.setattr(native, "guardian_request", rpc)

    def spawn(command, **kwargs):
        assert command[1:] == ["-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant"]
        assert not path.exists()
        path.write_text(json.dumps(replacement))
        return MagicMock(pid=44, poll=MagicMock(return_value=None))

    launch = MagicMock(side_effect=spawn)
    monkeypatch.setattr(native.subprocess, "Popen", launch)
    # A dead guardian is stale on any boot; a live but unverifiable one
    # may only be cleared when its record predates the current boot.
    if previous_boot or identity == "missing":
        assert native.recover_database(tmp_path, "qdrant", native.threading.Event()) == (
            replacement, "127.0.0.1:6333", True,
        )
        rpc.assert_called_once_with(replacement, "status")
    else:
        with pytest.raises(RuntimeError, match="Cannot verify qdrant guardian"):
            native.recover_database(tmp_path, "qdrant", native.threading.Event())
        assert json.loads(path.read_text()) == original
        rpc.assert_not_called()
        install.assert_not_called()
        launch.assert_not_called()


@pytest.mark.parametrize("created", [150, 9999999999])
def test_recover_guardian_record_dead_guardian_same_boot(monkeypatch, tmp_path, created):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    path.write_text(json.dumps({"version": 1, "directory": str(directory), "pid": 42, "created": created}))
    monkeypatch.setattr(native.psutil, "Process", MagicMock(side_effect=native.psutil.NoSuchProcess(42)))
    monkeypatch.setattr(native.psutil, "boot_time", lambda: 100)
    command = ["/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant"]
    assert native.recover_guardian_record(path, command) is None
    assert not path.exists()


def test_recover_guardian_record_dead_guardian_during_identity_check(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    path.write_text(json.dumps({"version": 1, "directory": str(directory), "pid": 42, "created": 150}))
    process = MagicMock()
    process.create_time.side_effect = native.psutil.NoSuchProcess(42)
    monkeypatch.setattr(native.psutil, "Process", lambda pid: process)
    monkeypatch.setattr(native.psutil, "boot_time", lambda: 100)
    command = ["/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant"]
    assert native.recover_guardian_record(path, command) is None
    assert not path.exists()


def test_recovery_dead_guardian_same_boot_starts_fresh_guardian(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    original = {"version": 1, "directory": str(directory), "pid": 42, "created": 150}
    replacement = {**original, "pid": 44, "created": 789}
    path.write_text(json.dumps(original))
    monkeypatch.setattr(native.psutil, "Process", MagicMock(side_effect=native.psutil.NoSuchProcess(42)))
    monkeypatch.setattr(native.psutil, "boot_time", lambda: 100)
    monkeypatch.setattr(native, "install", MagicMock())
    rpc = MagicMock(return_value={"endpoint": "127.0.0.1:6333"})
    monkeypatch.setattr(native, "guardian_request", rpc)

    def spawn(command, **kwargs):
        assert not path.exists()
        path.write_text(json.dumps(replacement))
        return MagicMock(pid=44, poll=MagicMock(return_value=None))

    monkeypatch.setattr(native.subprocess, "Popen", MagicMock(side_effect=spawn))
    assert native.recover_database(tmp_path, "qdrant", native.threading.Event()) == (
        replacement, "127.0.0.1:6333", True,
    )
    rpc.assert_called_once_with(replacement, "status")


def test_recovery_refuses_live_guardian_same_boot(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    original = {"version": 1, "directory": str(directory), "pid": 42, "created": 150}
    path.write_text(json.dumps(original))
    process = MagicMock()
    process.create_time.return_value = 150
    process.cmdline.return_value = [
        "/old/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "neo4j",
    ]
    monkeypatch.setattr(native.psutil, "Process", lambda pid: process)
    monkeypatch.setattr(native.psutil, "boot_time", lambda: 100)
    install = MagicMock()
    launch = MagicMock()
    monkeypatch.setattr(native, "install", install)
    monkeypatch.setattr(native.subprocess, "Popen", launch)
    with pytest.raises(RuntimeError, match="Cannot verify qdrant guardian"):
        native.recover_database(tmp_path, "qdrant", native.threading.Event())
    assert json.loads(path.read_text()) == original
    install.assert_not_called()
    launch.assert_not_called()


@pytest.mark.parametrize("race", ["locked", "changed", "removed"])
def test_stale_guardian_cleanup_respects_lock_and_record_changes(monkeypatch, tmp_path, race):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    record = {"version": 1, "directory": str(directory), "pid": 42, "created": 123}
    path.write_text(json.dumps(record))
    lock = native.portalocker.Lock(directory / "guardian.lock", timeout=0, fail_when_locked=True)
    monkeypatch.setattr(native.psutil, "boot_time", lambda: 300)
    command = ["/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant"]

    def missing(pid):
        if race == "changed":
            path.write_text(json.dumps({**record, "pid": 44}))
        elif race == "removed":
            path.unlink()
        raise native.psutil.NoSuchProcess(pid)

    monkeypatch.setattr(native.psutil, "Process", missing)
    if race == "locked":
        with lock, pytest.raises(RuntimeError, match="Cannot verify qdrant guardian"):
            native.recover_database(tmp_path, "qdrant", native.threading.Event())
        assert json.loads(path.read_text()) == record
    elif race == "changed":
        with pytest.raises(ValueError, match="record changed"):
            native.recover_guardian_record(path, command)
        assert json.loads(path.read_text())["pid"] == 44
    else:
        assert native.recover_guardian_record(path, command) is None


def test_replace_unhealthy_guardian(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    original = {"version": 1, "directory": str(directory), "pid": 42, "created": 123}
    replacement = {**original, "pid": 44}
    path.write_text(json.dumps(original))
    process = MagicMock()
    process.create_time.return_value = 123
    process.cmdline.return_value = [
        "/old/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant",
    ]
    monkeypatch.setattr(native.psutil, "Process", lambda pid: process)

    def request(record, command):
        if command == "replace":
            path.unlink()
            return {}
        return {"endpoint": "127.0.0.1:6333", "pid": record["pid"] + 1}

    def spawn(*args, **kwargs):
        path.write_text(json.dumps(replacement))
        return MagicMock(pid=44, poll=MagicMock(return_value=None))

    rpc = MagicMock(side_effect=request)
    monkeypatch.setattr(native, "guardian_request", rpc)
    monkeypatch.setattr(native, "ready", MagicMock(side_effect=OSError))
    monkeypatch.setattr(native, "install", MagicMock())
    monkeypatch.setattr(native.subprocess, "Popen", spawn)
    assert native.recover_database(tmp_path, "qdrant", native.threading.Event()) == (
        replacement, "127.0.0.1:6333", True,
    )
    rpc.assert_any_call(original, "replace")


@pytest.mark.parametrize("outcome", ["status", "replace", "stop", "timeout", "invalid", "unauthenticated", "startup"])
def test_guardian_requests_and_cleanup(monkeypatch, tmp_path, outcome):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    child = MagicMock(pid=99)
    child.poll.side_effect = [None, 0, 0] if outcome != "startup" else [None]
    listener = MagicMock()
    server = MagicMock()
    server.__enter__.return_value = listener
    listener.getsockname.return_value = ("127.0.0.1", 12345)
    connection = MagicMock()
    listener.accept.side_effect = (
        [TimeoutError] if outcome == "timeout" else [(connection, ("127.0.0.1", 54321))]
    )
    monkeypatch.setattr(native.socket, "socket", lambda: server)
    monkeypatch.setattr(native.secrets, "token_hex", lambda size: "challenge")

    def start(root, database, children, stopping):
        children.append(child)
        if outcome == "startup":
            raise RuntimeError("startup failed")
        return "127.0.0.1:6333"

    def exchange(stream, token, message=None):
        if message is not None:
            return None
        if outcome == "unauthenticated":
            raise ValueError("bad authentication")
        return ["wrong" if outcome == "invalid" else "challenge", "nonce", outcome]

    monkeypatch.setattr(native, "start_database", start)
    exchange_mock = MagicMock(side_effect=exchange)
    monkeypatch.setattr(native, "exchange", exchange_mock)
    stop = MagicMock()
    if outcome == "replace":
        stop.side_effect = native.subprocess.TimeoutExpired("qdrant", 20)
    monkeypatch.setattr(native, "stop_process", stop)
    if outcome == "startup":
        with pytest.raises(RuntimeError, match="startup failed"):
            native.guardian(tmp_path, "qdrant")
        stop.assert_called_once_with(child)
    else:
        native.guardian(tmp_path, "qdrant")
        if outcome == "replace":
            stop.assert_called_once_with(child, force=False)
            assert "did not stop" in exchange_mock.call_args.args[-1][1]["error"]
        elif outcome == "stop":
            stop.assert_called_once_with(child, force=True)
        else:
            stop.assert_not_called()
        if outcome == "status":
            assert exchange_mock.call_args.args[-1] == ["nonce", {"endpoint": "127.0.0.1:6333", "pid": 99}]
    assert not (directory / "runtime.json").exists()


def test_guardian_uses_live_child_after_start_database_retry(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    dead = MagicMock(pid=111)
    dead.poll.return_value = 1
    live = MagicMock(pid=99)
    live.poll.side_effect = [None, 0, 0]
    attempts = iter([dead, live])

    def launch(root, database, processes, stopping):
        process = next(attempts)
        processes.append(process)
        if process is dead:
            raise RuntimeError("did not become ready")
        return "127.0.0.1:6333"

    monkeypatch.setattr(native, "_launch_database", launch)
    listener = MagicMock()
    server = MagicMock()
    server.__enter__.return_value = listener
    listener.getsockname.return_value = ("127.0.0.1", 12345)
    listener.accept.side_effect = [TimeoutError]
    monkeypatch.setattr(native.socket, "socket", lambda: server)
    monkeypatch.setattr(native.secrets, "token_hex", lambda size: "challenge")
    records = []
    original_write = native.write_guardian_record

    def capturing(path, record):
        records.append(dict(record))
        return original_write(path, record)

    monkeypatch.setattr(native, "write_guardian_record", capturing)
    stop = MagicMock()
    monkeypatch.setattr(native, "stop_process", stop)
    native.guardian(tmp_path, "qdrant")
    assert records[-1]["child_pid"] == 99
    assert records[-1]["endpoint"] == "127.0.0.1:6333"
    listener.accept.assert_called_once()
    stop.assert_not_called()
    assert not (directory / "runtime.json").exists()


def test_guardian_keeps_unresolved_record(tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    record = directory / "runtime.json"
    record.write_text("{}")
    with pytest.raises(RuntimeError, match="Unresolved database guardian"):
        native.guardian(tmp_path, "qdrant")
    assert record.read_text() == "{}"


@pytest.mark.parametrize("response", ["success", "error", "wrong nonce"])
def test_guardian_request_validates_response(monkeypatch, response):
    connection = MagicMock()
    connection.__enter__.return_value = connection
    monkeypatch.setattr(native.socket, "create_connection", MagicMock(return_value=connection))
    monkeypatch.setattr(native.secrets, "token_hex", lambda size: "nonce")
    reply = {"endpoint": "127.0.0.1:6333"} if response != "error" else {"error": "did not stop"}
    exchange = MagicMock(side_effect=["challenge", None, ["wrong" if response == "wrong nonce" else "nonce", reply]])
    monkeypatch.setattr(native, "exchange", exchange)
    if response == "success":
        assert native.guardian_request({"port": 111, "token": "secret"}, "status") == reply
    elif response == "error":
        with pytest.raises(RuntimeError, match="did not stop"):
            native.guardian_request({"port": 111, "token": "secret"}, "replace")
    else:
        with pytest.raises(ValueError, match="Invalid database guardian response"):
            native.guardian_request({"port": 111, "token": "secret"}, "status")


@pytest.mark.parametrize("password", [None, "configured"])
def test_neo4j_readiness_credentials(monkeypatch, password):
    from neo4j import GraphDatabase

    monkeypatch.setenv("NEO4J_USERNAME", "operator")
    if password:
        monkeypatch.setenv("NEO4J_PASSWORD", password)
    else:
        monkeypatch.delenv("NEO4J_PASSWORD", raising=False)
    driver = MagicMock()
    factory = MagicMock(return_value=driver)
    monkeypatch.setattr(GraphDatabase, "driver", factory)
    native.ready("neo4j", "bolt://127.0.0.1:7687")
    assert factory.call_args.kwargs["auth"] == (("operator", password) if password else None)
    driver.__enter__.return_value.execute_query.assert_called_once_with("RETURN 1", database_="neo4j")


@pytest.mark.parametrize("timed_out", [False, True])
def test_neo4j_password_initialization_failure(monkeypatch, tmp_path, timed_out):
    monkeypatch.setattr(native, "java_environment", lambda: {"NEO4J_PASSWORD": "private"})
    (tmp_path / "logs").mkdir()
    run = MagicMock()
    if timed_out:
        run.side_effect = native.subprocess.TimeoutExpired("neo4j-admin", 60)
    else:
        run.return_value.returncode = 1
    monkeypatch.setattr(native.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="timed out" if timed_out else "initialization failed"):
        native.neo4j_command(tmp_path, tmp_path, 7687, False)


@pytest.mark.parametrize("failure", ["directory", "invalid pid", "rpc", "auth", "changed", "timeout"])
def test_recovery_rejects_unverified_or_unavailable_guardian(monkeypatch, tmp_path, failure):
    from neo4j.exceptions import AuthError

    directory = tmp_path / "databases" / "qdrant"
    directory.mkdir(parents=True)
    path = directory / "runtime.json"
    record = {"version": 1, "directory": str(directory), "pid": 42, "created": 123}
    if failure == "directory":
        record["directory"] = str(tmp_path)
    elif failure == "invalid pid":
        record["pid"] = True
    path.write_text(json.dumps(record))
    monkeypatch.setattr(native.psutil, "Process", MagicMock(
        return_value=MagicMock(
            create_time=MagicMock(return_value=123),
            cmdline=MagicMock(return_value=[
                "/old/python", "-m", "shyhurricane.native_databases", "--guardian", str(tmp_path), "qdrant",
            ]),
        ),
    ))
    request = MagicMock(side_effect=[{"endpoint": "127.0.0.1:6333"}, {"endpoint": "127.0.0.1:6334"}])
    monkeypatch.setattr(native, "guardian_request", request)
    errors = {
        "directory": (RuntimeError, "Cannot verify"),
        "invalid pid": (RuntimeError, "Cannot verify"),
        "rpc": (RuntimeError, "Cannot verify"),
        "auth": (AuthError, "credentials"),
        "changed": (RuntimeError, "process changed"),
        "timeout": (RuntimeError, "did not release"),
    }
    probe = MagicMock()
    if failure == "rpc":
        request.side_effect = ValueError("Invalid database guardian authentication")
    elif failure == "auth":
        probe.side_effect = AuthError("credentials")
    elif failure == "timeout":
        probe.side_effect = OSError()
        monkeypatch.setattr(native.time, "monotonic", MagicMock(side_effect=[0, 1, 6]))
        monkeypatch.setattr(native.time, "sleep", MagicMock())
    monkeypatch.setattr(native, "ready", probe)
    error, message = errors[failure]
    with pytest.raises(error, match=message):
        native.recover_database(tmp_path, "qdrant", native.threading.Event())
    assert path.exists()
    assert [call.args[-1] for call in request.call_args_list] == {
        "directory": [], "invalid pid": [], "rpc": ["status"], "auth": ["status"],
        "changed": ["status", "status"], "timeout": ["status", "replace"],
    }[failure]


def test_recovery_waits_for_new_guardian_record(monkeypatch, tmp_path):
    directory = tmp_path / "databases" / "qdrant"
    path = directory / "runtime.json"
    monkeypatch.setattr(native, "install", MagicMock())
    child = MagicMock(pid=42, poll=MagicMock(return_value=None))
    monkeypatch.setattr(native.subprocess, "Popen", MagicMock(return_value=child))
    request = MagicMock(side_effect=[ConnectionRefusedError(), {"endpoint": "127.0.0.1:6333"}])
    monkeypatch.setattr(native, "guardian_request", request)
    stopping = MagicMock(is_set=MagicMock(return_value=False))
    stopping.wait.side_effect = lambda interval: path.write_text(json.dumps({"pid": 42}))
    assert native.recover_database(tmp_path, "qdrant", stopping) == ({"pid": 42}, "127.0.0.1:6333", True)
    assert stopping.wait.call_count == 2


def test_recovery_stops_on_competing_guardian(monkeypatch, tmp_path):
    path = tmp_path / "databases" / "qdrant" / "runtime.json"
    monkeypatch.setattr(native, "install", MagicMock())

    def spawn(*args, **kwargs):
        path.write_text('{"pid": 43}')
        return MagicMock(pid=42, poll=MagicMock(return_value=None))

    monkeypatch.setattr(native.subprocess, "Popen", spawn)
    request = MagicMock()
    monkeypatch.setattr(native, "guardian_request", request)
    with pytest.raises(RuntimeError, match="guardian did not start"):
        native.recover_database(tmp_path, "qdrant", native.threading.Event())
    request.assert_not_called()
    assert path.exists()
