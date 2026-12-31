import json
from threading import Event
from unittest.mock import Mock

import pytest
from haystack import Document

import shyhurricane.index.web_resources as web_resources
from shyhurricane.index.web_resources_pipeline import IngestMultiStore


@pytest.fixture(autouse=True)
def isolate_process_setup(monkeypatch):
    monkeypatch.setattr(web_resources, "prepare_worker_process", lambda **kwargs: None)


class Queue:
    def __init__(self):
        self.acked = []
        self.failed = []
        self.items = []
        self.closed = False
        self.resumed = False

    def resume_unack_tasks(self):
        self.resumed = True

    def close(self):
        self.closed = True

    def put(self, item):
        self.items.append(item)

    def ack(self, item):
        self.acked.append(item)

    def ack_failed(self, item):
        self.failed.append(item)

    def nack(self, item):
        self.items.append(item)


class Pipeline:
    def __init__(self, output=None, exc=None):
        self.output = output or {}
        self.exc = exc
        self.calls = []

    def run(self, data):
        self.calls.append(data)
        if self.exc:
            raise self.exc
        return self.output


class HealthState:
    def __init__(self, healthy=False):
        self.healthy = healthy
        self.wait_calls = 0

    def is_set(self):
        return self.healthy

    def wait(self, timeout):
        self.wait_calls += 1
        self.healthy = True


def finite_queue(items):
    for item in items:
        yield item
    raise KeyboardInterrupt


@pytest.mark.parametrize("waiter", [web_resources._wait_for_health, web_resources._wait_for_indexing_enabled])
@pytest.mark.parametrize("already_stopping", [True, False])
def test_dependency_wait_exits_when_stopping(waiter, already_stopping):
    stop = Event()
    state = Mock()
    state.is_set.return_value = False
    state.wait.side_effect = lambda timeout: stop.set()
    if already_stopping:
        stop.set()
    assert waiter(state, stop) is False
    assert state.wait.call_count == (0 if already_stopping else 1)


@pytest.mark.parametrize("watcher", [web_resources._ingest_watcher, web_resources._doc_type_watcher])
@pytest.mark.parametrize("already_stopping", [True, False])
def test_watchers_do_not_restart_during_shutdown(monkeypatch, watcher, already_stopping):
    stop = Event()
    if already_stopping:
        stop.set()
    process = Mock(exitcode=0)
    process.join.side_effect = stop.set
    factory = Mock(return_value=process)
    monkeypatch.setattr(web_resources.multiprocessing, "Process", factory)
    monkeypatch.setattr(web_resources.faulthandler, "register", Mock())
    watcher("db", object(), stop_event=stop)
    if already_stopping:
        factory.assert_not_called()
    else:
        factory.assert_called_once()
        assert factory.call_args.kwargs["kwargs"]["stop_event"] is stop
        process.close.assert_called_once()


@pytest.mark.parametrize("doc_type", [True, False])
def test_index_workers_finish_current_item_and_leave_pending(monkeypatch, tmp_path, doc_type):
    stop = Event()
    queue = Queue()
    first = Document(content="first", meta={"url": "https://example.com", "content_type": "text/plain"})
    second = Document(content="second")
    pending = [first, second] if doc_type else ["first", "second"]

    def queue_items(q, shrink_count, stop_event):
        while pending and not stop_event.is_set():
            yield pending.pop(0)

    pipeline = Mock()
    pipeline.run.side_effect = lambda data: stop.set() or {"output": {"documents": []}}
    monkeypatch.setattr(web_resources, "persistent_queue_get", queue_items)
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: tmp_path / "index.jsonl")
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "build_doc_type_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources.faulthandler, "register", Mock())
    monkeypatch.setattr(web_resources, "log_heap_stats", Mock())
    monkeypatch.setattr(web_resources, "log_gpu_memory_summary", Mock())
    monkeypatch.setattr(web_resources, "is_current_process_in_bad_state", lambda: False)
    worker = web_resources._doc_type_worker if doc_type else web_resources._ingest_worker
    worker("db", object(), stop_event=stop)
    assert queue.acked == ([first] if doc_type else ["first"])
    assert pending == ([second] if doc_type else ["second"])
    pipeline.run.assert_called_once()


def test_wait_for_health_blocks_until_state_recovers():
    health_state = HealthState()

    assert web_resources._wait_for_health(health_state) is True
    assert health_state.wait_calls == 1


def test_wait_for_health_accepts_missing_state():
    assert web_resources._wait_for_health(None) is True


def test_wait_for_health_returns_false_when_unset_state_cannot_wait():
    class UnwaitableState:
        def is_set(self):
            return False

    assert web_resources._wait_for_health(UnwaitableState()) is False


def test_wait_for_indexing_enabled_waits_until_runtime_resume():
    class IndexingState:
        def __init__(self):
            self.enabled = False
            self.wait_calls = 0

        def is_set(self):
            return self.enabled

        def wait(self, timeout):
            self.wait_calls += 1
            self.enabled = True

    state = IndexingState()

    assert web_resources._wait_for_indexing_enabled(state) is True
    assert state.wait_calls == 1


@pytest.mark.parametrize("timestamp", ["202610051234", "202610051235", None])
def test_ingest_worker_acks_and_queues_content_documents(monkeypatch, tmp_path, timestamp):
    ingest_queue = Queue()
    doc_type_queue = Queue()
    doc = Document(content="body", meta={"type": "content"})
    pipeline = Pipeline({"output": {"documents": [doc, Document(content="n", meta={"type": "network"})]}})
    item = json.dumps({"request": {"endpoint": "https://example.com"}})

    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: ingest_queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: doc_type_queue)
    monkeypatch.setattr(web_resources, "get_log_path", lambda db, name: tmp_path / name)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda queue, shrink_count, stop_event=None: finite_queue([item]))

    monkeypatch.setattr(web_resources, "get_log_timestamp", lambda: "202610051234")
    expected = timestamp or "202610051234"
    path = tmp_path / f"index-{expected}.jsonl"
    path.write_text("previous\n")
    web_resources._ingest_worker("db", object(), log_timestamp=timestamp)

    assert ingest_queue.resumed is True
    assert ingest_queue.acked == [item]
    assert ingest_queue.failed == []
    assert doc_type_queue.items == [doc]
    assert path.read_text() == "previous\n" + item + "\n"


def test_ingest_worker_scans_javascript_even_in_low_power(monkeypatch, tmp_path):
    ingest_queue = Queue()
    doc_type_queue = Queue()
    finding_queue = Queue()
    doc = Document(content="eval(input)", meta={"type": "content", "content_type": "text/javascript",
                                                 "url": "https://example.com/app.js"})
    pipeline = Pipeline({"output": {"documents": [doc]}})
    calls = []
    item = json.dumps({"request": {"endpoint": "https://example.com/app.js"}})

    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: ingest_queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: doc_type_queue)
    monkeypatch.setattr(web_resources, "get_scan_finding_queue", lambda db: finding_queue)
    monkeypatch.setattr(web_resources, "get_log_path", lambda db, name: tmp_path / name)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "build_stores", lambda *args: {"content": object()})
    monkeypatch.setattr(web_resources, "get_server_config", lambda: type("Config", (), {
        "open_world": False, "low_power": True})())
    monkeypatch.setattr(web_resources, "analyze_document", lambda *args, **kwargs: calls.append(args))
    monkeypatch.setattr("shyhurricane.graph.artifacts.persistent_queue_path", lambda *args: tmp_path / "graph_state")
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda queue, shrink_count, stop_event=None: finite_queue([item]))

    web_resources._ingest_worker("db", object())

    assert doc_type_queue.items == [doc]
    assert len(calls) == 1
    assert calls[0][1] is False
    assert calls[0][3] is finding_queue


def test_graph_handoff_failure_retains_parent_ingest(monkeypatch):
    queue = Queue()
    pipeline = Pipeline(exc=web_resources.GraphCaptureError("disk unavailable"))
    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: Queue())
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: None)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda *args, **kwargs: finite_queue(["capture"]))
    monkeypatch.setattr(web_resources.time, "sleep", lambda seconds: None)
    web_resources._ingest_worker("db", object())
    assert queue.items == ["capture"]
    assert not queue.failed and not queue.acked


@pytest.mark.parametrize("doc_type", [False, True])
def test_health_loss_during_queue_wait_returns_unprocessed_item(monkeypatch, doc_type):
    queue = Queue()
    health = HealthState(True)
    pipeline = Pipeline()

    def items(*args, **kwargs):
        health.healthy = False
        yield "capture"
        raise KeyboardInterrupt

    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: None)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "build_doc_type_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "persistent_queue_get", items)
    target = web_resources._doc_type_worker if doc_type else web_resources._ingest_worker
    target("db", object(), health_state=health)
    assert not pipeline.calls
    assert queue.items == ["capture"]


def test_spawned_ingest_watcher_receives_open_world_policy(monkeypatch):
    process = Mock(exitcode=1)
    factory = Mock(return_value=process)
    monkeypatch.setattr(web_resources.multiprocessing, "Process", factory)
    web_resources._ingest_watcher("db", object(), open_world=False)
    assert factory.call_args.kwargs["kwargs"]["open_world"] is False


def test_ingest_worker_marks_failures(monkeypatch):
    ingest_queue = Queue()
    doc_type_queue = Queue()
    item = "{not-json"

    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: ingest_queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: doc_type_queue)
    monkeypatch.setattr(web_resources, "get_log_path", lambda db, name: None)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: Pipeline(exc=RuntimeError("boom")))
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda queue, shrink_count, stop_event=None: finite_queue([item]))

    web_resources._ingest_worker("db", object())

    assert ingest_queue.acked == []
    assert ingest_queue.failed == [item]
    assert doc_type_queue.items == []


def test_doc_type_worker_success_failure_and_bad_state(monkeypatch):
    queue = Queue()
    first = Document(content="ok", meta={"url": "https://example.com/ok"}, id="ok")
    second = Document(content="bad", meta={"url": "https://example.com/bad"}, id="bad")
    pipeline = Pipeline()

    def run(data):
        if data["input"]["documents"][0] is second:
            store = Mock(timeout=5)
            store.write_documents.side_effect = TimeoutError("write failed")
            IngestMultiStore({"content": store}).run([
                Document(content="bad", id="bad", meta={"type": "content"})
            ])
            raise AssertionError("failed write must propagate")
        return {}

    pipeline.run = run
    bad_state_calls = iter([True])

    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "build_doc_type_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda q, shrink_count, stop_event=None: finite_queue([second, first]))
    monkeypatch.setattr(web_resources, "log_heap_stats", lambda: None)
    monkeypatch.setattr(web_resources, "log_gpu_memory_summary", lambda: None)
    monkeypatch.setattr(web_resources, "is_current_process_in_bad_state", lambda: next(bad_state_calls))

    assert web_resources._doc_type_worker("db", object()) == 0
    assert queue.failed == [second]
    assert queue.acked == [first]


def test_start_ingest_worker_starts_paused_doc_type_watchers_in_low_power(monkeypatch):
    processes = []
    queue = Queue()

    class Config:
        low_power = True

    class Process:
        def __init__(self, target, args, kwargs=None):
            self.target = target
            self.args = args
            self.started = False
            processes.append(self)

        def start(self):
            self.started = True

    monkeypatch.setattr(web_resources, "get_server_config", lambda: Config())
    monkeypatch.setattr(web_resources.multiprocessing, "Process", Process)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)

    returned_queue, pool = web_resources.start_ingest_worker("db", object(), pool_size=3)

    assert returned_queue is queue
    assert len(processes) == 4
    assert all(process.target is web_resources._doc_type_watcher for process in processes[:3])
    assert processes[3].target is web_resources._ingest_watcher
    assert len(pool.processes) == 4


def test_start_ingest_worker_starts_doc_type_watchers_when_enabled(monkeypatch):
    processes = []
    queue = Queue()

    class Config:
        low_power = False

    class Process:
        def __init__(self, target, args, kwargs=None):
            self.target = target
            self.args = args
            processes.append(self)

        def start(self):
            pass

    monkeypatch.setattr(web_resources, "get_server_config", lambda: Config())
    monkeypatch.setattr(web_resources.multiprocessing, "Process", Process)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)

    _, pool = web_resources.start_ingest_worker("db", object(), pool_size=2, log_timestamp="202610051234")

    assert [p.target for p in processes] == [
        web_resources._doc_type_watcher,
        web_resources._doc_type_watcher,
        web_resources._ingest_watcher,
    ]
    assert len(pool.processes) == 3
    assert processes[-1].args[-1] == "202610051234"


def test_doc_type_watcher_restarts_on_zero_exit_and_closes(monkeypatch):
    processes = []
    exitcodes = iter([0, 1])

    class Process:
        def __init__(self, target, args, kwargs=None):
            self.target = target
            self.args = args
            self.exitcode = next(exitcodes)
            self.terminated = False
            self.closed = False
            processes.append(self)

        def start(self):
            pass

        def join(self):
            pass

        def terminate(self):
            self.terminated = True

        def close(self):
            self.closed = True

    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources.multiprocessing, "Process", Process)

    web_resources._doc_type_watcher("db", object())

    assert len(processes) == 2
    assert all(process.closed for process in processes)


def test_ingest_watcher_restarts_after_health_recovers(monkeypatch):
    processes = []
    exitcodes = iter([0, 1])

    class HealthState:
        def __init__(self):
            self.healthy = False

        def is_set(self):
            return self.healthy

        def wait(self, timeout):
            self.healthy = True

    class Process:
        def __init__(self, target, args, kwargs=None):
            self.args = args
            self.exitcode = next(exitcodes)
            self.closed = False
            processes.append(self)

        def start(self):
            pass

        def join(self):
            pass

        def terminate(self):
            pass

        def close(self):
            self.closed = True

    monkeypatch.setattr(web_resources, "prepare_worker_process", lambda: None)
    monkeypatch.setattr(web_resources.multiprocessing, "Process", Process)

    web_resources._ingest_watcher("db", object(), HealthState(), log_timestamp="202610051234")

    assert len(processes) == 2
    assert all(process.closed for process in processes)
    assert all(process.args[-1] == "202610051234" for process in processes)


def test_bad_state_detects_mps_memory(monkeypatch):
    class MpsBackend:
        @staticmethod
        def is_available():
            return True

    class Backends:
        mps = MpsBackend()

    class Mps:
        @staticmethod
        def driver_allocated_memory():
            return 20

        @staticmethod
        def recommended_max_memory():
            return 10

    monkeypatch.setattr(web_resources.torch, "backends", Backends())
    monkeypatch.setattr(web_resources.torch, "mps", Mps())

    assert web_resources.is_current_process_in_bad_state() is True


def test_bad_state_handles_missing_mps_memory_apis(monkeypatch):
    class MpsBackend:
        @staticmethod
        def is_available():
            return True

    class Backends:
        mps = MpsBackend()

    class Mps:
        @staticmethod
        def driver_allocated_memory():
            raise AttributeError("unsupported")

    monkeypatch.setattr(web_resources.torch, "backends", Backends())
    monkeypatch.setattr(web_resources.torch, "mps", Mps())

    assert web_resources.is_current_process_in_bad_state() is False


def test_bad_state_accepts_memory_below_recommended_limit(monkeypatch):
    class MpsBackend:
        @staticmethod
        def is_available():
            return True

    class Backends:
        mps = MpsBackend()

    class Mps:
        @staticmethod
        def driver_allocated_memory():
            return 5

        @staticmethod
        def recommended_max_memory():
            return 10

    monkeypatch.setattr(web_resources.torch, "backends", Backends())
    monkeypatch.setattr(web_resources.torch, "mps", Mps())

    assert web_resources.is_current_process_in_bad_state() is False


def test_bad_state_accepts_missing_mps_backend(monkeypatch):
    class Backends:
        mps = None

    monkeypatch.setattr(web_resources.torch, "backends", Backends())

    assert web_resources.is_current_process_in_bad_state() is False


@pytest.mark.parametrize("doc_type", [False, True])
@pytest.mark.parametrize("shutdown", [False, True])
def test_index_workers_wait_before_database_pipeline_setup(monkeypatch, doc_type, shutdown):
    health = HealthState()
    stop = Event()
    queue = Queue()
    built = []
    closed = []

    if shutdown:
        health.wait = lambda timeout: stop.set()

    def build(**kwargs):
        assert health.is_set()
        built.append(True)
        return Pipeline()

    monkeypatch.setattr(web_resources.faulthandler, "register", Mock())
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: None)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", build)
    monkeypatch.setattr(web_resources, "build_doc_type_pipeline", build)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda *args, **kwargs: iter(()))
    monkeypatch.setattr(web_resources, "close_haystack_resources", lambda: closed.append(True))
    target = web_resources._doc_type_worker if doc_type else web_resources._ingest_worker
    result = target("db", object(), health_state=health, stop_event=stop)
    assert built == ([] if shutdown else [True])
    assert closed == [True]
    if doc_type and shutdown:
        assert result == 0


@pytest.mark.parametrize("enabled", [True, False])
def test_ingest_worker_delivers_next_chunk_response(monkeypatch, tmp_path, enabled):
    from shyhurricane.index import next_chunks

    queue = Queue()
    stop = Event()
    item = json.dumps({next_chunks.TASK: {"url": "https://example.com/_next/static/chunks/item.js"}})
    payload = '{"request":{"endpoint":"https://example.com/_next/static/chunks/item.js"}}'
    fetch = Mock(side_effect=lambda *args, **kwargs: stop.set() or (payload if enabled else None))
    store = Mock()
    monkeypatch.setattr("shyhurricane.graph.artifacts.ArtifactStore", lambda db: store)
    monkeypatch.setattr(next_chunks, "fetch_task", fetch)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda *args, **kwargs: iter([item]))
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: tmp_path / "index.jsonl")
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: queue)
    pipeline = Mock()
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources.faulthandler, "register", Mock())
    monkeypatch.setattr(web_resources, "log_heap_stats", Mock())
    monkeypatch.setattr(web_resources, "log_gpu_memory_summary", Mock())
    monkeypatch.setattr(web_resources, "is_current_process_in_bad_state", lambda: False)
    web_resources._ingest_worker("db", object(), stop_event=stop, open_world=enabled)
    assert queue.acked == [item]
    assert queue.items == ([payload] if enabled else [])
    assert fetch.call_args.kwargs["open_world"] is enabled
    store.close.assert_called_once()
    pipeline.run.assert_not_called()


class ScriptedPipeline:
    """Pipeline failing with GraphCaptureError per text, per call, when True."""

    def __init__(self, outcomes):
        self.outcomes = {text: list(flags) for text, flags in outcomes.items()}
        self.calls = []

    def run(self, data):
        text = data["input_router"]["text"]
        self.calls.append(text)
        if self.outcomes.get(text) and self.outcomes[text].pop(0):
            raise web_resources.GraphCaptureError("disk unavailable")
        return {"output": {"documents": []}}


def _run_ingest(monkeypatch, queue, pipeline, items):
    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: Queue())
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: None)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda *args, **kwargs: finite_queue(items))
    monkeypatch.setattr(web_resources.time, "sleep", lambda seconds: None)
    web_resources._ingest_worker("db", object())


def test_attempt_key_handles_hashable_and_unhashable_items():
    assert web_resources._attempt_key("capture") == "capture"
    assert web_resources._attempt_key(["capture"]) == repr(["capture"])


def test_ingest_worker_ack_failed_after_bounded_graph_capture_attempts(monkeypatch):
    max_attempts = web_resources.MAX_INGEST_GRAPH_CAPTURE_ATTEMPTS
    queue = Queue()
    pipeline = ScriptedPipeline({"bad": [True] * max_attempts})
    _run_ingest(monkeypatch, queue, pipeline, ["bad"] * max_attempts + ["good"])

    assert queue.failed == ["bad"]
    assert queue.acked == ["good"]
    assert queue.items == ["bad"] * (max_attempts - 1)
    assert pipeline.calls == ["bad"] * max_attempts + ["good"]


def test_ingest_worker_retries_transient_graph_capture_then_acks(monkeypatch):
    queue = Queue()
    pipeline = ScriptedPipeline({"flaky": [True, True]})
    _run_ingest(monkeypatch, queue, pipeline, ["flaky", "flaky", "flaky", "good"])

    assert queue.failed == []
    assert queue.acked == ["flaky", "good"]
    assert queue.items == ["flaky"] * 2


def test_ingest_worker_attempt_counter_resets_after_success(monkeypatch):
    max_attempts = web_resources.MAX_INGEST_GRAPH_CAPTURE_ATTEMPTS
    queue = Queue()
    # Fail once, succeed, then fail max_attempts - 1 times and succeed again:
    # the second run must get a fresh budget instead of ack_failed early.
    pipeline = ScriptedPipeline({"flaky": [True, False] + [True] * (max_attempts - 1) + [False]})
    _run_ingest(monkeypatch, queue, pipeline,
                ["flaky", "flaky"] + ["flaky"] * max_attempts)

    assert queue.failed == []
    assert queue.acked == ["flaky", "flaky"]
    assert queue.items == ["flaky"] * max_attempts


def test_ingest_worker_waits_on_stop_event_between_graph_capture_retries(monkeypatch):
    queue = Queue()

    class StopEvent:
        def __init__(self):
            self.waits = []

        def is_set(self):
            return False

        def wait(self, timeout):
            self.waits.append(timeout)
            return False

    stop = StopEvent()
    pipeline = ScriptedPipeline({"flaky": [True]})
    monkeypatch.setattr(web_resources.faulthandler, "register", lambda *args, **kwargs: None)
    monkeypatch.setattr(web_resources, "get_ingest_queue", lambda db: queue)
    monkeypatch.setattr(web_resources, "get_doc_type_queue", lambda db: Queue())
    monkeypatch.setattr(web_resources, "get_log_path", lambda *args: None)
    monkeypatch.setattr(web_resources, "build_ingest_pipeline", lambda **kwargs: pipeline)
    monkeypatch.setattr(web_resources, "persistent_queue_get", lambda *args, **kwargs: finite_queue(["flaky", "flaky"]))
    web_resources._ingest_worker("db", object(), stop_event=stop)

    assert stop.waits == [1]
    assert queue.failed == []
    assert queue.acked == ["flaky"]


def test_ingest_worker_retries_wrapped_graph_capture_error(monkeypatch):
    queue = Queue()

    class WrappedPipeline:
        def run(self, data):
            raise RuntimeError("pipeline failed") from web_resources.GraphCaptureError("disk unavailable")

    _run_ingest(monkeypatch, queue, WrappedPipeline(), ["capture"])

    assert queue.failed == []
    assert queue.acked == []
    assert queue.items == ["capture"]


def test_ingest_worker_non_graph_capture_failure_clears_attempt_count(monkeypatch):
    max_attempts = web_resources.MAX_INGEST_GRAPH_CAPTURE_ATTEMPTS
    queue = Queue()

    class MixedPipeline:
        def __init__(self):
            self.calls = []
            # Fill the attempt budget minus one with GraphCaptureError failures,
            # then fail with a non-GraphCaptureError, then fail with
            # GraphCaptureError again. A stale attempt entry would make the
            # final failure exhaust the budget and ack_failed prematurely.
            self.outcomes = (
                [web_resources.GraphCaptureError("disk unavailable")] * (max_attempts - 1)
                + [RuntimeError("boom"), web_resources.GraphCaptureError("disk unavailable")]
            )

        def run(self, data):
            self.calls.append(data["input_router"]["text"])
            raise self.outcomes.pop(0)

    pipeline = MixedPipeline()
    _run_ingest(monkeypatch, queue, pipeline, ["capture"] * (max_attempts + 1))

    assert queue.failed == ["capture"]
    assert queue.acked == []
    assert queue.items == ["capture"] * max_attempts
    assert pipeline.calls == ["capture"] * (max_attempts + 1)
