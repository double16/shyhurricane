from queue import Empty
from threading import Event
from unittest.mock import Mock

import pytest

import shyhurricane.task_queue as task_queue
from shyhurricane.persistent_queue import QueueMaintenance
from shyhurricane.task_queue.types import (
    DirBustingQueueItem,
    PortScanQueueItem,
    SaveFindingQueueItem,
    SpiderQueueItem,
)


@pytest.fixture(autouse=True)
def isolate_process_setup(monkeypatch):
    monkeypatch.setattr(task_queue, "prepare_worker_process", lambda: None)


class FakeQueue:
    def __init__(self, items=None):
        self.items = list(items or [])
        self.closed = False

    def get(self):
        if not self.items:
            raise KeyboardInterrupt
        return self.items.pop(0)

    def cancel_join_thread(self):
        pass

    def close(self):
        self.closed = True

    path = "/tmp/scan_finding_queue"

    def resume_unack_tasks(self):
        pass


@pytest.mark.parametrize("mode", ["already_stopping", "claimed_task", "claimed_scan", "completed", "idle"])
def test_router_shutdown_stops_claiming_work_and_finishes_current_item(monkeypatch, mode):
    stop = Event()
    if mode == "already_stopping":
        stop.set()
    item = SpiderQueueItem("ctx", "https://example.com")

    def get_task(timeout):
        if mode == "claimed_task":
            stop.set()
        if mode in {"claimed_scan", "idle"}:
            if mode == "idle":
                stop.set()
            raise Empty
        return item

    def get_scan(block):
        stop.set()
        return item

    task = Mock(get=get_task)
    scan = Mock(path="scan", get=get_scan)
    doc = FakeQueue()
    results = [Mock(), Mock(), Mock()]
    run = Mock(side_effect=lambda *args: stop.set())
    monkeypatch.setattr(task_queue.faulthandler, "register", Mock())
    monkeypatch.setattr(task_queue.atexit, "register", Mock())
    monkeypatch.setattr(task_queue, "open_persistent_queue", lambda *args, **kwargs: FakeQueue())
    monkeypatch.setattr(task_queue, "get_doc_type_queue", lambda db: doc)
    monkeypatch.setattr(task_queue, "get_scan_finding_queue", lambda db: scan)
    monkeypatch.setattr(task_queue, "spider_worker", run)
    task_queue._task_router("db", "/queue", task, *results, "generator", stop_event=stop)
    if mode == "completed":
        run.assert_called_once()
    else:
        run.assert_not_called()
    if mode == "claimed_scan":
        scan.nack.assert_called_once_with(item)
    else:
        scan.nack.assert_not_called()
    for queue in results:
        queue.cancel_join_thread.assert_called_once()


class FakeProcess:
    def __init__(self, target=None, kwargs=None):
        self.target = target
        self.kwargs = kwargs
        self.started = False

    def start(self):
        self.started = True


def test_start_task_worker_creates_queues_and_processes(monkeypatch):
    created_processes = []

    def process_factory(target=None, kwargs=None):
        process = FakeProcess(target=target, kwargs=kwargs)
        created_processes.append(process)
        return process

    monkeypatch.setattr(task_queue.multiprocessing, "Queue", FakeQueue)
    monkeypatch.setattr(task_queue, "Process", process_factory)
    monkeypatch.setattr(task_queue, "get_generator_config", lambda: "generator")

    ipc = task_queue.start_task_worker("db", "/tmp/queue", pool_size=2, log_timestamp="202610051234")

    assert len(created_processes) == 2
    assert all(process.started for process in created_processes)
    assert created_processes[0].kwargs["db"] == "db"
    assert created_processes[0].kwargs["ingest_queue_path"] == "/tmp/queue"
    assert all(process.kwargs["log_timestamp"] == "202610051234" for process in created_processes)
    assert ipc.task_pool.processes == created_processes


def test_start_task_worker_rejects_zero_pool_size():
    with pytest.raises(AssertionError):
        task_queue.start_task_worker("db", "/tmp/queue", pool_size=0)


def test_task_router_dispatches_all_known_items(monkeypatch):
    calls = []
    task_items = [
        SpiderQueueItem("ctx", "https://example.com"),
        PortScanQueueItem("ctx", ["example.com"], ["80"], {}, False),
        PortScanQueueItem("ctx", ["example.com"], ["443"], {}, False),
        DirBustingQueueItem("ctx", "https://example.com"),
        SaveFindingQueueItem("example.com", "# finding", "Title"),
        SaveFindingQueueItem("example.com", "# second", "Second title"),
    ]

    class AckQueue(FakeQueue):
        def __init__(self, path, auto_resume):
            assert auto_resume is False
            auto_commit = True
            super().__init__()
            self.path = path
            self.auto_commit = auto_commit

    class DocTypeQueue(FakeQueue):
        pass

    class PortScanContext:
        def __init__(self, db, embedder_cache):
            calls.append(("port_ctx", db, embedder_cache.__class__.__name__))

        def warm_up(self):
            calls.append(("port_warm",))

    class FindingContext:
        def __init__(self, db, generator_config, embedder_cache, doc_type_queue, log_timestamp=None):
            assert log_timestamp == "202610051234"
            calls.append(("finding_ctx", db, generator_config, doc_type_queue.__class__.__name__))

        def warm_up(self):
            calls.append(("finding_warm",))

    monkeypatch.setattr(task_queue.faulthandler, "register", lambda signal: None)
    monkeypatch.setattr(task_queue.atexit, "register", lambda func: None)
    monkeypatch.setattr(task_queue, "open_persistent_queue", AckQueue)
    monkeypatch.setattr(task_queue, "get_doc_type_queue", lambda db: DocTypeQueue())
    monkeypatch.setattr(task_queue, "get_scan_finding_queue", lambda db: FakeQueue())
    monkeypatch.setattr(task_queue, "PortScanContext", PortScanContext)
    monkeypatch.setattr(task_queue, "FindingContext", FindingContext)
    monkeypatch.setattr(task_queue, "spider_worker",
                        lambda item, ingest_queue, result_queue: calls.append(("spider", item.uri)))
    port_stop_events = []
    monkeypatch.setattr(task_queue, "port_scan_worker",
                        lambda ctx, item, result_queue, stop_event=None: (
                            calls.append(("port", item.targets)), port_stop_events.append(stop_event)))
    monkeypatch.setattr(task_queue, "dir_busting_worker",
                        lambda item, ingest_queue, result_queue: calls.append(("dir", item.uri)))
    monkeypatch.setattr(task_queue, "save_finding_worker", lambda ctx, item: calls.append(("finding", item.title)))

    stop_event = Event()
    task_queue._task_router(
        db="db",
        ingest_queue_path="/tmp/ingest",
        task_queue=FakeQueue(task_items),
        spider_result_queue=FakeQueue(),
        port_scan_result_queue=FakeQueue(),
        dir_busting_result_queue=FakeQueue(),
        generator_config="generator",
        log_timestamp="202610051234",
        stop_event=stop_event,
    )

    assert ("spider", "https://example.com") in calls
    assert ("port", ["example.com"]) in calls
    assert port_stop_events and all(event is stop_event for event in port_stop_events)
    assert ("dir", "https://example.com") in calls
    assert ("finding", "Title") in calls
    assert calls.count(("port_warm",)) == 1
    assert calls.count(("finding_warm",)) == 1


def test_task_router_consumes_durable_scan_finding(monkeypatch):
    calls = []
    finding = SaveFindingQueueItem("https://example.com/a.js", "# finding", "Scan finding", "stable-id")

    class TaskQueue:
        count = 0

        def get(self, timeout):
            self.count += 1
            if self.count == 1:
                raise Empty
            raise KeyboardInterrupt

    class ScanQueue:
        path = "/tmp/scan_finding_queue"

        def __init__(self):
            self.acked = []

        def resume_unack_tasks(self):
            calls.append("resumed")

        def get(self, block):
            assert block is False
            return finding

        def ack(self, item):
            self.acked.append(item)

        def close(self):
            pass

    class Context:
        def __init__(self, **kwargs):
            pass

        def warm_up(self):
            pass

    scan_queue = ScanQueue()
    monkeypatch.setattr(task_queue.faulthandler, "register", lambda *args: None)
    monkeypatch.setattr(task_queue.atexit, "register", lambda *args: None)
    monkeypatch.setattr(task_queue, "open_persistent_queue", lambda *args, **kwargs: FakeQueue())
    monkeypatch.setattr(task_queue, "get_doc_type_queue", lambda db: FakeQueue())
    monkeypatch.setattr(task_queue, "get_scan_finding_queue", lambda db: scan_queue)
    monkeypatch.setattr(task_queue, "FindingContext", Context)
    monkeypatch.setattr(task_queue, "save_finding_worker", lambda ctx, item: calls.append(item.title))

    task_queue._task_router("db", "/tmp/ingest", TaskQueue(), FakeQueue(), FakeQueue(), FakeQueue(), "generator")

    assert calls == ["resumed", "Scan finding"]
    assert scan_queue.acked == [finding]


@pytest.mark.parametrize("mode", ["processed", "idle", "busy", "failed"])
def test_scan_finding_maintenance_during_router_iterations(monkeypatch, mode):
    import shyhurricane.persistent_queue as persistent_queue

    clock = [0.0]
    finding = SaveFindingQueueItem("https://example.com/a.js", "# finding", "Scan")
    calls = []

    class TaskQueue:
        def get(self, timeout):
            if calls:
                raise KeyboardInterrupt
            calls.append("task")
            if mode != "processed":
                clock[0] = 601
            if mode == "busy":
                return finding
            raise Empty

    class ScanQueue(FakeQueue):
        def get(self, block):
            if mode == "idle":
                raise task_queue.persistqueue.Empty
            return finding

        def ack(self, item):
            calls.append("ack")

        def ack_failed(self, item):
            calls.append("failed")

        def acked_count(self):
            return 1500

        def clear_acked_data(self, max_delete, keep_latest):
            calls.append((max_delete, keep_latest))

        def shrink_disk_usage(self):
            calls.append("vacuum")

    class Context:
        def __init__(self, **kwargs):
            pass

        def warm_up(self):
            pass

    def save(ctx, item):
        if mode == "failed":
            raise RuntimeError("finding failed")

    monkeypatch.setattr(persistent_queue.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(persistent_queue, "log_heap_stats", lambda: None)
    monkeypatch.setattr(persistent_queue, "log_gpu_memory_summary", lambda: None)
    monkeypatch.setattr(persistent_queue, "_vacuum_persistent_queue", lambda queue, name: queue.shrink_disk_usage())
    monkeypatch.setattr(task_queue, "QueueMaintenance", lambda queue: QueueMaintenance(queue, shrink_count=1))
    monkeypatch.setattr(task_queue.faulthandler, "register", lambda *args: None)
    monkeypatch.setattr(task_queue.atexit, "register", lambda *args: None)
    monkeypatch.setattr(task_queue, "open_persistent_queue", lambda *args, **kwargs: FakeQueue())
    monkeypatch.setattr(task_queue, "get_doc_type_queue", lambda db: FakeQueue())
    monkeypatch.setattr(task_queue, "get_scan_finding_queue", lambda db: ScanQueue())
    monkeypatch.setattr(task_queue, "FindingContext", Context)
    monkeypatch.setattr(task_queue, "save_finding_worker", save)

    task_queue._task_router("db", "/tmp/ingest", TaskQueue(), FakeQueue(), FakeQueue(), FakeQueue(), "generator")

    assert (1500, 200) in calls
    assert calls.count("vacuum") == 1
    if mode == "processed":
        assert calls.index("ack") < calls.index("vacuum")
    if mode == "failed":
        assert "failed" in calls
        assert "ack" not in calls


def _run_router_with_real_scan_queue(monkeypatch, tmp_path, item):
    """Run the real finding worker against a real scan-finding queue.

    FindingContext is replaced with in-memory stores/embedders/splitters so no
    Qdrant is needed; ``save_finding_worker`` and ``retry_finding`` stay real,
    so the router's ack/ack_failed decision is exercised end to end.
    """
    from dataclasses import replace as dataclass_replace

    import shyhurricane.task_queue.finding_worker as finding_worker
    from shyhurricane.persistent_queue import open_persistent_queue
    from shyhurricane.queue_failures import inspect_failures

    monkeypatch.setattr(finding_worker, "submit_document", Mock())

    class Store:
        def __init__(self):
            self.written = []
            self.documents = {}

        def filter_documents(self, filters):
            return [doc for doc in self.documents.values()
                    if doc.meta.get("finding_fingerprint") == filters["value"]]

        def write_documents(self, documents, policy):
            self.written.append((documents, policy))
            self.documents.update({doc.id: doc for doc in documents})

    class DocTypeQueue:
        def __init__(self):
            self.items = []

        def put(self, item):
            self.items.append(item)

    class Embedder:
        def run(self, documents):
            return {"documents": [dataclass_replace(doc, embedding=[1.0, 2.0]) for doc in documents]}

    class Splitter:
        def run(self, documents):
            return {"documents": documents}

    class TitleGenerator:
        def run(self, documents):
            return {"documents": documents}

    store = Store()
    shared_doc_type_queue = DocTypeQueue()

    class FakeFindingContext:
        def __init__(self, db, generator_config, embedder_cache, doc_type_queue, log_timestamp=None):
            self.db = db
            self.stores = {"finding": store}
            self.embedders = {"finding": Embedder()}
            self.splitters = {"finding": Splitter()}
            # The router supplies its own (faked) doc_type_queue; record handoff
            # puts in the shared queue instead so the test can observe them.
            self.doc_type_queue = shared_doc_type_queue
            self.gen_title = TitleGenerator()
            self.finding_log_path = None
            self.lock_path = tmp_path / "save.lock"

        def warm_up(self):
            pass

    scan_queue = open_persistent_queue(str(tmp_path / "queues" / "scan_finding_queue"), auto_resume=False)
    scan_queue.put(item)
    try:
        class TaskQueue:
            def __init__(self):
                self.count = 0

            def get(self, timeout):
                self.count += 1
                if self.count == 1:
                    raise Empty
                raise KeyboardInterrupt

        monkeypatch.setattr(task_queue.faulthandler, "register", lambda *args: None)
        monkeypatch.setattr(task_queue.atexit, "register", lambda *args: None)
        monkeypatch.setattr(task_queue, "open_persistent_queue", lambda *args, **kwargs: FakeQueue())
        monkeypatch.setattr(task_queue, "get_doc_type_queue", lambda db: FakeQueue())
        monkeypatch.setattr(task_queue, "get_scan_finding_queue", lambda db: scan_queue)
        monkeypatch.setattr(task_queue, "FindingContext", FakeFindingContext)

        task_queue._task_router("db", "/tmp/ingest", TaskQueue(), FakeQueue(), FakeQueue(), FakeQueue(),
                                "generator")
        return store, shared_doc_type_queue, inspect_failures(tmp_path)
    finally:
        scan_queue.close()


def test_router_ack_failed_for_invalid_target_finding(monkeypatch, tmp_path):
    item = SaveFindingQueueItem("not a target", "# markdown", "Title")

    store, doc_type_queue, failures = _run_router_with_real_scan_queue(monkeypatch, tmp_path, item)

    assert store.written == []
    assert doc_type_queue.items == []
    assert len(failures) == 1
    assert failures[0]["queue"] == "scan_findings"
    assert failures[0]["status"] == 9
    assert failures[0]["error_type"] == "ValueError"
    assert failures[0]["attempts"] == 1


def test_router_acks_valid_finding(monkeypatch, tmp_path):
    item = SaveFindingQueueItem("https://example.com/path", "# markdown", "Title")

    store, doc_type_queue, failures = _run_router_with_real_scan_queue(monkeypatch, tmp_path, item)

    assert len(store.written) == 2  # Initial save and completed handoff marker.
    assert len(doc_type_queue.items) == 1
    assert failures == []
