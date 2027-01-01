import queue
import time

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import shyhurricane.mcp_server.tools.port_scan as port_scan
from shyhurricane.utils import PortScanResults


async def noop(*args, **kwargs):
    return None


class LifespanContext:
    app_context_id = "ctx-1"


class RequestContext:
    lifespan_context = LifespanContext()


class Ctx:
    request_context = RequestContext()


class TaskQueue:
    def __init__(self):
        self.items = []

    def put(self, item):
        self.items.append(item)


class ResultQueue:
    def __init__(self, items=None):
        self.items = list(items or [])
        self.requeued = []

    def get(self, timeout):
        if not self.items:
            raise queue.Empty
        return self.items.pop(0)

    def put(self, item, block=False):
        self.requeued.append(item)


class ServerContext:
    def __init__(self, results=None):
        self.open_world = True
        self.task_queue = TaskQueue()
        self.port_scan_result_queue = ResultQueue(results)
        self.stores = {"nmap": object(), "portscan": object()}


def scan_result(context_id="ctx-1", targets=None, has_more=False, error=None):
    return PortScanResults(
        context_id=context_id,
        results=[],
        targets=targets or ["example.com"],
        ports=["80"],
        runtime_ts=1.0,
        nmap_xml="<nmaprun/>",
        has_more=has_more,
        error=error,
        timestamp=time.time(),
    )


def patch_context(monkeypatch, server_context):
    async def get_fake_server_context():
        return server_context

    monkeypatch.setattr(port_scan, "get_server_context", get_fake_server_context)
    monkeypatch.setattr(port_scan, "log_tool_history", noop)
    monkeypatch.setattr(port_scan, "get_additional_hosts", lambda ctx, additional=None: additional or {})
    monkeypatch.setattr(port_scan, "get_stored_port_scan_results", lambda *args, **kwargs: None)


@pytest.mark.asyncio
async def test_port_scan_requires_target(monkeypatch):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), hostnames="not a target", timeout_seconds=30)

    assert result.instructions.startswith("No targets")
    assert result.scan_complete is True
    assert ctx.task_queue.items == []


@pytest.mark.asyncio
async def test_port_scan_returns_stored_results(monkeypatch):
    stored = scan_result()
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)
    monkeypatch.setattr(port_scan, "get_stored_port_scan_results", lambda *args, **kwargs: stored)

    result = await port_scan.port_scan(Ctx(), hostnames="example.com", ports="80", retry=True)

    assert result.instructions == port_scan.port_scan_instructions
    assert result.nmap_xml is None
    assert result.nmap_xml_page_token is not None
    assert result.scan_complete
    assert result.scan_complete is True
    assert ctx.task_queue.items == []


@pytest.mark.asyncio
async def test_port_scan_queues_work_and_returns_matching_result(monkeypatch):
    ctx = ServerContext([scan_result(context_id="other"), scan_result()])
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(
        Ctx(),
        hostnames="example.com",
        ports=[80],
        port_range_low=90,
        port_range_high=100,
        additional_hosts={"example.com": "127.0.0.1"},
        timeout_seconds=30,
    )

    queued = ctx.task_queue.items[0]
    assert queued.targets == ["example.com"]
    assert queued.ports == ["80", "90-100"]
    assert ctx.port_scan_result_queue.requeued[0].context_id == "other"
    assert result.instructions == port_scan.port_scan_instructions
    assert result.nmap_xml is None
    assert result.nmap_xml_page_token is not None
    assert result.scan_complete


@pytest.mark.asyncio
async def test_port_scan_reports_failure_without_waiting_for_timeout(monkeypatch):
    ctx = ServerContext([scan_result(error="Port scan for ['example.com'] returned exit code 1")])
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), hostnames="example.com", ports=[80], timeout_seconds=30)

    assert result.instructions == port_scan.port_scan_instructions_failed
    assert result.scan_complete is True
    assert result.results == []
    assert result.error == "Port scan for ['example.com'] returned exit code 1"


@pytest.mark.asyncio
async def test_port_scan_initial_phase_failure_waits_for_final_failure(monkeypatch):
    ctx = ServerContext([
        scan_result(has_more=True, error="initial scan failed"),
        scan_result(error="final scan failed"),
    ])
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), hostnames="example.com", ports=[80], timeout_seconds=30)

    assert result.instructions == port_scan.port_scan_instructions_failed
    assert result.scan_complete is True
    assert result.error == "final scan failed"


@pytest.mark.asyncio
async def test_port_scan_returns_pending_without_results(monkeypatch):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), ip_addresses="127.0.0.1", timeout_seconds=30)

    assert result.instructions == port_scan.port_scan_instructions_no_results
    assert result.scan_complete is False


@pytest.mark.asyncio
async def test_port_scan_discards_expired_and_mismatched_results_then_returns_partial(monkeypatch):
    expired = scan_result(context_id="other")
    expired.timestamp = 0
    wrong_target = scan_result(targets=["other.example.com"])
    partial = scan_result(has_more=True)
    ctx = ServerContext([expired, wrong_target, partial])
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), hostnames="example.com", timeout_seconds=30)

    assert result.instructions == port_scan.port_scan_instructions_pending
    assert result.scan_complete is False
    assert ctx.port_scan_result_queue.requeued == []


@pytest.mark.asyncio
@pytest.mark.parametrize("partial", [True, False])
async def test_port_scan_pages_do_not_repeat_work_and_keep_completion_separate(monkeypatch, partial):
    from shyhurricane.mcp_server.tools.get_result_page import get_result_page
    from shyhurricane.utils import PortScanResult

    available = scan_result(has_more=partial)
    available.results = [PortScanResult(hostname="example.com", ip_address="127.0.0.1", port=port,
                                       state="open", service_name="http", service_notes="")
                         for port in (80, 443, 8080)]
    server_context = ServerContext([available])
    patch_context(monkeypatch, server_context)
    first = await port_scan.port_scan(Ctx(), hostnames="example.com", limit=2, timeout_seconds=30)
    assert [item.port for item in first.results] == [80, 443]
    assert "has_more" not in first.model_dump()
    assert first.scan_complete is not partial
    last = (await get_result_page(None, first.pagination.next_page_token)).result
    assert [item.port for item in last.results] == [8080]
    assert "has_more" not in last.model_dump()
    assert last.scan_complete is not partial
    assert last.pagination.next_page_token is None
    assert (await get_result_page(None, first.nmap_xml_page_token)).result.text == "<nmaprun/>"
    assert len(server_context.task_queue.items) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_ports", [
    0, -1, 99999,
    [0], [-1], [99999], [80, 99999], [65536],
    ["abc"], ["80", "http"], "abc", "80,abc", "80,,443", "1-100", "[0]", "[80, 99999]",
    [80.5], [True], [None],
])
async def test_port_scan_rejects_invalid_ports_without_queueing(monkeypatch, bad_ports):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    with pytest.raises(ToolError, match="port"):
        await port_scan.port_scan(Ctx(), hostnames="example.com", ports=bad_ports, timeout_seconds=30)

    assert ctx.task_queue.items == []


@pytest.mark.asyncio
@pytest.mark.parametrize("ports,expected", [
    ([1, 65535], ["1", "65535"]),
    ("1,65535", ["1", "65535"]),
    ("[1, 65535]", ["1", "65535"]),
    (["80", "443"], ["80", "443"]),
    ("80", ["80"]),
    (80, ["80"]),
])
async def test_port_scan_accepts_boundary_and_string_ports(monkeypatch, ports, expected):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), hostnames="example.com", ports=ports, timeout_seconds=30)

    assert ctx.task_queue.items[0].ports == expected
    assert result.ports == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("low,high,expected", [
    (80, 80, "80-80"),
    (90, 100, "90-100"),
    (1, 65535, "1-65535"),
    (100, None, "100-65535"),
    (None, 50, "1-50"),
])
async def test_port_scan_accepts_valid_ranges(monkeypatch, low, high, expected):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    await port_scan.port_scan(
        Ctx(), hostnames="example.com", port_range_low=low, port_range_high=high, timeout_seconds=30
    )

    assert ctx.task_queue.items[0].ports == [expected]


@pytest.mark.asyncio
@pytest.mark.parametrize("low,high", [(100, 50), (2, 1), (65535, 1)])
async def test_port_scan_rejects_reversed_range_without_queueing(monkeypatch, low, high):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    with pytest.raises(ToolError, match="port_range_low"):
        await port_scan.port_scan(
            Ctx(), hostnames="example.com", port_range_low=low, port_range_high=high, timeout_seconds=30
        )

    assert ctx.task_queue.items == []


@pytest.mark.asyncio
@pytest.mark.parametrize("low,high", [(0, 100), (100, 65536), (99999, None), (None, 0), ("80", 90)])
async def test_port_scan_rejects_out_of_range_range_bounds_without_queueing(monkeypatch, low, high):
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    with pytest.raises(ToolError, match="port_range"):
        await port_scan.port_scan(
            Ctx(), hostnames="example.com", port_range_low=low, port_range_high=high, timeout_seconds=30
        )

    assert ctx.task_queue.items == []


@pytest.mark.asyncio
async def test_port_scan_accepts_hostname_via_ip_addresses(monkeypatch):
    # The worker passes targets straight to nmap and hostnames are valid
    # targets there, so filter_hosts_and_addresses is kept for ip_addresses:
    # a hostname in this parameter is queued as a target, not dropped.
    ctx = ServerContext()
    patch_context(monkeypatch, ctx)

    result = await port_scan.port_scan(Ctx(), ip_addresses="example.com", timeout_seconds=30)

    assert ctx.task_queue.items[0].targets == ["example.com"]
    assert result.ip_addresses == ["example.com"]
