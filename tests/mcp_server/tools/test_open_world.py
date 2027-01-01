import queue
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from mcp.server.mcpserver.exceptions import ToolError

import shyhurricane.mcp_server.tools.directory_buster as directory
import shyhurricane.mcp_server.tools.find_web_resources as resources
import shyhurricane.mcp_server.tools.port_scan as port_scan
from shyhurricane.mcp_server.tools.open_world import require_open_world


async def noop(*args, **kwargs):
    return None


class Queue:
    def __init__(self):
        self.put_items = []

    def put(self, item, block=True):
        self.put_items.append(item)

    def get(self, timeout):
        raise queue.Empty


class LifespanContext:
    app_context_id = "ctx-1"
    http_headers = {}
    cached_get_additional_hosts = {}


class RequestContext:
    lifespan_context = LifespanContext()


class Ctx:
    request_context = RequestContext()

    async def report_progress(self, progress, total=None, message=None):
        pass


def closed_server_context():
    return SimpleNamespace(
        open_world=False,
        task_queue=Queue(),
        spider_result_queue=Queue(),
        dir_busting_result_queue=Queue(),
        port_scan_result_queue=Queue(),
        stores={"nmap": object(), "portscan": object()},
    )


def open_server_context():
    return SimpleNamespace(
        open_world=True,
        task_queue=Queue(),
        spider_result_queue=Queue(),
        dir_busting_result_queue=Queue(),
        port_scan_result_queue=Queue(),
        stores={"nmap": object(), "portscan": object()},
        mcp_session_volume="volume",
    )


def patch_server_context(monkeypatch, module, server_ctx):
    async def get_fake_server_context():
        return server_ctx

    monkeypatch.setattr(module, "get_server_context", get_fake_server_context)
    monkeypatch.setattr(module, "log_tool_history", noop)


# Shared helper


def test_require_open_world_allows_open_world():
    assert require_open_world(SimpleNamespace(open_world=True)) is None


def test_require_open_world_raises_tool_error_when_closed():
    with pytest.raises(ToolError, match="Open-world access has been disabled"):
        require_open_world(SimpleNamespace(open_world=False))


# spider_website


@pytest.mark.asyncio
async def test_spider_website_rejects_closed_world_without_queueing(monkeypatch):
    server = closed_server_context()
    patch_server_context(monkeypatch, resources, server)
    monkeypatch.setattr(resources, "get_additional_http_headers", lambda ctx, headers=None: headers or {})
    monkeypatch.setattr(resources, "get_rate_limit_requests_per_second", lambda url, override=None: None)
    monkeypatch.setattr(resources, "is_spider_time_recent", AsyncMock(side_effect=AssertionError("must not run")))

    with pytest.raises(ToolError, match="Open-world access has been disabled"):
        await resources.spider_website(Ctx(), "https://example.com/", timeout_seconds=30)

    assert server.task_queue.put_items == []


@pytest.mark.asyncio
async def test_spider_website_proceeds_when_open_world(monkeypatch):
    server = open_server_context()
    patch_server_context(monkeypatch, resources, server)
    monkeypatch.setattr(resources, "get_additional_http_headers", lambda ctx, headers=None: headers or {})
    monkeypatch.setattr(resources, "get_rate_limit_requests_per_second", lambda url, override=None: None)
    monkeypatch.setattr(resources, "is_spider_time_recent", AsyncMock(return_value=False))
    monkeypatch.setattr(resources, "get_additional_hosts", lambda ctx, additional=None: additional or {})

    result = await resources.spider_website(Ctx(), "https://example.com/", timeout_seconds=30)

    assert len(server.task_queue.put_items) == 1
    assert server.task_queue.put_items[0].uri == "https://example.com/"
    assert result.scan_complete is False


# directory_buster


@pytest.mark.asyncio
async def test_directory_buster_rejects_closed_world_without_queueing(monkeypatch):
    server = closed_server_context()
    patch_server_context(monkeypatch, directory, server)
    monkeypatch.setattr(directory, "get_additional_http_headers", lambda ctx, headers=None: headers or {})
    monkeypatch.setattr(directory, "get_rate_limit_requests_per_second", lambda url, override=None: None)

    with pytest.raises(ToolError, match="Open-world access has been disabled"):
        await directory.directory_buster(Ctx(), "https://example.com/", timeout_seconds=30)

    assert server.task_queue.put_items == []


@pytest.mark.asyncio
async def test_directory_buster_proceeds_when_open_world(monkeypatch):
    server = open_server_context()
    patch_server_context(monkeypatch, directory, server)
    monkeypatch.setattr(directory, "get_additional_http_headers", lambda ctx, headers=None: headers or {})
    monkeypatch.setattr(directory, "get_rate_limit_requests_per_second", lambda url, override=None: None)
    monkeypatch.setattr(directory, "get_additional_hosts", lambda ctx, additional=None: additional or {})
    monkeypatch.setattr(directory, "ensure_work_path", AsyncMock(return_value="/work"))

    result = await directory.directory_buster(Ctx(), "https://example.com/", timeout_seconds=30)

    assert len(server.task_queue.put_items) == 1
    assert server.task_queue.put_items[0].uri == "https://example.com/"
    assert result.scan_complete is False


# port_scan


@pytest.mark.asyncio
async def test_port_scan_rejects_closed_world_without_queueing(monkeypatch):
    server = closed_server_context()
    patch_server_context(monkeypatch, port_scan, server)

    with pytest.raises(ToolError, match="Open-world access has been disabled"):
        await port_scan.port_scan(Ctx(), hostnames="example.com", ports=[80], timeout_seconds=30)

    assert server.task_queue.put_items == []


@pytest.mark.asyncio
async def test_port_scan_proceeds_when_open_world(monkeypatch):
    server = open_server_context()
    patch_server_context(monkeypatch, port_scan, server)
    monkeypatch.setattr(port_scan, "get_additional_hosts", lambda ctx, additional=None: additional or {})
    monkeypatch.setattr(port_scan, "get_stored_port_scan_results", lambda *args, **kwargs: None)
    monkeypatch.setattr(port_scan, "save_text", AsyncMock(return_value=("<nmaprun/>", "token")))

    result = await port_scan.port_scan(Ctx(), hostnames="example.com", ports=[80], timeout_seconds=30)

    assert len(server.task_queue.put_items) == 1
    assert server.task_queue.put_items[0].targets == ["example.com"]
    assert result.scan_complete is False
