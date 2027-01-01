import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from shyhurricane.mcp_server.progress import progress_scope, report_progress


@pytest.mark.asyncio
async def test_nested_operations_share_counter_and_concurrent_requests_are_isolated():
    @progress_scope()
    async def nested(ctx):
        await report_progress(ctx, "nested")

    @progress_scope(fresh=True)
    async def request(ctx):
        await report_progress(ctx, "start")
        await asyncio.sleep(0)
        await nested(ctx)
        await report_progress(ctx, "end")

    contexts = [SimpleNamespace(report_progress=AsyncMock()) for _ in range(2)]
    await asyncio.gather(*(request(ctx) for ctx in contexts))
    for ctx in contexts:
        assert [(call.args[0], call.kwargs) for call in ctx.report_progress.await_args_list] == [
            (1, {"message": "start"}),
            (2, {"message": "nested"}),
            (3, {"message": "end"}),
        ]
        await request(ctx)
        assert ctx.report_progress.await_args_list[3].args == (1,)


@pytest.mark.asyncio
async def test_failed_report_does_not_fail_request(caplog):
    ctx = SimpleNamespace(report_progress=AsyncMock(side_effect=RuntimeError("disconnected")))

    @progress_scope()
    async def request():
        await report_progress(ctx, "update")

    await request()
    assert "Failed to send progress" in caplog.text
    ctx.report_progress.side_effect = None
    await request()
    assert [call.args[0] for call in ctx.report_progress.await_args_list] == [1, 1]


@pytest.mark.asyncio
async def test_cancelled_report_propagates_and_discards_counter():
    ctx = SimpleNamespace(report_progress=AsyncMock(side_effect=asyncio.CancelledError))

    @progress_scope()
    async def request():
        await report_progress(ctx, "update")

    with pytest.raises(asyncio.CancelledError):
        await request()
    ctx.report_progress.side_effect = None
    await request()
    assert [call.args[0] for call in ctx.report_progress.await_args_list] == [1, 1]


@pytest.mark.asyncio
async def test_report_success_sends_progress_unchanged(monkeypatch):
    from shyhurricane.mcp_server import progress

    clock = SimpleNamespace(now=5.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    reporter = progress.ProgressReporter()
    ctx = SimpleNamespace(report_progress=AsyncMock())

    await reporter.report(ctx, "Found result")

    ctx.report_progress.assert_awaited_once_with(1, message="Found result")
    assert reporter.count == 1
    assert reporter.last_progress == 5.0


@pytest.mark.asyncio
async def test_report_tolerates_send_failure_and_logs(monkeypatch, caplog):
    from shyhurricane.mcp_server import progress

    clock = SimpleNamespace(now=10.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    reporter = progress.ProgressReporter()
    ctx = SimpleNamespace(report_progress=AsyncMock(side_effect=RuntimeError("disconnected")))

    await reporter.report(ctx, "update")

    assert "Failed to send progress" in caplog.text
    assert reporter.count == 1
    assert reporter.last_progress == 10.0
    clock.now = 20.0
    ctx.report_progress.side_effect = None
    await reporter.report(ctx, "recovered")
    assert [(call.args[0], call.kwargs["message"]) for call in ctx.report_progress.await_args_list] == [
        (1, "update"), (2, "recovered")
    ]
    assert reporter.last_progress == 20.0


@pytest.mark.asyncio
async def test_report_propagates_cancellation(monkeypatch):
    from shyhurricane.mcp_server import progress

    clock = SimpleNamespace(now=7.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    reporter = progress.ProgressReporter()
    ctx = SimpleNamespace(report_progress=AsyncMock(side_effect=asyncio.CancelledError))

    with pytest.raises(asyncio.CancelledError):
        await reporter.report(ctx, "update")

    assert reporter.count == 1
    assert reporter.last_progress == 7.0


@pytest.mark.asyncio
async def test_unscoped_helper_and_nested_fresh_request():
    ctx = SimpleNamespace(report_progress=AsyncMock())

    @progress_scope(fresh=True)
    async def inner():
        await report_progress(ctx, "inner")

    @progress_scope()
    async def outer():
        await report_progress(ctx, "before")
        await inner()
        await report_progress(ctx, "after")

    await report_progress(ctx, "unscoped")
    await outer()
    assert [call.args[0] for call in ctx.report_progress.await_args_list] == [1, 1, 1, 2]


@pytest.mark.asyncio
async def test_concurrent_notifications_are_sent_in_counter_order():
    messages = []

    async def send(progress, *, message):
        await asyncio.sleep(0)
        messages.append((progress, message))

    ctx = SimpleNamespace(report_progress=send)

    @progress_scope()
    async def request():
        await asyncio.gather(*(report_progress(ctx, str(index)) for index in range(3)))

    await request()
    assert messages == [(1, "0"), (2, "1"), (3, "2")]


@pytest.mark.asyncio
async def test_idle_deadlines_reset_and_recheck_under_lock(monkeypatch):
    from shyhurricane.mcp_server import progress

    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    reporter = progress.ProgressReporter()
    ctx = SimpleNamespace(report_progress=AsyncMock())
    waits = []

    async def sleep(delay):
        waits.append(delay)
        if len(waits) == 1:
            clock.now = 20.0
        elif len(waits) == 2:
            # An informative update wins the race with a waking heartbeat.
            clock.now = 40.0
            await reporter.report(ctx, "Found result")
        elif len(waits) == 3:
            clock.now = 60.0
        else:
            raise asyncio.CancelledError

    monkeypatch.setattr(progress, "asyncio", SimpleNamespace(sleep=sleep))
    with pytest.raises(asyncio.CancelledError):
        await reporter.heartbeat(ctx, "Still running")
    assert waits == [20.0, 20.0, 20.0, 20.0]
    assert [(call.args[0], call.kwargs["message"]) for call in ctx.report_progress.await_args_list] == [
        (1, "Still running"), (2, "Found result"), (3, "Still running")
    ]


@pytest.mark.asyncio
async def test_failed_heartbeat_backs_off_without_holding_lock(monkeypatch, caplog):
    from shyhurricane.mcp_server import progress

    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
    reporter = progress.ProgressReporter()
    ctx = SimpleNamespace(report_progress=AsyncMock(side_effect=RuntimeError("disconnected")))
    waits = []

    async def sleep(delay):
        waits.append(delay)
        assert not reporter.lock.locked()
        if len(waits) == 1:
            clock.now = 20.0
        else:
            assert reporter.last_progress == 0.0
            raise asyncio.CancelledError

    monkeypatch.setattr(progress, "asyncio", SimpleNamespace(sleep=sleep))
    with pytest.raises(asyncio.CancelledError):
        await reporter.heartbeat(ctx, "Still running")
    assert waits == [20.0, 20.0]
    assert "Failed to send idle progress" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["success", "error", "cancel", "timeout"])
@pytest.mark.parametrize("tool", ["port_scan", "query_findings"])
async def test_idle_task_is_cleaned_up(monkeypatch, outcome, tool):
    from shyhurricane.mcp_server import progress

    entered = asyncio.Event()
    stopped = asyncio.Event()

    async def heartbeat(self, ctx, message):
        entered.set()
        try:
            await asyncio.Future()
        finally:
            stopped.set()

    monkeypatch.setattr(progress.ProgressReporter, "heartbeat", heartbeat)

    @progress_scope(fresh=True)
    async def request():
        async with progress.idle_progress(SimpleNamespace(), tool):
            await entered.wait()
            if outcome == "error":
                raise ValueError("tool failure")
            if outcome == "cancel":
                raise asyncio.CancelledError
            if outcome == "timeout":
                async with asyncio.timeout(0):
                    await asyncio.sleep(0)
            return "result"

    if outcome == "success":
        assert await request() == "result"
    else:
        failure = {"error": ValueError, "cancel": asyncio.CancelledError, "timeout": TimeoutError}[outcome]
        with pytest.raises(failure):
            await request()
    assert stopped.is_set()


@pytest.mark.asyncio
async def test_excluded_and_unscoped_calls_have_no_timer(monkeypatch):
    from shyhurricane.mcp_server import progress

    heartbeat = AsyncMock()
    monkeypatch.setattr(progress.ProgressReporter, "heartbeat", heartbeat)
    async with progress.idle_progress(SimpleNamespace(), "port_scan"):
        pass

    @progress_scope(fresh=True)
    async def request():
        async with progress.idle_progress(SimpleNamespace(), "find_wordlists"):
            await asyncio.sleep(0)

    await request()
    heartbeat.assert_not_awaited()


@pytest.mark.asyncio
async def test_quick_eligible_call_has_no_synthetic_update():
    from shyhurricane.mcp_server.progress import idle_progress

    ctx = SimpleNamespace(report_progress=AsyncMock())

    @progress_scope(fresh=True)
    async def request():
        async with idle_progress(ctx, "index_http_url"):
            await asyncio.sleep(0)
            return "done"

    assert await request() == "done"
    ctx.report_progress.assert_not_awaited()


@pytest.mark.asyncio
async def test_concurrent_idle_requests_share_nested_counters_only(monkeypatch):
    from shyhurricane.mcp_server import progress

    monkeypatch.setattr(progress, "PROGRESS_INTERVAL_SECONDS", 0.01)

    @progress_scope()
    async def nested(ctx):
        await report_progress(ctx, "nested")

    @progress_scope(fresh=True)
    async def request():
        received = asyncio.Event()
        updates = []

        async def send(value, *, message):
            updates.append((value, message))
            if message.endswith("is still running"):
                received.set()

        ctx = SimpleNamespace(report_progress=send)
        async with progress.idle_progress(ctx, "port_scan"):
            await nested(ctx)
            await asyncio.wait_for(received.wait(), timeout=2)
        return updates

    results = await asyncio.gather(request(), request())
    assert results == [[(1, "nested"), (2, "port_scan is still running")]] * 2


@pytest.mark.parametrize("tool", [
    "find_application_endpoints", "find_application_elements", "find_application_relationships",
    "trace_application_data_flow", "find_user_journey_paths", "continue_application_graph_query",
    "fetch_application_graph_evidence", "expand_application_graph_analysis",
])
async def test_graph_tools_keep_five_second_heartbeat(monkeypatch, tool):
    from shyhurricane.mcp_server import progress

    entered = asyncio.Event()
    stopped = asyncio.Event()

    async def heartbeat(self, ctx, message):
        assert self.interval == 5.0
        assert message == f"{tool} is still running"
        entered.set()
        try:
            await asyncio.Future()
        finally:
            stopped.set()

    monkeypatch.setattr(progress.ProgressReporter, "heartbeat", heartbeat)

    @progress_scope(fresh=True)
    async def run():
        async with progress.idle_progress(SimpleNamespace(), tool):
            await entered.wait()

    await run()
    assert stopped.is_set()
