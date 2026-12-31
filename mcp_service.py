#!/usr/bin/env python3
import argparse
import asyncio
import contextlib
import logging
import os
import signal
import sys

import torch
import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.cors import CORSMiddleware
from uvicorn import Config, Server

import shyhurricane.mcp_server.prompts  # noqa: F401
import shyhurricane.mcp_server.tools.application_graph  # noqa: F401
import shyhurricane.mcp_server.tools.deobfuscate_javascript  # noqa: F401
import shyhurricane.mcp_server.tools.directory_buster  # noqa: F401
import shyhurricane.mcp_server.tools.fetch_web_resource_content  # noqa: F401
import shyhurricane.mcp_server.tools.find_indexed_metadata  # noqa: F401
import shyhurricane.mcp_server.tools.find_web_resources  # noqa: F401
import shyhurricane.mcp_server.tools.find_wordlists  # noqa: F401
import shyhurricane.mcp_server.tools.findings  # noqa: F401
import shyhurricane.mcp_server.tools.get_result_page  # noqa: F401
import shyhurricane.mcp_server.tools.indexers  # noqa: F401
import shyhurricane.mcp_server.tools.investigation  # noqa: F401
import shyhurricane.mcp_server.tools.port_scan  # noqa: F401
import shyhurricane.mcp_server.tools.register_hostname_address  # noqa: F401
import shyhurricane.mcp_server.tools.register_http_headers  # noqa: F401
import shyhurricane.mcp_server.tools.status  # noqa: F401
from shyhurricane.config import configure
from shyhurricane.data_paths import add_data_dir_argument, configure_data_dir
from shyhurricane.disk_space import DISK_DEFAULTS, add_disk_arguments
from shyhurricane.generator_config import GeneratorConfig, add_generator_args
from shyhurricane.indexing_wait import indexing_timeout
from shyhurricane.logging_config import (
    DEFAULT_LOG_BACKUP_COUNT,
    DEFAULT_LOG_MAX_BYTES,
    configure_file_logging,
    file_logging_enabled,
    log_backup_count,
    log_max_bytes,
    set_console_logging_enabled,
)
from shyhurricane.mcp_server import get_server_context, mcp_instance
from shyhurricane.mcp_server.generator_config import set_generator_config
from shyhurricane.monitor import run_monitor
from shyhurricane.proxy_server.proxy_server import run_proxy_server
from shyhurricane.server_config import ServerConfig, set_server_config
from shyhurricane.utils import get_state_path

logger = logging.getLogger(__name__)

configure()


def configure_tty_logging() -> None:
    if file_logging_enabled():
        set_console_logging_enabled(False)
        return
    logging.disable(logging.CRITICAL)
    for logger_name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        logger = logging.getLogger(logger_name)
        logger.handlers.clear()
        logger.propagate = False


def configure_shutdown_logging() -> None:
    """Make shutdown progress visible once the dashboard releases the terminal."""
    if file_logging_enabled():
        set_console_logging_enabled(True)
        return
    logging.disable(logging.NOTSET)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"", "false", "0", "no", "off", "disabled"})


def _str_to_bool(bool_as_str: str | None) -> bool:
    if bool_as_str is None:
        return False
    normalized = bool_as_str.strip().lower()
    if normalized in _FALSE_VALUES:
        return False
    # Fail closed: only explicit true-like values enable the option, so
    # values such as "off " or typos disable rather than enable open world.
    return normalized in _TRUE_VALUES


TRANSPORTS = ("streamable-http", "sse", "streamable-http-modern")


def build_mcp_app(transport: str, host: str):
    """Build the selected HTTP preset while retaining custom application routes."""
    if transport not in TRANSPORTS:
        raise ValueError(f"Unknown transport: {transport}")
    # Intentional (shyhurricane-hi9): shyhurricane is a local security-assessment
    # tool, never a public production service. MCP clients connect from the same
    # machine, so DNS-rebinding protection is disabled to keep browser-based and
    # local clients working. Do not enable it without re-examining client support.
    options = {
        "host": host,
        "transport_security": TransportSecuritySettings(enable_dns_rebinding_protection=False),
    }
    if transport == "sse":
        return mcp_instance.sse_app(**options)
    return mcp_instance.streamable_http_app(
        stateless_http=transport == "streamable-http-modern", **options,
    )


async def main():
    is_tty = sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()
    if is_tty:
        os.environ["SHYHURRICANE_MONITOR"] = "1"
    open_world_default = os.environ.get("OPEN_WORLD", "True")

    if torch.accelerator.device_count() == 0:
        low_power_default = os.environ.get("LOW_POWER", "True")
    else:
        low_power_default = os.environ.get("LOW_POWER", "False")

    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--transport",
        choices=TRANSPORTS,
        default=os.environ.get("MCP_TRANSPORT", "streamable-http"),
        help="Transport: streamable-http (default), sse, or streamable-http-modern (stateless)"
    )
    ap.add_argument("--log-file", default=os.environ.get("LOG_FILE"),
                    help="Append Python logs here (or set LOG_FILE; default: <data-dir>/logs/shyhurricane.log)")
    ap.add_argument("--debug", action="store_true", help="Include DEBUG diagnostics in the log file")
    add_data_dir_argument(ap)
    ap.add_argument("--log-max-bytes", type=log_max_bytes,
                    default=os.environ.get("LOG_MAX_BYTES", str(DEFAULT_LOG_MAX_BYTES)),
                    help="Rotate logs at this many bytes; 0 disables rotation (default: 10485760)")
    ap.add_argument("--log-backup-count", type=log_backup_count,
                    default=os.environ.get("LOG_BACKUP_COUNT", str(DEFAULT_LOG_BACKUP_COUNT)),
                    help="Number of rotated logs to retain, at least 1 (default: 5)")
    add_disk_arguments(ap)
    ap.add_argument("--host", default="127.0.0.1", help="Host to listen on")
    ap.add_argument("--port", type=int, default=8000, help="Port to listen on for MCP")
    ap.add_argument("--proxy-port", type=int, default=8010, help="Port to listen on for HTTP/HTTPS proxy")
    ap.add_argument("--task-pool-size", type=int, default=3, help="The number of processes in the task pool")
    ap.add_argument("--index-pool-size", type=int, default=1, help="The number of processes in the indexing pool")
    ap.add_argument("--open-world", type=str, default=open_world_default,
                    help="If true, the server is allowed to reach out to hosts. If false, only tools using indexed content are advertised.")
    ap.add_argument("--low-power", type=str, default=low_power_default,
                    help="If true, disables compute intensive features and those requiring GPU.")
    ap.add_argument(
        "--indexing-wait-timeout-seconds", type=indexing_timeout,
        default=os.environ.get("INDEXING_WAIT_TIMEOUT_SECONDS", "60"),
        help="Maximum wait for query-relevant indexing; zero disables waiting (default: 60 seconds)",
    )
    add_generator_args(ap)

    args = ap.parse_args()
    if args.transport not in TRANSPORTS:
        ap.error(f"Invalid MCP_TRANSPORT: {args.transport}")
    try:
        args.data_dir = str(configure_data_dir(args.data_dir))
    except (OSError, ValueError) as error:
        ap.error(f"Cannot use data directory: {error}")
    if not args.log_file:
        args.log_file = os.path.join(args.data_dir, "logs", "shyhurricane.log")
    try:
        configure_file_logging(args.log_file, console_enabled=not is_tty,
                               max_bytes=args.log_max_bytes, backup_count=args.log_backup_count, debug=args.debug)
    except (OSError, RuntimeError) as error:
        ap.error(f"Cannot open log file {args.log_file!r}: {error}")
    if is_tty:
        configure_tty_logging()
    if torch.accelerator.device_count() == 0:
        logger.info("low_power: CPU is the default pytorch device, defaulting to low power mode")
    set_generator_config(GeneratorConfig.from_args(args).apply_summarizing_default().check())
    try:
        set_server_config(ServerConfig(
            data_dir=args.data_dir,
            task_pool_size=args.task_pool_size,
            ingest_pool_size=args.index_pool_size,
            open_world=_str_to_bool(args.open_world),
            low_power=_str_to_bool(args.low_power),
            indexing_wait_timeout_seconds=args.indexing_wait_timeout_seconds,
            **{name: getattr(args, name) for name in DISK_DEFAULTS},
        ))
    except ValueError as error:
        ap.error(str(error))
    from shyhurricane.native_databases import native_databases

    with native_databases(args.data_dir):
        await serve(args, is_tty, logger)


async def serve(args, is_tty, logger):
    server_context = await get_server_context()

    uv_server = None
    uv_task = None
    proxy_server = None
    proxy_task = None
    monitor_task = None
    stop_task = None
    try:
        #
        # MCP Server
        #
        mcp_instance.open_world = _str_to_bool(args.open_world)

        mcp_app = build_mcp_app(args.transport, args.host)

        # Intentional (shyhurricane-hi9): wildcard CORS for the same reason as
        # above - this is a local assessment tool, not a public service.
        mcp_app = CORSMiddleware(
            mcp_app,
            allow_origins=["*"],
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["*"],
            expose_headers=["Mcp-Session-Id"],
        )

        uv_cfg = Config(
            app=mcp_app,
            host=args.host,
            port=args.port,
            loop="asyncio",
            lifespan="on",
            log_level=("debug" if args.debug else "info") if file_logging_enabled() else "critical" if is_tty else "info",
            access_log=not is_tty or file_logging_enabled(),
            log_config=None if is_tty or file_logging_enabled() else uvicorn.config.LOGGING_CONFIG,
            timeout_graceful_shutdown=300,
        )
        uv_server = Server(uv_cfg)
        uv_task = asyncio.create_task(uv_server.serve())

        #
        # Proxy Server
        #
        proxy_server = await run_proxy_server(
            server_context.db, args.host, args.proxy_port,
            get_state_path(server_context.db, "certs"),
            server_context,
        )
        proxy_task = asyncio.create_task(proxy_server.serve_forever())

        monitor_task = None
        if is_tty:
            monitor_task = asyncio.create_task(run_monitor(server_context, args.host, args.port, mcp_instance))

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                # Windows: no add_signal_handler for SIGTERM; fall back to Ctrl+C only
                pass
        if monitor_task is None:
            await stop.wait()
        else:
            stop_task = asyncio.create_task(stop.wait())
            done, pending = await asyncio.wait(
                [stop_task, monitor_task], return_when=asyncio.FIRST_COMPLETED
            )
            for task in done:
                task.result()
            for task in pending:
                task.cancel()
            for task in pending:
                with contextlib.suppress(asyncio.CancelledError):
                    await task
    finally:
        if uv_server is not None:
            uv_server.should_exit = True
        for task in (stop_task, monitor_task, proxy_task):
            if task is not None:
                task.cancel()
        if monitor_task is not None:
            await asyncio.gather(monitor_task, return_exceptions=True)
        if is_tty:
            configure_shutdown_logging()
        logger.info("Shutting down: waiting up to 5 minutes (300 seconds) for current operations to finish.")
        if proxy_server is not None:
            try:
                proxy_server.close()
            except Exception:
                logger.exception("Failed to close proxy listener")
        try:
            await asyncio.to_thread(server_context.close)
        finally:
            for task in (stop_task, monitor_task, proxy_task, uv_task):
                if task is not None:
                    with contextlib.suppress(asyncio.CancelledError):
                        # Retrieve failures without interrupting the remaining cleanup.
                        await asyncio.gather(task, return_exceptions=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(130)
