import asyncio
import logging
import queue
import time
from multiprocessing import Queue
from typing import Annotated, List, Optional, Union

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from shyhurricane.mcp_server import (
    AdditionalHostsField,
    get_additional_hosts,
    get_server_context,
    log_tool_history,
    mcp_instance,
)
from shyhurricane.mcp_server.tools.open_world import require_open_world
from shyhurricane.result_pages import Pagination, paged_results, save_text
from shyhurricane.task_queue import PortScanQueueItem
from shyhurricane.task_queue.port_scan_worker import get_stored_port_scan_results
from shyhurricane.utils import (
    PortScanResult,
    PortScanResults,
    coerce_to_dict,
    coerce_to_list,
    filter_hosts_and_addresses,
    filter_ip_networks,
)

logger = logging.getLogger(__name__)

port_scan_instructions = (
    "These are structured port scan results. Read saved records using "
    "get_result_page(pagination.next_page_token). If XML is needed and nmap_xml_page_token is "
    "present, call get_result_page(page_token=nmap_xml_page_token). "
    "Concatenate result.text fragments in page order. "
    "A null next_page_token means there are no additional saved pages. "
    "Saved pages are fixed snapshots and do not refresh discoveries."
)
port_scan_instructions_pending = (
    port_scan_instructions + " The scan is still running (scan_complete=false). "
    "Running the port scan again with the same parameters will return indexed results."
)
port_scan_instructions_no_results = (
    port_scan_instructions + " No results are available yet; the scan is still running "
    "(scan_complete=false). Repeat port_scan with the same parameters to check progress."
)
port_scan_instructions_failed = (
    port_scan_instructions + " The scan finished without results. See the error field for the "
    "failure. Repeat port_scan with the same parameters to start a new scan."
)


class PortScanToolResult(BaseModel):
    pagination: Pagination | None = None
    results: List[PortScanResult] = Field(default_factory=list)
    scan_complete: bool = Field(
        False, description="Whether the scan finished; independent of saved-page navigation"
    )
    error: Optional[str] = Field(None, description="Scan failure description, when the scan finished without results")
    nmap_xml_page_token: str | None = None
    instructions: str = Field(description="The instructions for interpreting the results")
    hostnames: Optional[List[str]] = Field(description="The hostnames that were scanned")
    ip_addresses: Optional[List[str]] = Field(description="The IP addresses that were scanned")
    ip_subnets: Optional[List[str]] = Field(description="The IP subnets that were scanned")
    ports: List[str] = Field(description="The ports that were scanned")
    nmap_xml: Optional[str] = Field(description="The port scan results formatted as nmap XML")


def _coerce_ports(ports) -> List[int]:
    """Normalize ``ports`` to a list of individual ports in 1-65535.

    Accepts the forms ``coerce_to_list`` historically accepted: lists,
    comma-separated strings, JSON array strings, and single values.
    String entries are parsed as integers; range syntax (``"80-90"``)
    belongs in ``port_range_low``/``port_range_high``, not here.
    """
    # A numeric zero is falsy and would otherwise be coerced to no ports.
    if isinstance(ports, (int, float)) and not isinstance(ports, bool) and ports == 0:
        raise ToolError("Invalid port 0: ports must be between 1 and 65535")
    try:
        coerced = coerce_to_list(ports, int)
    except (TypeError, ValueError) as error:
        raise ToolError(f"Invalid ports {ports!r}: ports must be integers between 1 and 65535") from error
    validated = []
    for entry in coerced:
        if isinstance(entry, bool) or not isinstance(entry, (int, str)):
            raise ToolError(f"Invalid port {entry!r}: ports must be integers between 1 and 65535")
        try:
            port = int(entry)
        except ValueError as error:
            raise ToolError(f"Invalid port {entry!r}: ports must be integers between 1 and 65535") from error
        if not 1 <= port <= 65535:
            raise ToolError(f"Invalid port {port}: ports must be between 1 and 65535")
        validated.append(port)
    return validated


def _validate_port_range_bound(name: str, value) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ToolError(f"{name} must be an integer between 1 and 65535")


@mcp_instance.tool(
    annotations=ToolAnnotations(
        title="Perform port scanning and service identification on target(s)",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True),
)
@paged_results("results")
async def port_scan(
        ctx: Context,
        hostnames: Optional[Union[List[str], str]] = None,
        ip_addresses: Optional[Union[List[str], str]] = None,
        ip_subnets: Optional[Union[List[str], str]] = None,
        ports: Annotated[
            Optional[Union[List[int], str]],
            Field(None, description="List of individual ports to scan, leave empty for all ports")
        ] = None,
        port_range_low: Annotated[
            Optional[int],
            Field(None, description="The low end of the optional port range", ge=1, le=65535)
        ] = None,
        port_range_high: Annotated[
            Optional[int],
            Field(None, description="The high end of the optional port range", ge=1, le=65535)
        ] = None,
        additional_hosts: AdditionalHostsField = None,
        timeout_seconds: Annotated[
            Optional[int],
            Field(120,
                  description="How long to wait, in seconds, for responses before returning. The port scan will continue after returning.",
                  ge=30, le=600,
                  )
        ] = None,
        retry: Annotated[
            bool,
            Field(False,
                  description="Deprecated and ignored; leave false. Repeating the same parameters retrieves "
                              "cached or pending results and does not request a forced rescan."
                  )
        ] = False,
        limit: Annotated[int, Field(100, ge=1, le=1000, description="Service records per page")] = 100,
) -> PortScanToolResult:
    """Scan target ports and identify running services.

    Performs a port scan and service identification on the target(s), similar to the functions of nmap.
    The results are indexed. Returns paginated service records and a token for complete XML as text fragments.

    Invoke this tool when the user needs to identify which services are running on the targets in-scope.
    Use this tool instead of nmap or rustscan unless the user wants to run specific nmap NSE scripts.

    One of hostnames, ip_addresses, or ip_subnets must be specified. The hostnames parameter is a list of hostnames and
    may require entries in additional_hosts if the IP address is known for a hostname. The ip_addresses parameters is
    a list of IPv4 or IPv6 addresses. The ip_subnets parameter is a list of IPv4 or IPv6 subnets in CIDR notation, such
    as "192.168.1.0/24".

    For additional in-scope hostnames, supply additional_hosts on calls that need them.
    Legacy clients may instead use register_hostname_address for their current session.
    retry is deprecated and ignored; this tool does not offer forced rescans.
    Use get_result_page(pagination.next_page_token) for saved records.
    A null next_page_token means there are no additional saved pages.
    scan_complete describes completion independently of pagination. If XML is needed, pass nmap_xml_page_token to get_result_page and concatenate
    result.text fragments in page order.

    The port scan may take a long time, and this tool may return before the scan is finished.
    If a timeout occurs, call this tool again with the same parameters, and it will return indexed results.
    """

    # Coerce types
    hostnames = coerce_to_list(hostnames)
    ip_addresses = coerce_to_list(ip_addresses)
    ip_subnets = coerce_to_list(ip_subnets)
    ports = _coerce_ports(ports)
    if port_range_low is not None:
        _validate_port_range_bound("port_range_low", port_range_low)
    if port_range_high is not None:
        _validate_port_range_bound("port_range_high", port_range_high)
    if port_range_low is not None and port_range_high is not None and port_range_low > port_range_high:
        raise ToolError(
            f"port_range_low ({port_range_low}) must not be greater than port_range_high ({port_range_high})"
        )
    additional_hosts = coerce_to_dict(additional_hosts)

    # LLMs set retry without considering the stated reason for retry
    retry = False

    await log_tool_history(ctx, "port_scan", hostnames=hostnames, ip_addresses=ip_addresses, ip_subnets=ip_subnets,
                           ports=ports, port_range_low=port_range_low, port_range_high=port_range_high,
                           additional_hosts=additional_hosts, timeout_seconds=timeout_seconds, retry=retry)

    server_ctx = await get_server_context()
    require_open_world(server_ctx)
    context_id = ctx.request_context.lifespan_context.app_context_id

    port_scan_queue: Queue = server_ctx.task_queue
    port_scan_result_queue: Queue = server_ctx.port_scan_result_queue

    hostnames = filter_hosts_and_addresses(hostnames)
    ip_addresses = filter_hosts_and_addresses(ip_addresses)
    ip_subnets = filter_ip_networks(ip_subnets)

    ports_list = list(map(str, ports))
    if port_range_low is not None or port_range_high is not None:
        low_port = 1 if port_range_low is None else port_range_low
        high_port = 65535 if port_range_high is None else port_range_high
        ports_list.append(f"{low_port}-{high_port}")
    port_scan_queue_item = PortScanQueueItem(
        context_id=context_id,
        targets=(hostnames or []) + (ip_addresses or []) + (ip_subnets or []),
        ports=ports_list,
        additional_hosts=get_additional_hosts(ctx, additional_hosts),
        retry=retry,
    )

    if not port_scan_queue_item.targets:
        return PortScanToolResult(
            instructions="No targets were specified. Specify a target in hostnames, ip_addresses, or ip_subnets.",
            hostnames=hostnames,
            ip_addresses=ip_addresses,
            ip_subnets=ip_subnets,
            ports=ports_list,
            nmap_xml=None,

            scan_complete=True,
        )

    if not retry:
        if stored_results := get_stored_port_scan_results(
                port_scan_queue_item,
                server_ctx.stores["nmap"],
                server_ctx.stores["portscan"],
        ):
            logger.info("Returning stored port scan results for %s", port_scan_queue_item.targets)
            _, xml_token = await save_text("port_scan_xml", stored_results.nmap_xml or "", "application/xml")
            return PortScanToolResult(
                instructions=port_scan_instructions,
                hostnames=hostnames,
                ip_addresses=ip_addresses,
                ip_subnets=ip_subnets,
                ports=ports_list,
                nmap_xml=None,
                nmap_xml_page_token=xml_token,
                results=stored_results.results,
                scan_complete=True,
            )

    await asyncio.to_thread(port_scan_queue.put, port_scan_queue_item)
    results: Optional[PortScanResults] = None
    time_limit = time.time() + min(600, max(30, timeout_seconds or 120))
    while time.time() < time_limit:
        try:
            results_from_queue: PortScanResults = await asyncio.to_thread(
                port_scan_result_queue.get,
                timeout=(max(1.0, time_limit - time.time())))
            if results_from_queue.context_id != context_id:
                if not results_from_queue.is_expired():
                    port_scan_result_queue.put(results_from_queue, block=False)
                    # wait so we don't get into a fast loop of putting back an item not for us
                    await asyncio.sleep(0.5)
                continue
        except (queue.Empty, TimeoutError):
            break
        logger.info(f"{results_from_queue.targets}, {results_from_queue.ports} has been retrieved")
        if results_from_queue.targets == port_scan_queue_item.targets:
            results = results_from_queue
            if not results.has_more:
                break

    if results and results.error and not results.has_more:
        instructions = port_scan_instructions_failed
    elif results:
        if results.has_more:
            instructions = port_scan_instructions_pending
        else:
            instructions = port_scan_instructions
    else:
        instructions = port_scan_instructions_no_results

    _, xml_token = await save_text("port_scan_xml", results.nmap_xml if results else "", "application/xml")
    pending_results = PortScanToolResult(
        instructions=instructions,
        hostnames=hostnames,
        ip_addresses=ip_addresses,
        ip_subnets=ip_subnets,
        ports=ports_list,
        nmap_xml=None,
        nmap_xml_page_token=xml_token,
        results=results.results if results and not results.error else [],
        scan_complete=not results.has_more if results else False,
        error=results.error if results else None,
    )
    logger.info("%s for %s", pending_results.instructions, port_scan_queue_item.targets)
    return pending_results
