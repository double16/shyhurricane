from typing import TYPE_CHECKING

from mcp.server.mcpserver.exceptions import ToolError

if TYPE_CHECKING:
    from shyhurricane.mcp_server.server_context import ServerContext


def require_open_world(server_ctx: "ServerContext") -> None:
    """Raise ToolError when open-world access is disabled.

    This is an explicit check, not an ``assert``, so it is enforced even
    when Python is run with ``PYTHONOPTIMIZE``. ``tools/list`` filtering
    is presentation only and does not gate direct ``tools/call`` requests.
    """
    if not server_ctx.open_world:
        raise ToolError("Open-world access has been disabled. Rely on indexed content.")
