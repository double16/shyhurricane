from unittest.mock import AsyncMock

import pytest
from mcp import Client
from mcp.server import MCPServer
from pydantic import TypeAdapter, ValidationError

import shyhurricane.rate_limit as rate_limit
from shyhurricane.rate_limit import (
    RateLimitRequestsPerSecondField,
    _is_public_target,
    get_rate_limit_requests_per_second,
)


@pytest.mark.parametrize(
    "target",
    ["example.com", "8.8.8.8", "2606:4700:4700::1111",
     " https://example.com:8443/path?query=yes ", "http://8.8.8.8:8080/",
     "https://[2606:4700:4700::1111]:8443/path", "example.com:8080/path"]
)
def test_get_rate_limit_requests_per_second_public(target):
    assert get_rate_limit_requests_per_second(target) == 5
    assert get_rate_limit_requests_per_second(target, None) == 5


@pytest.mark.parametrize(
    "target",
    ["target.local", "192.168.1.1", "127.0.0.1", "co.uk", "::1", "fc00::1",
     "http://192.168.1.1:8080/path", "http://[::1]:8000/", "localhost:8000", "http://", "http://[", "",
     ":::", "http://example.com:99999/", "example.com."]
)
def test_get_rate_limit_requests_per_second_private(target):
    assert get_rate_limit_requests_per_second(target) is None


@pytest.mark.parametrize(
    "target",
    ["2130706433", "0x7f000001", "0X7F000001", "0177.0.0.1", "127.1", "127.0.1", "0x7f.1", "0x7f.0.0.1",
     "167772161", "3232235777", "http://2130706433/", "http://0177.0.0.1:8080/path", "http://127.1/",
     "http://0x7f.1/", "http://0x7f000001:8080/"]
)
def test_alternate_encodings_of_private_addresses_are_not_public(target):
    assert _is_public_target(target) is False
    assert get_rate_limit_requests_per_second(target) is None


@pytest.mark.parametrize(
    "target",
    ["134744072", "0x08080808", "010.010.010.010", "8.8.2056", "8.526344", "010.0.0.1",
     "http://134744072:8080/", "http://010.010.010.010/", "http://0x08080808/"]
)
def test_alternate_encodings_of_public_addresses_are_public(target):
    assert _is_public_target(target) is True
    assert get_rate_limit_requests_per_second(target) == 5


@pytest.mark.parametrize(
    "target",
    ["256.0.0.1", "8.8.8.256", "4294967296", "0x100000000", "99999999999", "1.2.3.4.5", "08.8.8.8",
     "127.0.0.1.", "http://256.0.0.1/", "http://99999999999/"]
)
def test_undecodable_ip_like_targets_fail_toward_limiting(target):
    assert _is_public_target(target) is True
    assert get_rate_limit_requests_per_second(target) == 5


@pytest.mark.parametrize("override", [0, 1, 7, 500])
@pytest.mark.parametrize("target", ["https://example.com/", "http://target.local/"])
def test_explicit_rate_bypasses_classification(monkeypatch, target, override):
    def unexpected_classification(target):
        pytest.fail("Explicit limits must bypass public-target classification")

    monkeypatch.setattr(rate_limit, "_is_public_target", unexpected_classification)
    assert get_rate_limit_requests_per_second(target, override) == override


@pytest.mark.parametrize("override", [-1, 1.5, 1.0, True, False, "5", "0", [], {}])
def test_invalid_overrides_are_rejected(override):
    with pytest.raises(ValueError, match="non-negative integer"):
        get_rate_limit_requests_per_second("https://example.com/", override)
    with pytest.raises(ValidationError):
        TypeAdapter(RateLimitRequestsPerSecondField).validate_python(override)


@pytest.mark.parametrize("override", [None, 0, 5])
def test_rate_field_accepts_valid_inputs(override):
    assert TypeAdapter(RateLimitRequestsPerSecondField).validate_python(override) == override


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", ["spider_website", "directory_buster"])
async def test_mcp_rate_schema_and_invalid_inputs(monkeypatch, tool_name):
    from shyhurricane.mcp_server.tools import directory_buster, find_web_resources

    module = find_web_resources if tool_name == "spider_website" else directory_buster
    context = AsyncMock()
    monkeypatch.setattr(module, "get_server_context", context)
    server = MCPServer("rate-limit-test")
    server.add_tool(getattr(module, tool_name))
    async with Client(server) as client:
        tool = (await client.list_tools()).tools[0]
        field = tool.input_schema["properties"]["rate_limit_requests_per_second"]
        assert field["default"] is None
        assert "rate_limit_requests_per_second" not in tool.input_schema["required"]
        integer = next(option for option in field["anyOf"] if option["type"] == "integer")
        assert integer["minimum"] == 0
        assert "requests/second" in integer["description"]
        for invalid in (-1, 1.5, 1.0, True, False, "5"):
            result = await client.call_tool(tool_name, {
                "url": "https://example.com/", "rate_limit_requests_per_second": invalid,
            })
            assert result.is_error, invalid
    context.assert_not_awaited()
