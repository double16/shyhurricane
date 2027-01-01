import pytest
from mcp.server.mcpserver.exceptions import ToolError

from shyhurricane.mcp_server.tools.http_url import require_http_url


@pytest.mark.parametrize("url,expected", [
    ("https://example.com/", "https://example.com/"),
    ("http://example.com:8080/path?q=1", "http://example.com:8080/path?q=1"),
    ("https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443/x"),
    ("  https://example.com/  ", "https://example.com/"),
    ("example.com", "http://example.com"),
    ("example.com:8080/path", "http://example.com:8080/path"),
    ("[2001:db8::1]:8443", "http://[2001:db8::1]:8443"),
    ("example.com/?next=http://target.local/x", "http://example.com/?next=http://target.local/x"),
    ("example.com/path?next=http://target.local/x", "http://example.com/path?next=http://target.local/x"),
    ("example.com#next=http://target.local/x", "http://example.com#next=http://target.local/x"),
    ("example.com:8080/?next=http://target.local/x", "http://example.com:8080/?next=http://target.local/x"),
])
def test_require_http_url_accepts_and_normalizes(url, expected):
    assert require_http_url(url) == expected


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "file://example.com/secret",
    "ftp://example.com/file",
    "javascript:alert(1)",
    "data:text/html,hello",
    "not a url",
    "://example.com/",
    "//example.com/",
    "http://",
    "http://example.com:99999/",
    "http://example.com:abc/",
    "example.com:99999",
    "example.com:abc",
    "http://[2001:db8::1",
    "",
    "   ",
])
def test_require_http_url_rejects_non_http_and_malformed_urls(url):
    with pytest.raises(ToolError, match="valid HTTP or HTTPS URL"):
        require_http_url(url)
