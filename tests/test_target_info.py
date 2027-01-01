import unittest

import pytest

from shyhurricane.target_info import TargetInfo, parse_target_info, filter_targets_query
from shyhurricane.utils import query_to_netloc, urlparse_ext


class TestTargetInfo(unittest.TestCase):

    def test_host_port_localhost(self):
        target_info = parse_target_info("localhost:3000")
        self.assertEqual("localhost", target_info.host)
        self.assertEqual(3000, target_info.port)

    def test_host_port_localhost_local(self):
        target_info = parse_target_info("localhost.local:3000")
        self.assertEqual("localhost.local", target_info.host)
        self.assertEqual(3000, target_info.port)

    def test_to_url_from_url(self):
        self.assertEqual("http://localhost:3000", parse_target_info("http://localhost:3000").to_url())

    def test_to_url_from_netloc(self):
        self.assertEqual("https://example.com:443", parse_target_info("example.com:443").to_url())
        self.assertEqual("https://example.com:8443", parse_target_info("example.com:8443").to_url())
        self.assertEqual("http://example.com:80", parse_target_info("example.com:80").to_url())

    def test_to_url_from_host(self):
        self.assertEqual("https://example.com", parse_target_info("example.com").to_url())
        self.assertEqual("http://example.local", parse_target_info("example.local").to_url())

    def test_filter_targets_query(self):
        self.assertEqual(["https://example.com"], filter_targets_query("Find vulns on https://example.com"))
        self.assertEqual(["example.com"], filter_targets_query("Find vulns on example.com"))

    def test_with_ports(self):
        self.assertEqual("example.com:443", parse_target_info("example.com").with_port(443).netloc)
        self.assertEqual("example.com:443", parse_target_info("example.com:80").with_port(443).netloc)

    def test_ipv6_bracketed_host_port(self):
        target_info = parse_target_info("[::1]:8443")
        self.assertEqual("::1", target_info.host)
        self.assertEqual(8443, target_info.port)
        self.assertEqual("[::1]:8443", target_info.netloc)
        self.assertEqual("https://[::1]:8443", target_info.to_url())

        target_info = parse_target_info("[2001:db8::1]:443")
        self.assertEqual("2001:db8::1", target_info.host)
        self.assertEqual(443, target_info.port)
        self.assertEqual("[2001:db8::1]:443", target_info.netloc)
        self.assertEqual("https://[2001:db8::1]:443", target_info.to_url())

    def test_ipv6_bracketed_without_port(self):
        target_info = parse_target_info("[::1]")
        self.assertEqual("::1", target_info.host)
        self.assertIsNone(target_info.port)
        self.assertIsNone(target_info.netloc)
        self.assertEqual("http://[::1]", target_info.to_url())

        target_info = parse_target_info("[2001:db8::1]")
        self.assertEqual("2001:db8::1", target_info.host)
        self.assertEqual("http://[2001:db8::1]", target_info.to_url())

    def test_ipv6_bare(self):
        target_info = parse_target_info("::1")
        self.assertEqual("::1", target_info.host)
        self.assertIsNone(target_info.port)
        self.assertEqual("http://[::1]", target_info.to_url())
        self.assertEqual("http://[2001:db8::1]", parse_target_info("2001:db8::1").to_url())
        # A final decimal group after a valid IPv6 host is still a port.
        target_info = parse_target_info("::1:8080")
        self.assertEqual("::1", target_info.host)
        self.assertEqual(8080, target_info.port)
        self.assertEqual("[::1]:8080", target_info.netloc)
        self.assertEqual("http://[::1]:8080", target_info.to_url())

    def test_ipv6_url_form_unchanged(self):
        self.assertEqual("http://[::1]/", parse_target_info("http://[::1]/").to_url())
        self.assertEqual("https://[2001:db8::1]:443", parse_target_info("https://[2001:db8::1]:443").to_url())

    def test_with_port_ipv6_host_form(self):
        changed = parse_target_info("[::1]:8443").with_port(443)
        self.assertEqual("[::1]:443", changed.netloc)
        self.assertEqual("https://[::1]:443", changed.to_url())
        changed = parse_target_info("::1").with_port(8080)
        self.assertEqual("[::1]:8080", changed.netloc)
        self.assertEqual("http://[::1]:8080", changed.to_url())

    def test_with_port_ipv6_url_form(self):
        changed = parse_target_info("http://[::1]/").with_port(8080)
        self.assertEqual("[::1]:8080", changed.netloc)
        self.assertEqual("http://[::1]:8080/", changed.to_url())
        changed = parse_target_info("https://[2001:db8::1]:443/app").with_port(8080)
        self.assertEqual("[2001:db8::1]:8080", changed.netloc)
        self.assertEqual("https://[2001:db8::1]:8080/app", changed.to_url())

    def test_with_port_non_ipv6_regression(self):
        changed = parse_target_info("http://example.com:80/app").with_port(443)
        self.assertEqual("example.com:443", changed.netloc)
        self.assertEqual("http://example.com:443/app", changed.to_url())
        changed = parse_target_info("127.0.0.1:22").with_port(443)
        self.assertEqual("127.0.0.1:443", changed.netloc)
        self.assertEqual("https://127.0.0.1:443", changed.to_url())
        changed = parse_target_info("127.0.0.1").with_port(8080)
        self.assertEqual("127.0.0.1:8080", changed.netloc)
        self.assertEqual("http://127.0.0.1:8080", changed.to_url())

    def test_ipv4_and_hostname_regression(self):
        target_info = parse_target_info("127.0.0.1:22")
        self.assertEqual("127.0.0.1:22", target_info.netloc)
        self.assertEqual("http://127.0.0.1:22", target_info.to_url())
        self.assertEqual("http://127.0.0.1", parse_target_info("127.0.0.1").to_url())
        self.assertEqual("https://example.com:8443", parse_target_info("example.com:8443").to_url())

    def test_to_url_brackets_unbracketed_ipv6_netloc(self):
        info = TargetInfo(url=None, netloc="::1:8080", host="::1", port=8080, domain="")
        self.assertEqual("http://[::1]:8080", info.to_url())
        info = TargetInfo(url=None, netloc="::1", host="::1", port=None, domain="")
        self.assertEqual("http://[::1]", info.to_url())

    def test_with_port_preserves_userinfo_and_empty_host(self):
        changed = parse_target_info("http://user@[::1]/").with_port(8080)
        self.assertEqual("[::1]:8080", changed.netloc)
        self.assertEqual("http://user@[::1]:8080/", changed.to_url())
        changed = TargetInfo(url=None, netloc=None, host="", port=None, domain="").with_port(8080)
        self.assertIsNone(changed.netloc)

    def test_invalid_targets_raise(self):
        for target in [
            "http://", "[::1", "[::1]:notaport", "[::1]:", "[not-ip]", "example.com:notaport", "not a host", "",
            "example.com:0", "example.com:00", "[::1]:0", "127.0.0.1:0", "::1:0", "2001:db8::1:0",
            "http://example.com:0/", "http://example.com:65536/", "http://example.com:-1/",
        ]:
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    parse_target_info(target)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("http://Example.COM:8080/path", ("example.com", 8080)),
        ("HTTPS://sub.Example.com", ("sub.example.com", 443)),
        ("example.com:443", ("example.com", 443)),
        ("example.com:-1", ("example.com", None)),
        ("192.168.0.1:22", ("192.168.0.1", 22)),
        ("ftp://192.168.0.1:21", ("192.168.0.1", 21)),
        ("[2001:db8::1]:443", ("2001:db8::1", 443)),
        ("https://[2001:db8::1]:443", ("2001:db8::1", 443)),
        ("https://[2001:db8::1]", ("2001:db8::1", 443)),
        ("http://[2001:db8::1]", ("2001:db8::1", 80)),
        ("bad_domain:80", ("bad_domain", 80)),
        ("example.com:notaport", (None, None)),
        ("999.999.999.999:80", ("999.999.999.999", 80)),
        ("FooBAR", ("foobar", None)),
        ("https://", (None, None)),
        ("192.168.0.1:22 idor or ssrf", (None, None)),
        ("", ("", None)),
    ],
)
def test_query_to_netloc(raw, expected):
    assert query_to_netloc(raw) == expected


@pytest.mark.parametrize("port", [1, 443, 8443, 65535])
def test_valid_explicit_ports_agree_across_forms(port):
    parsed = urlparse_ext(f"http://example.com:{port}/")
    assert parsed.port == port
    assert parsed.netloc == f"example.com:{port}"

    info = parse_target_info(f"example.com:{port}")
    assert info.host == "example.com"
    assert info.port == port
    assert info.netloc == f"example.com:{port}"
    assert query_to_netloc(f"example.com:{port}") == ("example.com", port)


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_urlparse_ext_rejects_invalid_ports(port):
    with pytest.raises(ValueError):
        urlparse_ext(f"http://example.com:{port}/")


def test_port_zero_rejected_by_parse_target_info_but_host_scoped_in_query_to_netloc():
    with pytest.raises(ValueError):
        urlparse_ext("http://example.com:0/")
    for target in ["example.com:0", "[::1]:0", "::1:0"]:
        with pytest.raises(ValueError):
            parse_target_info(target)
    # query_to_netloc stays host-scoped, like negative/>65535 ports, so
    # inventory callers do not widen to a wildcard (None, None) query.
    assert query_to_netloc("example.com:0") == ("example.com", None)
    assert query_to_netloc("example.com:00") == ("example.com", None)
    assert query_to_netloc("[::1]:0") == ("::1", None)
    assert query_to_netloc("::1:0") == ("::1", None)


def test_valid_bare_ipv6_not_rejected_as_zero_port():
    assert parse_target_info("::1").host == "::1"
    assert parse_target_info("::1").port is None
    info = parse_target_info("2001:db8::1:abcd")
    assert info.host == "2001:db8::1:abcd"
    assert info.port is None
    info = parse_target_info("::1:8080")
    assert info.host == "::1"
    assert info.port == 8080


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com:0", ("example.com", None)),
        ("example.com:00", ("example.com", None)),
        ("[::1]:0", ("::1", None)),
        ("127.0.0.1:0", ("127.0.0.1", None)),
        ("example.com:-1", ("example.com", None)),
        ("example.com:65536", ("example.com", None)),
        ("example.com:notaport", (None, None)),
    ],
)
def test_query_to_netloc_invalid_ports_are_host_scoped(raw, expected):
    assert query_to_netloc(raw) == expected
