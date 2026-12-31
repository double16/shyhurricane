import json

import pytest

import shyhurricane.nuclei_findings as nf


def finding(**overrides):
    base = {
        "template-id": "tpl",
        "template-url": "https://templates.example/tpl",
        "template-path": "/templates/tpl.yaml",
        "type": "http",
        "matched-at": "https://example.com/path",
        "url": "https://example.com/path",
        "host": "example.com",
        "ip": "127.0.0.1",
        "port": "443",
        "scheme": "https",
        "timestamp": "2025-08-06T12:03:55Z",
        "matcher-name": "body",
        "matcher-status": True,
        "curl-command": "curl https://example.com/path",
        "request": "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01",
        "extracted-results": ["secret", 123],
        "info": {
            "name": "Example Finding",
            "severity": "critical",
            "author": ["a", "b"],
            "tags": ["xss", "cve"],
            "description": "Description",
            "reference": ["https://ref.example"],
            "classification": {
                "cve-id": ["CVE-2025-0001", "CVE-2025-0002"],
                "cwe-id": ["CWE-79", "bad"],
                "cvss-score": "9.8",
                "cvss-metrics": "AV:N",
                "epss-score": 0.5,
                "epss-percentile": 0.9,
                "cisa-known-exploited": "true",
                "cpe": ["cpe:/a:test"],
                "references": ["https://class.example"],
            },
            "metadata": {
                "shodan-query": "http.title:test",
                "github-query": "secret",
            },
        },
    }
    base.update(overrides)
    return base


def test_loading_splitting_formatting_and_basic_helpers():
    raw = json.dumps({"a": 1}) + "\nnot-json\n" + json.dumps({"b": 2})

    assert nf.load_findings("") == []
    assert nf.load_findings('{"a":1}') == [{"a": 1}]
    assert nf.load_findings('[{"a":1}, 2, {"b":2}]') == [{"a": 1}, {"b": 2}]
    assert nf.load_findings(raw) == [{"a": 1}, {"b": 2}]
    assert nf.split_http_message("h\n\nb") == ("h", "b")
    assert nf.split_http_message("only headers") == ("only headers", "")
    assert nf.parse_headers("A: b\nBad\nA: c") == {"a": "c"}
    assert nf.is_probably_text("application/x-yaml") is True
    assert nf.is_probably_text("application/octet-stream") is False
    assert nf.clip("abcdef", 3).endswith("[truncated]")
    assert nf.bullets(["a", "", "b"]) == "- a\n- b"
    assert nf.md_code_block("```inside```").startswith("~~~")
    assert nf.md_kv("Label", None) == "**Label:** -"
    assert nf.norm({"a": 1}, "a", "b") is None


def test_load_findings_skips_blank_ndjson_lines():
    assert nf.load_findings('{"first": 1}\n  \n{"second": 2}') == [
        {"first": 1}, {"second": 2}
    ]


def test_classification_handles_scalar_identifiers_and_invalid_metadata():
    assert nf.classification_lines({"info": {"classification": "invalid"}}) == []

    lines = nf.classification_lines({"info": {"classification": {
        "cve-id": "CVE-2025-1234",
        "cwe-id": "CWE-79",
        "epss-score": 0.2,
        "references": "not a list",
    }}})

    assert any("CVE-2025-1234" in line for line in lines)
    assert any("CWE-79" in line for line in lines)
    assert any("EPSS: 0.2" in line for line in lines)
    assert not any("not a list" in line for line in lines)


def test_classification_discovery_poc_remediation_references_and_markdown():
    data = finding()

    classification = nf.classification_lines(data)
    markdown = nf.finding_to_markdown(data, max_chars=5, show_binary=False)
    converted = nf.nuclei_finding_to_markdown(data, max_chars=5, show_binary=True)

    assert any("CVE-2025-0001" in line for line in classification)
    assert any("CWE-79" in line for line in classification)
    assert "Intel:" in nf.discovery_method(data)
    assert "> (binary content suppressed)" in markdown
    assert "### Response body" in converted["markdown"]
    assert "Prioritize remediation" in nf.remediation(data)
    assert "https://templates.example/tpl" in nf.references(data)
    assert converted["targets"] == ["https://example.com/path"]
    assert converted["title"] == "Example Finding on https://example.com/path"


def test_reproduction_and_remediation_protocol_variants():
    assert "dig dns.example any" in nf.reproduction_steps(finding(type="dns", host="dns.example", url=None,
                                                                  **{"matched-at": None}))
    assert "nc -v tcp.example 22" in nf.reproduction_steps(finding(type="tcp", host="tcp.example", port="22",
                                                                    url=None, **{"matched-at": None}))
    assert "nc -v udp.example 53" in nf.reproduction_steps(finding(type="udp", host="udp.example", port="53",
                                                                    url=None, **{"matched-at": None}))
    assert "openssl s_client" in nf.reproduction_steps(finding(type="ssl", host="ssl.example", port="443",
                                                               url=None, **{"matched-at": None}))
    assert "Trigger the check" in nf.reproduction_steps(finding(type="other", host=None, port=None, url=None,
                                                                **{"matched-at": None}))
    assert "modern TLS config" in nf.remediation(finding(type="tls", info={"severity": "low"}))
    assert "Harden DNS" in nf.remediation(finding(type="dns", info={"severity": "info"}))
    assert nf.remediation(finding(info={"remediation": "Fix one\nFix two"})) == "- Fix one\n- Fix two"


def test_extract_targets_from_parts_headers_and_empty_cases():
    assert nf.extract_targets(finding(url=None, **{"matched-at": None}, scheme="https", host="example.com",
                                      port="8443", ip="10.0.0.1")) == [
        "https://example.com:8443",
        "example.com:8443",
        "example.com",
        "10.0.0.1:8443",
        "10.0.0.1",
    ]
    assert nf.extract_targets({"scheme": "http", "request": "GET / HTTP/1.1\r\nHost: header.example:8080\r\n\r\n"}) == [
        "header.example:8080",
        "http://header.example:8080",
    ]
    assert nf.extract_targets({}) == []
    assert nf._default_port_for_scheme("ftp") is None
    assert nf._hostport(None, "80") is None
    assert nf.is_nuclei_finding({"template-id": "x", "info": {}, "host": "example.com"}) is True
    assert nf.is_nuclei_finding({"template-id": "x"}) is False


def test_conversion_preserves_structured_metadata_without_confirming_issue():
    converted = nf.nuclei_finding_to_markdown(finding(info={
        "severity": "high", "classification": {"cwe-id": ["CWE-79", "CWE-200"]},
    }))
    assert converted["metadata"]["source"] == "nuclei"
    assert converted["metadata"]["severity"] == "high"
    assert converted["metadata"]["cwe_ids"] == ["CWE-200", "CWE-79"]
    assert converted["metadata"]["verification_status"] == "unverified"
    converted = nf.nuclei_finding_to_markdown(finding(info={"classification": "invalid"}))
    assert converted["metadata"]["cwe_ids"] == []


@pytest.mark.parametrize("record", [
    finding(info="oops"),
    finding(info=["oops"]),
    finding(type=1),
    finding(timestamp=123456),
    finding(info={"name": "Example", "tags": "xss"}),
    finding(info={"name": "Example", "reference": "https://example.com/ref"}),
    finding(info={"name": "Example", "severity": 5}),
    finding(info={"name": "Example", "description": 42}),
    finding(info={"name": "Example", "author": 42}),
    finding(info={"name": "Example", "author": ["a", 1]}),
    finding(info={"name": "Example", "tags": ["xss", 1]}),
    finding(info={"name": "Example", "reference": [1]}),
    finding(port=["443"]),
    finding(scheme=1),
    finding(response=123),
    finding(**{"extracted-results": "secret"}),
    finding(url=42),
    finding(**{"template-id": 42}),
    "not a record",
])
def test_malformed_nuclei_records_raise_value_error(record):
    with pytest.raises(ValueError):
        nf.nuclei_finding_to_markdown(record)
    with pytest.raises(ValueError):
        nf.finding_to_markdown(record, max_chars=1024, show_binary=False)


def test_is_nuclei_finding_requires_typed_identity_fields():
    assert nf.is_nuclei_finding(finding(info="oops")) is False
    assert nf.is_nuclei_finding(finding(info=["oops"])) is False
    assert nf.is_nuclei_finding(finding(**{"template-id": 42})) is False
    assert nf.is_nuclei_finding(finding(url=42, **{"matched-at": None, "host": None})) is False
    assert nf.is_nuclei_finding("not a record") is False
    assert nf.is_nuclei_finding(finding()) is True


def test_well_formed_nuclei_record_renders_unchanged():
    converted = nf.nuclei_finding_to_markdown(finding())

    assert converted["title"] == "Example Finding on https://example.com/path"
    assert converted["targets"] == ["https://example.com/path"]
    assert "Tags: xss, cve" in converted["markdown"]
    assert "- https://ref.example" in converted["markdown"]
    assert "**Severity:** Critical" in converted["markdown"]
    assert "2025-08-06 12:03:55" in converted["markdown"]
    assert converted["metadata"]["severity"] == "critical"


def test_tolerated_nuclei_field_shapes_still_render():
    converted = nf.nuclei_finding_to_markdown(finding(
        port=443,
        info={"name": "Example", "author": "a", "metadata": "invalid", "classification": "invalid"},
    ))

    assert converted["title"] == "Example on https://example.com/path"
    assert "Author(s): a" in converted["markdown"]
    assert "not-a-date" in nf.finding_to_markdown(finding(timestamp="not-a-date"), 1024, False)
