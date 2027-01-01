"""Burp issue conversion and routing contract tests."""

import base64
import io

import pytest
from lxml import etree

from shyhurricane.burp_issues_xml import MAX_MARKDOWN_TEXT_LENGTH, burp_xml_records


def issue(extra="", severity="High", confidence="Certain"):
    return (f"<issue><name>Test</name><host>https://example.com:8443</host><path>/a?q=1</path>"
            f"<severity>{severity}</severity><confidence>{confidence}</confidence>"
            "<type>42</type><serialNumber>123</serialNumber>" + extra + "</issue>")


def pair(encoded=False, response=True, path="/a?q=1"):
    request = f"POST {path} HTTP/1.1\r\nSecret: hidden\r\n\r\n" + "q" * 1100
    reply = "HTTP/1.1 200 OK\r\nSecret: hidden\r\n\r\n" + "r" * 1100
    def element(tag, value):
        if encoded:
            return f'<{tag} base64="true">{base64.b64encode(value.encode()).decode()}</{tag}>'
        return f'<{tag} base64="false"><![CDATA[{value}]]></{tag}>'
    return "<requestresponse>" + element("request", request) + (
        element("response", reply) if response else "") + "</requestresponse>"


def parse(content, time="2026-06-02T00:00:00Z"):
    return list(burp_xml_records(io.BytesIO(
        f'<issues exportTime="{time}">{content}</issues>'.encode())))


@pytest.mark.parametrize("encoded", [False, True])
def test_evidence_and_metadata(encoded):
    records = parse(issue(pair(encoded) + pair(path="/b%20c?x=2") +
                          '<vulnerabilityClassifications>CWE-79</vulnerabilityClassifications>' +
                          '<references>reference</references><issueDetailItems><issueDetailItem>detail'
                          '</issueDetailItem></issueDetailItems>'))
    findings = [value for kind, value in records if kind == "finding"]
    exchanges = [value for kind, value in records if kind == "exchange"]
    assert len(findings) == len(exchanges) == 2
    assert findings[1]["target"] == "https://example.com:8443/b%20c?x=2"
    finding = findings[0]
    assert finding["title"] == "Test at https://example.com:8443/a?q=1"
    assert finding["metadata"]["affected_method"] == "POST"
    assert finding["metadata"]["source_finding_id"] == "123"
    assert finding["metadata"]["cwe_ids"] == ["CWE-79"]
    assert finding["metadata"]["verification_status"] == "unverified"
    assert "q" * 1024 in finding["markdown"]
    assert "q" * 1025 not in finding["markdown"]
    assert "Secret" not in finding["markdown"]
    assert "detail" in finding["markdown"]
    assert len(exchanges[0].request_body) == 1100
    assert len(exchanges[0].response_body) == 1100


@pytest.mark.parametrize("severity,expected", [("Information", "informational"), ("Informational", "informational"),
                                              ("High", "high"), ("Medium", "medium"), ("Low", "low"),
                                              ("new", "unknown")])
@pytest.mark.parametrize("confidence,expected_confidence", [("Certain", "high"), ("Firm", "medium"),
                                                         ("Tentative", "low"), ("new", "unknown")])
def test_labels(severity, expected, confidence, expected_confidence):
    metadata = parse(issue(severity=severity, confidence=confidence))[0][1]["metadata"]
    assert metadata["severity"] == expected
    assert metadata["confidence"] == expected_confidence
    assert metadata["native_severity"] == severity


@pytest.mark.parametrize("extra", ["", pair(response=False), '<requestresponse><request base64="true">!'
                                  '</request></requestresponse>',
                                  '<requestresponse><request>invalid</request></requestresponse>'])
def test_sparse_evidence(extra):
    records = parse(issue(extra), time="invalid")
    assert len(records) == 1
    assert records[0][0] == "finding"


@pytest.mark.parametrize("content", ['<issue/>', issue().replace('https://example.com:8443', 'invalid'),
                                    issue().replace('<name>Test</name>', ''),
                                    issue('<issueDetail>&secret;</issueDetail>')])
def test_invalid_issue_continues(content, capsys):
    xml = '<!DOCTYPE issues [<!ENTITY secret "value">]><issues>' + content + issue() + '</issues>'
    records = list(burp_xml_records(io.BytesIO(xml.encode())))
    assert len(records) == 1
    assert "Skipping XML issue" in capsys.readouterr().err


@pytest.mark.parametrize("xml", [b"", b"<wrong/>", b"<issues><issue>", b"<issues/>garbage"])
def test_invalid_xml(xml):
    with pytest.raises((ValueError, etree.XMLSyntaxError)):
        list(burp_xml_records(io.BytesIO(xml)))


def test_empty_and_unknown_child():
    assert parse("") == []
    assert parse("<unknown/>") == []


def test_binary_control_bytes_are_indexed():
    request = base64.b64encode(b"POST / HTTP/1.1\r\n\r\n\x00\xff").decode()
    records = parse(issue('<requestresponse><request base64="true">' + request +
                          '</request><response>HTTP/1.1 200 OK\n\n</response></requestresponse>'))
    assert [kind for kind, _ in records] == ["finding", "exchange"]
    assert records[1][1].request_body == "\x00\ufffd"


def test_bad_response_retains_finding(capsys):
    records = parse(issue(pair().replace('HTTP/1.1 200 OK', 'invalid')))
    assert len(records) == 1
    assert "Skipping issue exchange" in capsys.readouterr().err


def test_missing_labels_and_cwe_link():
    xml = issue('<vulnerabilityClassifications><![CDATA[<a href="https://cwe.mitre.org/data/definitions/79.html">'
                'classification</a>]]></vulnerabilityClassifications>', severity="", confidence="")
    metadata = parse(xml)[0][1]["metadata"]
    assert "severity" not in metadata
    assert metadata["cwe_ids"] == ["CWE-79"]


@pytest.mark.parametrize("destination", ["ftp://example.com/a", "http://", "/a"])
def test_invalid_evidence_does_not_lose_issue(destination):
    evidence = pair(path=destination)
    if destination == "/a":
        evidence = evidence.replace("POST /a", "BAD() /a")
    records = parse(issue(evidence))
    assert len(records) == 1
    assert "affected_method" not in records[0][1]["metadata"]


def test_response_only_and_mixed_encoding():
    request = base64.b64encode(b"GET / HTTP/1.1\r\n\r\n").decode()
    records = parse(issue('<requestresponse><request base64="true">' + request +
                          '</request><response>HTTP/1.1 204 No Content\n\n</response></requestresponse>' +
                          '<requestresponse><response>HTTP/1.1 200 OK\n\nbody</response></requestresponse>'))
    assert len(records) == 2


def test_no_headers_or_bodies():
    records = parse(issue('<requestresponse><request>GET / HTTP/2</request>'
                          '<response>HTTP/2 200</response></requestresponse>'))
    assert records[0][0] == "finding"


def test_markdown_bound_is_1024():
    assert MAX_MARKDOWN_TEXT_LENGTH == 1024


def test_oversized_background_detail_and_remediation_are_clipped():
    fields = (("issueBackground", "B"), ("issueDetail", "D"),
              ("remediationDetail", "R"), ("remediationBackground", "S"))
    extra = "".join(f"<{tag}>{char * 200_000}</{tag}>" for tag, char in fields)
    markdown = parse(issue(extra))[0][1]["markdown"]
    for _, char in fields:
        assert char * MAX_MARKDOWN_TEXT_LENGTH in markdown
        assert char * (MAX_MARKDOWN_TEXT_LENGTH + 1) not in markdown
    assert len(markdown) < 8192


@pytest.mark.parametrize("tag", ["location", "references", "vulnerabilityClassifications",
                                 "issueDetailItems", "collaboratorEvent", "infiltratorEvent",
                                 "staticAnalysis", "dynamicAnalysis", "prototypePollution"])
def test_oversized_detail_and_event_nodes_are_clipped(tag):
    if tag == "issueDetailItems":
        extra = f"<issueDetailItems><issueDetailItem>{'I' * 200_000}</issueDetailItem></issueDetailItems>"
        marker = "I"
    else:
        extra = f"<{tag}>{'X' * 200_000}</{tag}>"
        marker = "X"
    markdown = parse(issue(extra))[0][1]["markdown"]
    assert f"\n**{tag}**\n" in markdown
    assert marker * MAX_MARKDOWN_TEXT_LENGTH in markdown
    assert marker * (MAX_MARKDOWN_TEXT_LENGTH + 1) not in markdown


def test_oversized_severity_and_confidence_are_clipped_in_markdown():
    finding = parse(issue(severity="S" * 200_000, confidence="C" * 200_000))[0][1]
    assert "S" * MAX_MARKDOWN_TEXT_LENGTH in finding["markdown"]
    assert "S" * (MAX_MARKDOWN_TEXT_LENGTH + 1) not in finding["markdown"]
    assert "C" * MAX_MARKDOWN_TEXT_LENGTH in finding["markdown"]
    assert "C" * (MAX_MARKDOWN_TEXT_LENGTH + 1) not in finding["markdown"]
    # Parsing/metadata retain the unclipped values.
    assert finding["metadata"]["native_severity"] == "S" * 200_000


def test_short_fields_render_verbatim():
    extra = ("<issueBackground>Background text</issueBackground>"
             "<issueDetail>Detail text</issueDetail>"
             "<remediationDetail>Fix it</remediationDetail>"
             "<remediationBackground>Why remediation</remediationBackground>")
    markdown = parse(issue(extra))[0][1]["markdown"]
    assert markdown.startswith("# Test at https://example.com:8443/a?q=1\n\n**Summary**\n")
    assert "Background text\nDetail text\n\n**Reproduction Steps**\n" in markdown
    assert "**Solution**\nFix it\nWhy remediation\n" in markdown


def test_field_at_bound_unchanged_and_one_over_clipped():
    extra = ("<issueBackground>" + "B" * MAX_MARKDOWN_TEXT_LENGTH + "</issueBackground>"
             "<issueDetail>" + "D" * (MAX_MARKDOWN_TEXT_LENGTH + 1) + "</issueDetail>"
             "<remediationDetail>" + "R" * MAX_MARKDOWN_TEXT_LENGTH + "</remediationDetail>"
             "<remediationBackground>" + "S" * (MAX_MARKDOWN_TEXT_LENGTH + 1) + "</remediationBackground>")
    markdown = parse(issue(extra))[0][1]["markdown"]
    assert "B" * MAX_MARKDOWN_TEXT_LENGTH in markdown
    assert "D" * MAX_MARKDOWN_TEXT_LENGTH in markdown
    assert "D" * (MAX_MARKDOWN_TEXT_LENGTH + 1) not in markdown
    assert "R" * MAX_MARKDOWN_TEXT_LENGTH in markdown
    assert "S" * MAX_MARKDOWN_TEXT_LENGTH in markdown
    assert "S" * (MAX_MARKDOWN_TEXT_LENGTH + 1) not in markdown
