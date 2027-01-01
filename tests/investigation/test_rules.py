"""Every deterministic chain has an explicit graph prerequisite."""

from shyhurricane.investigation.engine import correlate
from shyhurricane.investigation.ranking import score
from shyhurricane.investigation.rules import derive, url_matches_affected
from tests.investigation.test_engine import PAGE, URL, Query, flow, job, node


def candidate(finding_id="a", metadata=None):
    value = correlate(job(metadata, finding_id=finding_id), Query(), 1)
    value["operation_ids"] = [finding_id]
    return value


def test_score_is_explainable_capped_and_not_multiplied_by_finding_count():
    value = candidate(metadata={"severity": "critical", "confidence": "high", "verification_status": "confirmed"})
    value.update(anchor="operation", connectivity="anchored_flow", affected_urls=[str(i) for i in range(15)])
    assert score(value)["priority"] == 100
    value["finding_ids"] *= 10
    assert score(value)["priority"] == 100
    value["hypothesis"] = True
    assert score(value)["priority"] == 40
    value["anchor"] = "host"
    assert score(value)["priority"] == 20
    value.update(metadata={}, connectivity="association", context_urls=[], anchor_conflict=True, incomplete_path=True)
    assert score(value)["priority"] == 0


def test_shared_flow_requires_both_operation_anchors_and_keeps_graph_proof():
    left, right = candidate(), candidate("b")
    left["witnesses"] = [{"relation": "flow", **flow([node("a", "source"), node("b", "sink")])}]
    result = derive(left, [left, right])
    chain = next(item for item in result if item.get("rule_id") == "shared_flow")
    assert chain["finding_ids"] == ["a", "b"]
    assert not chain["hypothesis"]
    assert chain["witnesses"][0]["steps"][0]["evidence_id"] == "proof"
    right["operation_ids"] = []
    assert all(item.get("rule_id") != "shared_flow" for item in derive(left, [right]))


def test_shared_storage_needs_write_and_read_on_same_identity_and_both_findings():
    left, right = candidate(), candidate("b")
    state = node("state", kind="storage")
    left["witnesses"] = [{"relation": "flow", **flow([node("a"), state], "WRITES_TO")}]
    right["witnesses"] = [{"relation": "flow", **flow([state, node("b")], "READS_FROM")}]
    assert any(item.get("rule_id") == "shared_state" for item in derive(left, [right]))
    right["witnesses"][0]["steps"][0]["source"] = "other-state"
    assert not any(item.get("rule_id") == "shared_state" for item in derive(left, [right]))
    left["witnesses"] = []
    assert not any(item.get("rule_id") == "shared_state" for item in derive(left, [right]))


def test_response_rule_requires_explicit_response_association_not_request_body():
    left, right = candidate(), candidate("b")
    response = {"relation": "response", **flow([node("input", "source"), node("endpoint", url=URL)], "RESPONSE_FROM")}
    left["witnesses"].append(response)
    assert any(item.get("rule_id") == "response_to_sink" for item in derive(left, [right]))
    response["steps"][0]["kind"] = "REQUESTS"
    assert not any(item.get("rule_id") == "response_to_sink" for item in derive(left, [right]))


def _response_pair(endpoint_url):
    left, right = candidate(), candidate("b")
    left["witnesses"].append(
        {"relation": "response", **flow([node("input", "source"), node("endpoint", url=endpoint_url)], "RESPONSE_FROM")}
    )
    return left, right


def _has_response(left, right):
    return any(item.get("rule_id") == "response_to_sink" for item in derive(left, [right]))


def _navigation_pair(start_url=URL, end_url=PAGE):
    left = candidate(metadata={"vulnerability_types": ["authentication"]})
    right = candidate("b", {"vulnerability_types": ["access_control"]})
    left["witnesses"] = [
        {"relation": "journey", **flow([node("start", url=start_url), node("end", url=end_url)], "NAVIGATES_TO")}
    ]
    right["witnesses"] = []
    return left, right


def _has_navigation(left, right):
    return any(item.get("rule_id") == "navigation" for item in derive(left, [right]))


def test_response_to_sink_matches_host_target_on_any_path_or_port():
    left, right = _response_pair("https://example.com/elsewhere.js")
    right["affected_urls"] = ["example.com"]
    assert _has_response(left, right)
    left, right = _response_pair("https://example.com:8443/elsewhere.js")
    right["affected_urls"] = ["example.com"]
    assert _has_response(left, right)
    left, right = _response_pair("https://example.com/elsewhere.js")
    right["affected_urls"] = ["other.example.com"]
    assert not _has_response(left, right)


def test_response_to_sink_host_port_target_matches_only_that_effective_port():
    left, right = _response_pair("https://example.com:8443/app.js")
    right["affected_urls"] = ["example.com:8443"]
    assert _has_response(left, right)
    right["affected_urls"] = ["example.com:443"]
    assert not _has_response(left, right)
    left, right = _response_pair(URL)
    right["affected_urls"] = ["example.com:8443"]
    assert not _has_response(left, right)
    right["affected_urls"] = ["example.com:443"]
    assert _has_response(left, right)
    left, right = _response_pair("http://example.com/app.js")
    right["affected_urls"] = ["example.com:80"]
    assert _has_response(left, right)
    right["affected_urls"] = ["example.com:443"]
    assert not _has_response(left, right)


def test_response_to_sink_full_url_target_keeps_host_port_path_and_scheme():
    left, right = _response_pair(URL)
    right["affected_urls"] = [URL]
    assert _has_response(left, right)
    right["affected_urls"] = ["https://example.com:443/app.js"]
    assert _has_response(left, right)
    for target in (
        "https://example.com/other.js",
        "https://example.com:8443/app.js",
        "https://other.example.com/app.js",
        "http://example.com/app.js",
    ):
        right["affected_urls"] = [target]
        assert not _has_response(left, right), target


def test_response_to_sink_matches_bracketed_and_bare_ipv6_targets():
    left, right = _response_pair("https://[2001:db8::1]/app.js")
    right["affected_urls"] = ["[2001:db8::1]"]
    assert _has_response(left, right)
    right["affected_urls"] = ["[2001:db8::1]:8443"]
    assert not _has_response(left, right)
    left, right = _response_pair("https://[2001:db8::1]:8443/app.js")
    right["affected_urls"] = ["[2001:db8::1]:8443"]
    assert _has_response(left, right)
    right["affected_urls"] = ["2001:db8::1"]
    assert _has_response(left, right)


def test_navigation_matches_host_targets_for_journey_nodes():
    left, right = _navigation_pair()
    right["affected_urls"] = ["example.com"]
    assert _has_navigation(left, right)
    left["affected_urls"] = ["example.com"]
    assert _has_navigation(left, right)
    right["affected_urls"] = ["other.example.com"]
    assert not _has_navigation(left, right)


def test_navigation_host_port_target_matches_only_that_effective_port():
    left, right = _navigation_pair("https://example.com:8443/start", "https://example.com:8443/page")
    left["affected_urls"] = right["affected_urls"] = ["example.com:8443"]
    assert _has_navigation(left, right)
    right["affected_urls"] = ["example.com:443"]
    assert not _has_navigation(left, right)
    right["affected_urls"] = ["example.com"]
    assert _has_navigation(left, right)
    left["affected_urls"] = ["example.com:443"]
    assert not _has_navigation(left, right)


def test_navigation_full_url_target_keeps_host_port_and_path():
    left, right = _navigation_pair()
    left["affected_urls"] = [URL]
    right["affected_urls"] = [PAGE]
    assert _has_navigation(left, right)
    for target in (
        "https://example.com/other",
        "https://example.com:8443/page",
        "https://other.example.com/page",
    ):
        right["affected_urls"] = [target]
        assert not _has_navigation(left, right), target
    right["affected_urls"] = [PAGE]
    left["affected_urls"] = ["https://example.com/other.js"]
    assert not _has_navigation(left, right)


def test_url_matches_affected_handles_case_malformed_and_degenerate_inputs():
    assert url_matches_affected("https://example.com/app.js", ["EXAMPLE.COM"])
    assert not url_matches_affected("https://example.com/app.js", ["bad target!"])
    assert url_matches_affected("weird", ["weird"])
    assert not url_matches_affected(None, ["example.com"])
    assert not url_matches_affected("", ["example.com"])
    assert not url_matches_affected(URL, [])
    assert not url_matches_affected("source.js", ["example.com"])
    assert not url_matches_affected(URL, [None])
    assert not url_matches_affected(URL, None)


def test_url_matches_affected_rejects_explicit_invalid_ports():
    nodes = (
        "https://example.com/app.js",
        "https://example.com:8443/app.js",
        "https://[2001:db8::1]/app.js",
        "https://[2001:db8::1]:8443/app.js",
    )
    for target in (
        "example.com:99999",
        "example.com:-1",
        "example.com:0",
        "[2001:db8::1]:99999",
        "2001:db8::1:99999",
    ):
        for node_url in nodes:
            assert not url_matches_affected(node_url, [target]), (node_url, target)
    assert url_matches_affected("https://example.com:8443/app.js", ["example.com:8443"])
    assert not url_matches_affected("https://example.com/app.js", ["example.com:8443"])
    assert url_matches_affected("https://example.com/app.js", ["example.com:443"])
    assert url_matches_affected("https://[2001:db8::1]:8443/app.js", ["[2001:db8::1]:8443"])
    assert url_matches_affected("https://[2001:db8::1]/app.js", ["[2001:db8::1]"])
    assert url_matches_affected("https://[2001:db8::1]:8443/app.js", ["2001:db8::1:8443"])
    assert url_matches_affected("https://[2001:db8::1]/app.js", ["2001:db8::1"])


def test_url_matches_affected_bare_ipv6_hex_final_group_is_host_only():
    for target, host in (
        ("2001:db8::1:abcd", "2001:db8::1:abcd"),
        ("::1:abcd", "::1:abcd"),
    ):
        assert url_matches_affected(f"https://[{host}]/app.js", [target])
        assert url_matches_affected(f"https://[{host}]:8443/app.js", [target])
    for node_url in (
        "https://[2001:db8::1]/app.js",
        "https://[2001:db8::1]:8443/app.js",
        "https://[2001:db8::1]:8080/app.js",
    ):
        assert not url_matches_affected(node_url, ["2001:db8::1:99999"])
    assert url_matches_affected("https://[2001:db8::1]:8080/app.js", ["2001:db8::1:8080"])
    assert not url_matches_affected("https://[2001:db8::1]/app.js", ["2001:db8::1:8080"])
    assert not url_matches_affected("https://[2001:db8::1]:8443/app.js", ["2001:db8::1:8080"])


def test_invalid_explicit_port_targets_match_neither_response_nor_navigation_rules():
    for target in ("example.com:99999", "example.com:-1", "example.com:0"):
        left, right = _response_pair("https://example.com:8443/elsewhere.js")
        right["affected_urls"] = [target]
        assert not _has_response(left, right), target
        left, right = _navigation_pair("https://example.com:8443/start", "https://example.com:8443/page")
        left["affected_urls"] = right["affected_urls"] = [target]
        assert not _has_navigation(left, right), target
    left, right = _response_pair("https://[2001:db8::1]:8443/app.js")
    for target in ("[2001:db8::1]:99999", "2001:db8::1:99999"):
        right["affected_urls"] = [target]
        assert not _has_response(left, right), target


def test_protection_and_journey_links_remain_hypotheses():
    left = candidate(metadata={"vulnerability_types": ["configuration"]})
    right = candidate("b", {"vulnerability_types": ["xss"]})
    result = derive(left, [right])
    chain = next(item for item in result if item.get("rule_id") == "protection_gap")
    assert chain["hypothesis"] and chain["priority"] <= 40
    assert any("co-location" in text for text in chain["missing_prerequisites"])
    right["context_urls"] = ["https://example.com/elsewhere"]
    assert not any(item.get("rule_id") == "protection_gap" for item in derive(left, [right]))
    left = candidate(metadata={"vulnerability_types": ["authentication"]})
    right = candidate("b", {"vulnerability_types": ["access_control"]})
    right["affected_urls"] = [PAGE]
    left["witnesses"] = [
        {"relation": "journey", **flow([node("start", url=URL), node("end", url=PAGE)], "NAVIGATES_TO")}
    ]
    chain = next(item for item in derive(left, [right]) if item.get("rule_id") == "navigation")
    assert chain["hypothesis"]
    assert any("session continuity" in text for text in chain["missing_prerequisites"])
    left["witnesses"] = []
    assert not any(item.get("rule_id") == "navigation" for item in derive(left, [right]))


def test_hotspots_group_unique_members_and_deduplicate():
    left, second, third = candidate(), candidate("b"), candidate("c")
    result = derive(left, [second, third, third])
    hotspots = [item for item in result if item["kind"] == "hotspot"]
    assert hotspots
    assert all(item["contributing_finding_count"] == 3 for item in hotspots)
    assert all(item["finding_ids"] == ["a", "b", "c"] for item in hotspots)
    assert len({item["id"] for item in hotspots}) == len(hotspots)


def test_exclusions_versions_and_conflicts_do_not_create_chains():
    left, right = candidate(), candidate("b")
    left["excluded"] = True
    assert derive(left, [right]) == []
    left["excluded"] = False
    right["excluded"] = True
    assert derive(left, [right]) == []
    right["excluded"] = False
    right["graph_revision"] = 2
    assert derive(left, [right]) == []
    right["graph_revision"] = 1
    left["anchor_conflict"] = True
    assert all(item["kind"] == "hotspot" for item in derive(left, [right]))
    left["association_keys"] = ["unrelated:value"]
    assert derive(left, []) == []


def test_hotspot_refresh_uses_new_finding_revision_not_its_previous_result():
    left, previous, other = candidate(), candidate(), candidate("b")
    left["finding_revisions"] = {"a": "enriched"}
    left["metadata"] = {"severity": "critical"}
    hotspots = [item for item in derive(left, [previous, other]) if item["kind"] == "hotspot"]
    assert hotspots
    assert all(item["finding_revisions"]["a"] == "enriched" for item in hotspots)
    assert all(item["score_contributions"]["severity"] == 25 for item in hotspots)


def test_hotspot_basis_scoring_and_deduplication_are_order_independent():
    from shyhurricane.investigation.rules import aggregate_hotspot
    left, right = candidate(), candidate("b")
    left["metadata"] = right["metadata"] = {"severity": "critical"}
    direct = aggregate_hotspot("url:" + left["affected_urls"][0], [left, right])
    assert direct["association_basis"] == "direct"
    assert direct["direct_contributor_count"] == 2
    contextual = aggregate_hotspot("url:https://example.com/other", [left, right])
    assert contextual["association_basis"] == "contextual"
    assert contextual["priority"] <= 20
    assert contextual["score_contributions"]["affected_contexts"] == 0
    assert contextual == aggregate_hotspot("url:https://example.com/other", [right, left])
    assert len(contextual["follow_up"]) == len(left["follow_up"])
    assert len(contextual["witnesses"]) <= 10


def test_hotspot_selects_key_witnesses_and_reports_distinct_omissions():
    from shyhurricane.investigation.rules import aggregate_hotspot
    left, right = candidate(), candidate("b")
    witnesses = [
        {"relation": "consumer", "nodes": [{"id": str(index), "url": "https://example.com/other"}], "steps": []}
        for index in range(15)
    ]
    left["witnesses"] = witnesses
    right["witnesses"] = [*witnesses, {"relation": "consumer", "nodes": [{"id": "match", "url": URL}], "steps": []}]
    value = aggregate_hotspot("url:" + URL, [left, right])
    assert value["witnesses"][0]["nodes"][0]["id"] == "match"
    assert len(value["witnesses"]) == 10
    assert value["omitted_witness_count"] == 6
    assert value == aggregate_hotspot("url:" + URL, [right, left])
    left["operation_ids"] = right["operation_ids"] = ["shared-operation"]
    assert aggregate_hotspot("node:shared-operation", [left, right])["association_basis"] == "direct"


def test_protection_gap_retains_explicit_unproven_association():
    left = candidate(metadata={"vulnerability_types": ["configuration"], "severity": "high"})
    right = candidate("b", {"vulnerability_types": ["injection"], "severity": "critical"})
    chain = next(item for item in derive(left, [right]) if item.get("rule_id") == "protection_gap")
    assert chain["hypothesis"]
    assert chain["applicability_status"] == "unproven"
    assert chain["association_reason"]["configuration_finding_ids"] == ["a"]
    assert chain["association_reason"]["related_finding_ids"] == ["b"]
    assert chain["priority"] <= 20
    assert chain["score_contributions"]["affected_contexts"] == 0


def test_ui_bonus_uses_retained_chain_proof_and_survives_hotspot_truncation():
    from shyhurricane.investigation.rules import aggregate_hotspot, pair_candidate
    from tests.investigation.test_ranking import candidate as ui_candidate

    left, right = candidate(), candidate("b")
    proof = ui_candidate()["witnesses"][0]
    left["operation_ids"] = ["sink"]
    right["operation_ids"] = ["sink"]
    unrelated = {"relation": "consumer", "nodes": [], "steps": []}
    witnesses = [unrelated] * 12 + [proof]
    chain = pair_candidate(left, right, "shared_flow", witnesses)
    assert chain["score_contributions"]["ui_origin"] == 10
    assert proof in chain["witnesses"]
    assert chain["ui_origins"][0]["evidence_ids"] == ["proof"]
    left["witnesses"] = witnesses
    right["witnesses"] = []
    hotspot = aggregate_hotspot("node:sink", [left, right])
    assert hotspot["score_contributions"]["ui_origin"] == 10
    assert proof in hotspot["witnesses"]
    unrelated_chain = pair_candidate(left, right, "shared_flow", [unrelated])
    assert unrelated_chain["score_contributions"]["ui_origin"] == 0
