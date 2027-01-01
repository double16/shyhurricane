"""Explicit chain prerequisites; navigation and protection gaps remain hypotheses."""

import ipaddress
from functools import lru_cache
from urllib.parse import urlsplit

from shyhurricane.graph.model import identity, web_url
from shyhurricane.investigation.ranking import score, ui_origins
from shyhurricane.target_info import parse_target_info

RULES = {
    "shared_flow": {"hypothesis": False, "requires": "both anchored operations on one flow witness"},
    "response_to_sink": {"hypothesis": False, "requires": "explicit RESPONSE_FROM plus a response-source flow"},
    "shared_state": {"hypothesis": False, "requires": "a shared state node with explicit write and read witnesses"},
    "protection_gap": {"hypothesis": True, "requires": "configuration category and compatible sink on same page"},
    "navigation": {"hypothesis": True, "requires": "authentication/access-control categories and journey witness"},
}

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


@lru_cache(maxsize=1024)
def _normalized_url(value):
    return web_url(value)


def _is_ipv6(value):
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
    except ValueError:
        return False


def _explicit_port_text(target):
    """Return the raw explicit port text, or None when the target omits a port.

    Bracketed IPv6 uses ``[...]`` followed by ``:port``; a bare IPv6 final
    decimal group is a port only when the prefix before it is itself a valid
    IPv6 address, mirroring parse_target_info's legacy port-split convention.
    A non-decimal final group (such as a hex letter group) is part of a
    valid IPv6 address, not a port. Any other trailing ``:port`` on a host
    or IPv4 address is explicit.
    """
    if target.startswith("["):
        closing = target.find("]")
        if closing != -1 and closing + 1 < len(target) and target[closing + 1] == ":":
            return target[closing + 2:]
        return None
    if ":" not in target:
        return None
    host_part, _, port_part = target.rpartition(":")
    if _is_ipv6(target) and (not port_part.isdigit() or not _is_ipv6(host_part)):
        return None
    return port_part


@lru_cache(maxsize=1024)
def _affected_scope(target):
    """Classify an affected target as a full URL or a host with an optional explicit port."""
    try:
        info = parse_target_info(target)
    except ValueError:
        return None
    if "://" in target:
        normalized = _normalized_url(target)
        return ("url", normalized) if normalized is not None else None
    if not info.host:
        return None
    raw_port = _explicit_port_text(target)
    if raw_port is not None:
        try:
            port = int(raw_port)
        except ValueError:
            return None
        if not 1 <= port <= 65535 or info.port != port:
            return None
        return ("host", info.host.lower(), port)
    return ("host", info.host.lower(), info.port)


@lru_cache(maxsize=1024)
def _node_authority(url):
    """Return (lowercase host, effective port) for a node URL, or None if it is not a web URL."""
    normalized = _normalized_url(url)
    if normalized is None:
        return None
    parsed = urlsplit(normalized)
    if not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return (parsed.hostname.lower(), port if port is not None else _DEFAULT_PORTS.get(parsed.scheme.lower()))


def url_matches_affected(node_url, affected_urls):
    """Match a full node URL against raw finding targets.

    Full-URL targets match only the same normalized URL (scheme, host, port,
    and path). Host targets match any URL on that host; a host:port target
    matches only URLs whose effective port (explicit or scheme default)
    equals the target port.
    """
    if not isinstance(node_url, str) or not node_url:
        return False
    for target in affected_urls or []:
        if node_url == target:
            return True
        if not isinstance(target, str) or not target:
            continue
        scope = _affected_scope(target)
        if scope is None:
            continue
        if scope[0] == "url":
            if _normalized_url(node_url) == scope[1]:
                return True
            continue
        authority = _node_authority(node_url)
        if authority is not None and authority[0] == scope[1] and (scope[2] is None or authority[1] == scope[2]):
            return True
    return False


def pair_candidate(left, right, rule, witnesses, *, hotspot=False):
    members = sorted(set(left["finding_ids"] + right["finding_ids"]))
    metadata = {}
    for field, order in (
        ("severity", ["unknown", "informational", "low", "medium", "high", "critical"]),
        ("confidence", ["unknown", "low", "medium", "high"]),
        ("verification_status", ["unverified", "suspected", "confirmed"]),
    ):
        values = [item["metadata"].get(field) for item in (left, right)]
        metadata[field] = max((value for value in values if value in order), key=order.index, default="unknown")
    anchor = min((left["anchor"], right["anchor"]), key=["host", "url", "method", "operation"].index)
    candidate = {
        "id": identity("hotspot" if hotspot else rule, members),
        "kind": "hotspot" if hotspot else "chain",
        "rule_id": rule,
        "finding_ids": members,
        "finding_revisions": {**left["finding_revisions"], **right["finding_revisions"]},
        "result_generations": {**left.get("result_generations", {}), **right.get("result_generations", {})},
        "graph_revision": min(left["graph_revision"], right["graph_revision"]),
        "policy_version": left["policy_version"],
        "materialized_at": max(left["materialized_at"], right["materialized_at"]),
        "affected_urls": sorted(set(left["affected_urls"] + right["affected_urls"])),
        "context_urls": sorted(set(left["context_urls"] + right["context_urls"])),
        "vulnerability_types": sorted(set(left["vulnerability_types"] + right["vulnerability_types"])),
        "operation_ids": sorted(set(left.get("operation_ids", []) + right.get("operation_ids", []))),
        "anchor": anchor,
        "metadata": metadata,
        "hypothesis": False if hotspot else RULES[rule]["hypothesis"],
        "connectivity": (
            "anchored_flow" if rule in {"shared_flow", "shared_state", "response_to_sink"} else "association"
        ),
        "witnesses": witnesses[:10],
        "analysis_gaps": sorted(set(left["analysis_gaps"] + right["analysis_gaps"])),
        "missing_prerequisites": ["Validate attacker control, execution, and exploit composition"],
        "anchor_conflict": left["anchor_conflict"] or right["anchor_conflict"],
        "incomplete_path": left["incomplete_path"] or right["incomplete_path"],
        "follow_up": left["follow_up"] + right["follow_up"],
        "contexts_limited": left["contexts_limited"] or right["contexts_limited"],
    }
    ordered = sorted(witnesses, key=lambda witness: not bool(ui_origins(
        candidate | {"witnesses": [witness]}
    )))
    candidate["witnesses"] = ordered[:10]
    candidate.update(score(candidate))
    return candidate


def state_witnesses(candidate):
    reads, writes = {}, {}
    operations = set(candidate.get("operation_ids", []))
    for witness in candidate["witnesses"]:
        if witness.get("relation") != "flow" or not operations & {node["id"] for node in witness["nodes"]}:
            continue
        state = {node["id"] for node in witness["nodes"] if node.get("kind") in {"storage", "message"}}
        for step in witness["steps"]:
            if step["kind"] == "WRITES_TO" and step["target"] in state:
                writes.setdefault(step["target"], witness)
            if step["kind"] == "READS_FROM" and step["source"] in state:
                reads.setdefault(step["source"], witness)
    return reads, writes


def derive(left, neighbors, *, include_hotspots=True):
    """Bounded pairs; matching names/hosts alone never establish a chain."""
    results = {}
    if left.get("excluded"):
        return []
    left_reads, left_writes = state_witnesses(left)
    for right in neighbors:
        if right["id"] == left["id"] or right.get("excluded") or right["graph_revision"] != left["graph_revision"]:
            continue
        if left["anchor_conflict"] or right["anchor_conflict"]:
            continue
        flows = [w for item in (left, right) for w in item["witnesses"] if w.get("relation") == "flow"]
        shared_flows = [
            w
            for w in flows
            if set(left.get("operation_ids", [])) & {node["id"] for node in w["nodes"]}
            and set(right.get("operation_ids", [])) & {node["id"] for node in w["nodes"]}
        ]
        if shared_flows:
            candidate = pair_candidate(left, right, "shared_flow", shared_flows)
            results[candidate["id"]] = candidate
        # Same storage identity alone is insufficient: require actual write/read witnesses.
        right_reads, right_writes = state_witnesses(right)
        for writes, reads in ((left_writes, right_reads), (right_writes, left_reads)):
            shared = sorted(writes.keys() & reads.keys())
            if shared:
                state = shared[0]
                candidate = pair_candidate(left, right, "shared_state", [writes[state], reads[state]])
                results[candidate["id"]] = candidate
                break
        for owner, other in ((left, right), (right, left)):
            responses = [w for w in owner["witnesses"] if w.get("relation") == "response"]
            for response in responses:
                sources = {
                    step["source"]
                    for step in response["steps"]
                    if step["kind"] == "RESPONSE_FROM"
                    and any(
                        node.get("id") == step["target"] and url_matches_affected(node.get("url"), other["affected_urls"])
                        for node in response["nodes"]
                    )
                }
                matched = [
                    w
                    for w in flows
                    if w["nodes"]
                    and w["nodes"][0]["id"] in sources
                    and w["nodes"][0].get("role") == "source"
                    and w["nodes"][-1].get("role") == "sink"
                ]
                if matched:
                    candidate = pair_candidate(left, right, "response_to_sink", [response, *matched])
                    results[candidate["id"]] = candidate
        contexts = set(left["context_urls"]) & set(right["context_urls"])
        for owner, other in ((left, right), (right, left)):
            if (
                contexts
                and "configuration" in owner["vulnerability_types"]
                and set(other["vulnerability_types"]) & {"xss", "injection", "exposure"}
                and other.get("sink_ids")
            ):
                candidate = pair_candidate(left, right, "protection_gap", other["witnesses"])
                candidate["applicability_status"] = "unproven"
                candidate["association_reason"] = {
                    "configuration_finding_ids": owner["finding_ids"],
                    "related_finding_ids": other["finding_ids"],
                    "vulnerability_types": other["vulnerability_types"],
                    "shared_contexts": sorted(contexts),
                    "context_basis": (
                        "affected_resource" if set(owner["affected_urls"]) & set(other["affected_urls"])
                        else "shared_resource"
                    ),
                }
                candidate["missing_prerequisites"].append(
                    "Establish protection applicability and bypass; co-location is insufficient"
                )
                results[candidate["id"]] = candidate
        if set(left["vulnerability_types"]) & {"authentication", "access_control"} and set(
            right["vulnerability_types"]
        ) & {"authentication", "access_control"}:
            journeys = [
                w
                for item in (left, right)
                for w in item["witnesses"]
                if w.get("relation") == "journey"
                and any(url_matches_affected(node.get("url"), left["affected_urls"]) for node in w["nodes"])
                and any(url_matches_affected(node.get("url"), right["affected_urls"]) for node in w["nodes"])
            ]
            if journeys:
                candidate = pair_candidate(left, right, "navigation", journeys)
                candidate["missing_prerequisites"].append("Establish session continuity and privilege transitions")
                results[candidate["id"]] = candidate
    if include_hotspots:
        for key in left.get("hotspot_keys", left.get("association_keys", [])):
            members = [
                item
                for item in [*(item for item in neighbors if item["id"] != left["id"]), left]
                if not item.get("excluded")
                and item["graph_revision"] == left["graph_revision"]
                and key in item.get("hotspot_keys", item.get("association_keys", []))
            ]
            if candidate := aggregate_hotspot(key, members):
                results[candidate["id"]] = candidate
    return sorted(results.values(), key=lambda item: item["id"])


def aggregate_hotspot(key, members, *, limited=False):
    """Aggregate one indexed group independently of whichever member changed."""
    if not key.startswith(("url:", "node:")):
        return None
    members = sorted({item["id"]: item for item in members}.values(), key=lambda item: item["id"])
    if len(members) < 2:
        return None
    candidate = members[0]
    for member in members[1:]:
        candidate = pair_candidate(
            candidate, member, "shared_hotspot", candidate["witnesses"] + member["witnesses"], hotspot=True
        )
    candidate["id"] = identity("hotspot", key)
    candidate["shared_key"] = key
    direct = [
        member
        for member in members
        if (key.startswith("url:") and key[4:] in member["affected_urls"])
        or (key.startswith("node:") and key[5:] in member.get("operation_ids", []))
    ]
    candidate["association_basis"] = "direct" if len(direct) >= 2 else "contextual"
    candidate["direct_contributor_count"] = len(direct)
    candidate["contextual_contributor_count"] = len(members) - len(direct)
    witnesses = {identity(witness): witness for member in members for witness in member["witnesses"]}
    ordered = sorted(
        witnesses.values(),
        key=lambda witness: (
            not bool(ui_origins(candidate | {"witnesses": [witness]})),
            not any(node.get("id") == key[5:] or node.get("url") == key[4:] for node in witness.get("nodes", [])),
            identity(witness),
        ),
    )
    candidate["witnesses"] = ordered[:10]
    candidate["omitted_witness_count"] = max(0, len(ordered) - 10)
    candidate["follow_up"] = list({identity(call): call for member in members for call in member["follow_up"]}.values())
    candidate.update(score(candidate))
    candidate["contributing_finding_count"] = len(candidate["finding_ids"])
    if limited:
        candidate["contexts_limited"] = True
        candidate["analysis_gaps"].append("Hotspot membership limited to 100 contributing findings")
    return candidate
