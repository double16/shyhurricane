import base64
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from shyhurricane.graph.extract import extract
from shyhurricane.graph.query import GraphQuery, scope_predicate


class Store:
    def __init__(self, graph):
        self.graph = graph

    def read(self, statement, **parameters):
        if "inventory_dataset" in statement:
            return []
        if "CREATE (p:GraphInventoryReadPin" in statement:
            return [{"revision": 0}]
        if "RETURN p.id AS id" in statement:
            return [{"id": "pin"}]
        if "GraphInventoryGeneration" in statement:
            return []
        if "traversal:lookup-state" in statement:
            return [{"ready": False}]
        if "traversal:revision" in statement:
            return [{"revision": 0}]
        if "traversal:contexts" in statement:
            return [{"id": row["id"], "context_urls": []} for row in parameters["ids"]]
        if "traversal:seeds" in statement or "traversal:contextual" in statement:
            contextual = "traversal:contextual" in statement
            nodes = [
                node
                for node in self.graph.nodes.values()
                if node["id"] > parameters["after"]
                and (
                    parameters.get("url") in node.get("context_urls", [])
                    if contextual
                    else (node["id"] in parameters["ids"] or node.get("_logical_id") in parameters["ids"])
                    or (node["kind"] == "resource" and node["url"] == parameters.get("url"))
                )
            ]
            return [{"seed": node} for node in sorted(nodes, key=lambda node: node["id"])[: parameters["limit"]]]
        if "traversal:probe" in statement:
            backward = "(other:GraphEntity)-[r:RELATES]->(anchor)" in statement
            return [{"id": key, "found": any(
                edge["target" if backward else "source"] == key
                and (parameters["kinds"] is None or edge["kind"] in parameters["kinds"])
                for edge in self.graph.edges.values()
            )} for key in parameters["ids"]]
        if "traversal:frontier" in statement:
            backward = "(other:GraphEntity)-[r:RELATES]->(anchor)" in statement
            both = "(anchor)-[r:RELATES]-(other:GraphEntity)" in statement
            return [
                {"membership_id": edge["id"], "capture_id": self.graph.event["id"], "publication_id": None}
                for edge in sorted(self.graph.edges.values(), key=lambda edge: edge["id"])
                if edge["id"] > parameters["after"]
                and (
                    edge["target" if backward else "source"] in parameters["ids"]
                    or both
                    and edge["target"] in parameters["ids"]
                )
                and (parameters["kinds"] is None or edge["kind"] in parameters["kinds"])
            ][: parameters["limit"]]
        if "GraphEvidence" in statement:
            evidence = self.graph.evidence.get(parameters["id"])
            return [{"evidence": evidence}] if evidence else []
        if "AS membership_id" in statement:
            return [
                {"membership_id": edge["id"], "capture_id": self.graph.event["id"], "publication_id": None}
                for edge in self.graph.edges.values()
            ]
        if "AS node" in statement:
            return [{"node": self.graph.nodes[key]} for key in parameters["ids"] if key in self.graph.nodes]
        if "AS publication_id" in statement:
            return [
                {
                    "capture_id": owner["capture"],
                    "publication_id": owner["publication"],
                    "gaps": self.graph.gaps,
                    "observed_at": self.graph.event["observed_at"],
                }
                for owner in parameters["owners"]
            ]
        if "AS context_urls" in statement:
            return [{"id": owner["id"], "context_urls": []} for owner in parameters["contexts"]]
        return [
            {
                "source_id": edge["source"],
                "target_id": edge["target"],
                "relationship": edge,
            }
            for edge in self.graph.edges.values()
            if edge["id"] in parameters["ids"]
        ]


def test_dense_layered_flow_finds_shortest_witness_before_repeated_routes(event):
    from shyhurricane.graph.model import Projection

    graph = Projection(event())
    source = graph.node("symbol", "source", role="source")
    sink = graph.node("symbol", "sink", role="sink")
    layers = [[source]] + [[graph.node("symbol", f"layer-{layer}-{index}") for index in range(20)]
                          for layer in range(4)] + [[sink]]
    for previous, following in zip(layers, layers[1:]):
        for left in previous:
            for right in following:
                graph.fact(left, right, "FLOWS_TO", "fixture.flow")
    assert len(graph.nodes) == 82 and len(graph.edges) == 1240
    result = GraphQuery(Store(graph)).paths("example.com", source, end=sink, mode="flow")
    assert len(result["results"]) == 1 and len(result["results"][0]["steps"]) == 5
    assert not result["retrieval_truncated"]


@pytest.mark.parametrize("persistent", [False, True])
def test_document_context_switch_requires_an_explicit_persistent_storage_boundary(event, persistent):
    from shyhurricane.graph.model import Projection

    graph = Projection(event())
    source = graph.node("symbol", "source", role="source")
    storage = graph.node("storage", "shared", persistent_storage=persistent)
    sink = graph.node("symbol", "sink", role="sink")
    graph.fact(source, storage, "WRITES_TO", "fixture.write", context_capture_id="first-document")
    graph.fact(storage, sink, "READS_FROM", "fixture.read", context_capture_id="second-document")
    result = GraphQuery(Store(graph)).paths("example.com", source, end=sink, mode="flow")
    assert bool(result["results"]) is persistent


def test_normalized_capture_context_preserves_cdn_scope_and_evidence(event):
    graph = extract(
        event(url="https://cdn.example.net/main.js", mime="text/javascript"), javascript_runner=lambda *a: {}
    )
    store = Store(graph)
    for node in graph.nodes.values():
        node["context_owner_id"] = "context"
    original = store.read

    def read(statement, **parameters):
        rows = original(statement, **parameters)
        for row in rows:
            if "evidence" in row or "context_urls" in row:
                row["context_urls"] = ["https://example.com/form"]
            else:
                row["source_context_urls"] = ["https://example.com/form"]
                row["target_context_urls"] = ["https://example.com/form"]
        return rows

    store.read = read
    service = GraphQuery(store)
    result = service.elements("https://example.com/form", detail="full")
    assert result["results"]
    assert all(node["context_urls"] == ["https://example.com/form"] for node in result["results"])
    evidence_id = next(iter(graph.evidence))
    assert service.evidence(evidence_id)["context_urls"] == ["https://example.com/form"]


@pytest.mark.parametrize(
    "scope,url,expected",
    [
        ("example.com", "https://sub.example.com/a", True),
        ("example.com", "https://badexample.com/a", False),
        ("example.com:8443", "https://example.com/a", False),
        ("https://example.com/a", "https://example.com/abc", True),
        ("https://example.com/a", "http://example.com/a", False),
        ("[::1]:8080", "http://[::1]:8080/a", True),
        ("127.0.0.1", "http://127.0.0.1/", True),
        ("127.0.0.1", "http://127.0.0.1:8443/", True),
        ("127.0.0.1", "http://x.127.0.0.1/", False),
        ("127.0.0.1", "http://127.0.0.2/", False),
        ("127.0.0.1:8443", "http://127.0.0.1:8443/", True),
        ("127.0.0.1:8443", "http://127.0.0.1/", False),
        ("http://127.0.0.1/", "http://x.127.0.0.1/", False),
        ("[::1]", "http://[::1]/", True),
        ("[::1]", "http://[::1]:8443/", True),
        ("[::1]", "http://[0:0:0:0:0:0:0:1]/", True),
        ("[::1]", "http://[::2]/", False),
        ("[::1]", "https://example.com/", False),
    ],
)
def test_scope_boundaries(scope, url, expected):
    assert scope_predicate(scope)(url) is expected


@pytest.mark.parametrize(
    "scope", ["", "https://user:password@example.com", "ftp://example.com", "https://x/?q=1", "x:bad"]
)
def test_invalid_scopes(scope):
    with pytest.raises(ValueError):
        scope_predicate(scope)


def test_evidence_by_id_preserves_public_metadata_without_scope():
    evidence = {
        "id": "proof",
        "url": "https://cdn.other.test/script.js",
        "context_urls": ["https://unrelated.test/page"],
        "context_owner_id": "owner",
        "_publication_id": "publication",
        "snippet": "input -> sink",
    }
    store = MagicMock()
    store.read.return_value = [{"evidence": evidence, "analysis_details": '[{"status":"complete"}]'}]
    result = GraphQuery(store).evidence("proof")
    assert result == {
        "id": "proof",
        "url": evidence["url"],
        "context_urls": evidence["context_urls"],
        "snippet": "input -> sink",
        "analysis_summaries": [{"status": "complete"}],
    }
    assert store.read.call_args.kwargs["id"] == "proof"
    assert 0 < store.read.call_args.kwargs["timeout"] <= 30


def test_journeys_exclude_assets_and_return_evidence(event):
    graph = extract(event(body='<a href="/next">next</a><script src="/asset.js"></script>'))
    service = GraphQuery(Store(graph))
    result = service.paths("example.com", graph.url, end="https://example.com/next", mode="journey")
    assert len(result["results"]) == 1
    step = result["results"][0]["steps"][0]
    assert service.evidence(step["evidence_id"])["rule"] == "html.link"
    assert not service.paths("example.com", graph.url, end="https://example.com/asset.js", mode="journey")["results"]
    assert service.evidence("missing") is None
    assert service.paths("example.com", "missing")["analysis_gaps"]
    assert service.paths("example.com", graph.url, end="missing")["analysis_gaps"]


def test_flow_directions_filters_and_cycle_budgets(event, monkeypatch):
    graph = extract(event())
    source = graph.node("field", "input", role="source")
    mid = graph.node("symbol", "value")
    sink = graph.node("sink", "eval", role="sink")
    graph.fact(source, mid, "FLOWS_TO", "test")
    graph.fact(mid, sink, "CALL_ARGUMENT", "test")
    graph.fact(mid, source, "FLOWS_TO", "test")
    service = GraphQuery(Store(graph))
    assert service.paths("example.com", source, mode="flow")["results"]
    assert service.paths("example.com", sink, mode="flow", direction="backward")["results"]
    assert not service.paths("example.com", source, mode="flow", kinds=["NAVIGATES_TO"])["results"]
    assert service.paths("example.com", source, mode="flow", max_depth=1)["retrieval_truncated"]
    assert service.elements("example.com", kinds=["field"], role="source", url=graph.url)["results"][0]["id"] == source
    assert not service.elements("other.test")["results"]
    with pytest.raises(ValueError):
        service.paths("example.com", source, direction="sideways")
    with pytest.raises(ValueError):
        service.paths("example.com", source, max_depth=33)
    monkeypatch.setattr("shyhurricane.graph.query.MAX_ENTITIES", 1)
    assert service.elements("example.com")["retrieval_truncated"]


def test_relationship_filters_external_boundaries_and_result_cap(event, monkeypatch):
    graph = extract(event(body='<a href="https://other.test/">external</a><a href="/local">local</a>'))
    service = GraphQuery(Store(graph))
    assert len(service.paths("example.com", graph.url, kinds=["NAVIGATES_TO"])["results"]) == 2
    assert not service.elements("example.com", url="https://example.com/missing")["results"]
    monkeypatch.setattr("shyhurricane.graph.query.MAX_RESULTS", 1)
    assert service.elements("example.com")["retrieval_truncated"]
    assert service.paths("example.com", graph.url)["retrieval_truncated"]


def test_snapshot_hydration_uses_bounded_reads_and_reports_missing_generations(event):
    from shyhurricane.graph.model import Projection

    graph = Projection(event())
    source = graph.resource(graph.url)
    for index in range(501):
        target = graph.node("symbol", str(index))
        graph.fact(source, target, "FLOWS_TO", "test", location=str(index))
    store = Store(graph)
    original = store.read
    calls = []

    def read(statement, **parameters):
        calls.append(parameters)
        return original(statement, **parameters)

    store.read = read
    result = GraphQuery(store).snapshot("example.com")
    assert len(result[1]) == 501
    assert all(
        len(value) <= 500 for call in calls for key, value in call.items() if key in {"ids", "owners", "contexts"}
    )

    def missing(statement, **parameters):
        rows = original(statement, **parameters)
        return rows[1:] if "AS node" in statement else rows

    store.read = missing
    metadata = GraphQuery(store).snapshot("example.com")[2]
    assert metadata["retrieval_truncated"]
    assert "generation_unavailable" in metadata["truncation_reasons"]


def test_snapshot_hydration_time_budget_returns_explicit_incompleteness(event, monkeypatch):
    from shyhurricane.graph import query

    graph = extract(event(body='<a href="/next">next</a>'))
    store = Store(graph)
    references = store.read("AS membership_id")
    calls = 0

    def clock():
        nonlocal calls
        calls += 1
        return 0 if calls == 1 else 121

    monkeypatch.setattr(query.time, "monotonic", clock)
    rows, gaps, reasons = GraphQuery(store).hydrate(references)
    assert not rows and gaps and reasons == ["time_limit"]


def test_snapshot_hydration_subdivides_memory_errors_and_reports_terminal_records(event):
    from neo4j.exceptions import Neo4jError

    graph = extract(event(body='<a href="/a">a</a><a href="/b">b</a>'))
    store = Store(graph)
    read = store.read

    def memory_error():
        return Neo4jError._hydrate_neo4j(code="Neo.TransientError.General.MemoryPoolOutOfMemoryError", message="budget")

    def limited(statement, **parameters):
        if "ids" in parameters and len(parameters["ids"]) > 1:
            raise memory_error()
        return read(statement, **parameters)

    store.read = limited
    result = GraphQuery(store).snapshot("example.com")
    assert len(result[1]) == len(graph.edges) and not result[2]["retrieval_truncated"]

    def blocked(statement, **parameters):
        if "AS node" in statement:
            raise memory_error()
        return read(statement, **parameters)

    store.read = blocked
    metadata = GraphQuery(store).snapshot("example.com")[2]
    assert metadata["retrieval_truncated"] and metadata["truncation_reasons"] == ["memory_limit"]

    def other_error(statement, **parameters):
        if "AS node" in statement:
            raise Neo4jError._hydrate_neo4j(code="Neo.ClientError.Statement.SyntaxError", message="syntax")
        return read(statement, **parameters)

    store.read = other_error
    with pytest.raises(Neo4jError):
        GraphQuery(store).snapshot("example.com")


def test_library_analysis_metadata_is_exposed_in_queries_and_evidence(event):
    import json

    graph = extract(event(body='<a href="/next">next</a>'))
    analysis = [{"library": "Fixture", "mode": "summary", "omitted_nodes": 100}]

    class AnalysisStore(Store):
        def read(self, statement, **parameters):
            rows = super().read(statement, **parameters)
            if "AS analysis_details" in statement:
                for row in rows:
                    row["analysis_details"] = json.dumps(analysis)
            return rows

    service = GraphQuery(AnalysisStore(graph))
    assert service.snapshot("example.com")[2]["analysis_summaries"] == analysis
    proof = next(iter(graph.evidence))
    assert service.evidence(proof)["analysis_summaries"] == analysis


def test_endpoint_overview_uses_captured_http_fields_and_resource_identity(event):
    graph = extract(
        event(
            url="https://example.com/submit?product=1",
            method="POST",
            request_headers={"Content-Type": "application/json"},
            request_body='{"quantity": 2}',
            body='<a href="/next">next</a>',
        )
    )
    service = GraphQuery(Store(graph))
    (endpoint,) = service.endpoints("example.com", detail="summary", url=graph.url, method="post")["results"]
    assert endpoint["capture_status"] == "captured" and endpoint["method"] == "POST"
    assert {node["name"] for node in endpoint["inputs"]["examples"]} == {"product", "quantity"}
    assert {item["name"] for item in endpoint["sources"]["examples"]} == {"product", "a"}
    assert endpoint["sinks"]["examples"][0]["name"] == "quantity"
    assert endpoint["scripts"]["follow_up"] == []
    (referenced,) = service.endpoints("example.com", detail="summary", url="https://example.com/next")["results"]
    assert referenced["capture_status"] == "referenced"
    assert not service.paths("example.com", endpoint["id"], mode="flow")["results"]


def test_form_response_backward_trace_and_evidence(event, javascript_runner):
    fixture = Path("src/docker/unix_command/graph-analysis/test/dataFlow.js").read_text()
    url = "https://graph-test.invalid/resources/js/dataFlow.js"
    graph = extract(event(url=url, body=fixture, mime="text/javascript"), javascript_runner=javascript_runner)
    sink = next(node for node in graph.nodes.values() if node["kind"] == "sink" and node["name"] == ".innerHTML")
    service = GraphQuery(Store(graph))
    result = service.paths(url, sink["id"], direction="backward", mode="flow", max_depth=8)
    assert result["resolved_start_ids"] == [sink["id"]]
    assert result["results"] and not result["retrieval_truncated"]
    assert any(path["nodes"][-1]["name"] == "res.text" for path in result["results"])
    for path in result["results"]:
        assert len(path["steps"]) <= 8
        for step in path["steps"]:
            assert service.evidence(step["evidence_id"])["snippet"]
    form_data = next(node for node in graph.nodes.values() if node["kind"] == "result" and node["name"] == "FormData")
    assert not service.paths(url, form_data["id"], end=sink["id"], mode="flow")["results"]


def test_forms_reach_request_but_not_response_and_named_reads_are_isolated(event, javascript_runner):
    from shyhurricane.graph.links import LinkPlanner

    source = """<form id="one" action="/submit" method="POST">
      <input name="name"><input name="secret"><input name="disabled" disabled>
      <fieldset disabled><input name="fieldset"></fieldset>
      <input><input name="wrong" form="two"></form>
      <input name="external" form="one"><form id="two"><input name="other"></form>
      <script>
      const form=document.getElementById('one');
      form.addEventListener('submit',function(e){
        const data=new FormData(this);
        eval(data.get('name'));
        fetch(this.getAttribute('action'),{method:this.getAttribute('method'),body:new URLSearchParams(data)})
          .then(response=>response.text()).then(text=>document.body.innerHTML=text);
      });
      </script>"""
    graph = extract(event(body=source), javascript_runner=javascript_runner)
    store = MagicMock()
    store.read.return_value = []
    links = LinkPlanner(store, graph).plan()
    graph.edges.update(links)
    service = GraphQuery(Store(graph))
    request = next(node for node in graph.nodes.values() if node.get("form_request"))
    sink = next(
        node for node in graph.nodes.values() if node["kind"] == "sink" and node["name"] == "document.body.innerHTML"
    )
    named = next(node for node in graph.nodes.values() if node.get("form_field") == "name")
    controls = {node.get("field_name"): node for node in graph.nodes.values() if node.get("html_tag") == "input"}
    for name in ("name", "secret", "external"):
        assert service.paths("example.com", controls[name]["id"], end=request["id"], mode="flow")["results"]
        assert not service.paths("example.com", controls[name]["id"], end=sink["id"], mode="flow")["results"]
    for name in ("disabled", "fieldset", "wrong", "other"):
        assert not service.paths("example.com", controls[name]["id"], end=request["id"], mode="flow")["results"]
    assert service.paths("example.com", controls["name"]["id"], end=named["id"], mode="flow")["results"]
    assert not service.paths("example.com", controls["secret"]["id"], end=named["id"], mode="flow")["results"]
    destination = next(
        node
        for node in graph.nodes.values()
        if node.get("url") == "https://example.com/submit" and node.get("method") == "POST"
    )
    assert any(
        edge["source"] == request["id"] and edge["target"] == destination["id"] and edge["kind"] == "REQUESTS"
        for edge in links.values()
    )
    assert service.paths("example.com", sink["id"], direction="backward", mode="flow")["results"]


def test_async_module_reexports_preserve_parameter_and_return_paths(event, javascript_runner, graph_paths):
    from shyhurricane.graph.artifacts import ArtifactStore
    from shyhurricane.graph.links import LinkPlanner

    source_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/api.js", "src/barrel.js", "src/main.js"],
            "sourcesContent": [
                "export async function identity(value){return value;} export function safe(value){return 'safe';}",
                "export {identity as pass, safe} from './api.js';",
                "import * as api from './barrel.js'; const pass=api.pass; "
                "async function run(){eval(await pass(location.hash));}"
                "import {safe} from './barrel.js'; document.body.innerHTML=safe(location.hash);",
            ],
        }
    )
    artifacts = ArtifactStore("db")
    graph = extract(
        event(url="https://example.com/bundle.js", mime="text/javascript",
              body="//# sourceMappingURL=data:application/json;base64," +
              base64.b64encode(source_map.encode()).decode()),
        artifacts, javascript_runner=javascript_runner,
    )
    artifacts.close()
    store = MagicMock()
    store.read.return_value = []
    graph.edges.update(LinkPlanner(store, graph).plan())
    service = GraphQuery(Store(graph))
    source = next(node for node in graph.nodes.values() if node["name"] == "location.hash")
    sink = next(node for node in graph.nodes.values() if node["name"] == "eval" and node.get("role") == "sink")
    constant = next(
        node
        for node in graph.nodes.values()
        if node["name"] == "document.body.innerHTML" and node.get("role") == "sink"
    )
    assert service.paths("example.com", source["id"], end=sink["id"], mode="flow", max_depth=32)["results"]
    assert not service.paths("example.com", source["id"], end=constant["id"], mode="flow", max_depth=32)["results"]


def test_no_path_diagnostics_distinguish_missing_edges_and_missing_sources(event):
    graph = extract(
        event(body="<script>document.body.innerHTML='safe'</script>"),
        javascript_runner=lambda *args: {"nodes": [{"id": "sink", "kind": "sink", "role": "sink", "name": "html"}]},
    )
    sink = next(node for node in graph.nodes.values() if node.get("role") == "sink")
    result = GraphQuery(Store(graph)).paths("example.com", sink["id"], direction="backward", mode="flow")
    assert "Selected seeds have no incoming flow edges" in result["analysis_gaps"]
    assert any("No source operations" in gap for gap in result["analysis_gaps"])
    assert any("limits were not reached" in gap for gap in result["analysis_gaps"])


def test_flow_diagnostics_preserve_scope_and_report_depth_limits(monkeypatch):
    nodes = {
        "source": {"id": "source", "kind": "value", "url": "https://example.com/a", "role": "source"},
        "boundary": {"id": "boundary", "kind": "value", "url": "https://other.test/b"},
        "sink": {"id": "sink", "kind": "sink", "url": "https://example.com/c", "role": "sink"},
    }
    edges = [
        {"id": "first", "source": "source", "target": "boundary", "kind": "FLOWS_TO"},
        {"id": "second", "source": "boundary", "target": "sink", "kind": "FLOWS_TO"},
    ]
    from types import SimpleNamespace

    graph = SimpleNamespace(
        nodes=nodes, edges={edge["id"]: edge for edge in edges}, event={"id": "capture", "observed_at": 0}, gaps=[]
    )
    service = GraphQuery(Store(graph))
    scoped = service.paths("example.com", "source", mode="flow")
    assert not scoped["results"]
    assert any("scope boundary" in gap for gap in scoped["analysis_gaps"])
    assert not scoped["retrieval_truncated"]
    nodes["boundary"]["url"] = "https://example.com/b"
    limited = service.paths("example.com", "source", mode="flow", max_depth=1)
    assert limited["truncation_reasons"] == ["depth_limit"]
    assert any("traversal was truncated" in gap for gap in limited["analysis_gaps"])
    assert service.paths("example.com", "source", mode="flow", max_depth=2)["results"]


@pytest.mark.parametrize(
    "role,context",
    [(None, None), ("source", None), (None, "https://EXAMPLE.com/form"), ("sink", "https://example.com/form")],
)
def test_elements_push_filters_into_membership_selection(event, role, context):
    graph = extract(event(body='<input name="value">'))
    store = Store(graph)
    read = store.read
    calls = []

    def record(statement, **parameters):
        calls.append((statement, parameters))
        return read(statement, **parameters)

    store.read = record
    GraphQuery(store).elements("example.com", role=role, context_url=context)
    statement, parameters = next(call for call in calls if "AS membership_id" in call[0])
    assert parameters["role"] == role
    assert parameters["context_url"] == ("https://example.com/form" if context else None)
    if role is not None or context is not None:
        assert statement.index("any(n IN [a,b]") < statement.index("ORDER BY r.id LIMIT")
        assert "($role IS NULL OR n.role=$role)" in statement
        assert "n.url=$context_url" in statement
        assert "coalesce(p.context_urls,archive.context_urls,owner.context_urls,[])" in statement
    else:
        assert "any(n IN [a,b]" not in statement


@pytest.fixture
def hydration_graph(event):
    from shyhurricane.graph.model import Projection

    graph = Projection(event())
    source = graph.node("symbol", "source", capture_id=graph.event["id"], context_owner_id="context")
    target = graph.node("symbol", "target", capture_id=graph.event["id"], context_owner_id="context")
    for index in range(501):
        graph.fact(source, target, "FLOWS_TO", "test", location=str(index))
    return graph


@pytest.mark.parametrize("log_level", ["DEBUG", "INFO"])
def test_hydration_completes_windows_in_order_and_reuses_dependencies(hydration_graph, caplog, log_level):
    graph = hydration_graph
    store = Store(graph)
    references = store.read("AS membership_id")
    original = store.read
    calls = []

    def record(statement, **parameters):
        calls.append((statement, parameters))
        return list(reversed(original(statement, **parameters)))

    store.read = record
    with caplog.at_level(log_level, logger="shyhurricane.graph.query"):
        rows, gaps, reasons = GraphQuery(store).hydrate(references)
    assert [row["relationship"]["id"] for row in rows] == [ref["membership_id"] for ref in references]
    assert not gaps and not reasons
    assert sum("AS source_id" in query for query, _ in calls) == 2
    for marker in ("AS node", "AS publication_id", "AS context_urls"):
        assert sum(marker in query for query, _ in calls) == 1
    assert all(0 < values["timeout"] <= 30 for _, values in calls)
    assert "stage=relationships batch=" not in caplog.text
    assert ("batches=5 rows=505" in caplog.text) == (log_level == "DEBUG")
    assert ("selected=501 completed=501" in caplog.text) == (log_level == "DEBUG")
    assert "USING INDEX SEEK r:RELATES(id)" in calls[0][0]
    assert "WHERE r.id IN $ids" in calls[0][0]


def test_hydration_retains_completed_window_when_budget_expires(hydration_graph, monkeypatch, caplog):
    from shyhurricane.graph import query

    store = Store(hydration_graph)
    references = store.read("AS membership_id")
    original = store.read
    now = 0

    def read(statement, **parameters):
        nonlocal now
        rows = original(statement, **parameters)
        if "AS context_urls" in statement:
            now = 121
        return rows

    monkeypatch.setattr(query.time, "monotonic", lambda: now)
    store.read = read
    with caplog.at_level("WARNING", logger=query.__name__):
        rows, gaps, reasons = GraphQuery(store).hydrate(references)
    assert len(rows) == 500
    assert reasons == ["time_limit"] and gaps == ["Snapshot hydration budget reached"]
    assert "selected=501 completed=500" in caplog.text


@pytest.mark.parametrize("stage", ["AS node", "AS publication_id", "AS context_urls", "AS source_id"])
def test_hydration_reports_missing_dependencies_without_dangling_records(hydration_graph, stage):
    store = Store(hydration_graph)
    references = store.read("AS membership_id")
    read = store.read

    def missing(statement, **parameters):
        return [] if stage in statement else read(statement, **parameters)

    store.read = missing
    rows, gaps, reasons = GraphQuery(store).hydrate(references)
    assert not rows and gaps and reasons == ["generation_unavailable"]


def test_hydration_passes_remaining_timeout_and_stops_after_transaction_expiry(hydration_graph, monkeypatch):
    from neo4j.exceptions import Neo4jError

    from shyhurricane.graph import query

    store = Store(hydration_graph)
    references = store.read("AS membership_id")
    now = 0
    calls = []

    def clock():
        nonlocal now
        if now == 0:
            now = 110
            return 0
        return now

    def expire(statement, **parameters):
        nonlocal now
        calls.append(parameters)
        assert parameters["timeout"] == 5
        now = 121
        raise Neo4jError._hydrate_neo4j(
            code="Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration", message="deadline"
        )

    monkeypatch.setattr(query.time, "monotonic", clock)
    store.read = expire
    rows, gaps, reasons = GraphQuery(store).hydrate(references)
    assert not rows and gaps and reasons == ["time_limit"]
    assert len(calls) == 1


def test_hydration_reports_memory_and_missing_generation_together(hydration_graph):
    from neo4j.exceptions import Neo4jError

    store = Store(hydration_graph)
    references = store.read("AS membership_id")
    read = store.read
    blocked = references[0]["membership_id"]
    absent = references[1]["membership_id"]

    def limited(statement, **parameters):
        if "AS source_id" in statement and blocked in parameters["ids"]:
            raise Neo4jError._hydrate_neo4j(
                code="Neo.TransientError.General.MemoryPoolOutOfMemoryError", message="oversized record"
            )
        rows = read(statement, **parameters)
        if "AS source_id" in statement:
            rows = [row for row in rows if row["relationship"]["id"] != absent]
        return rows

    store.read = limited
    rows, gaps, reasons = GraphQuery(store).hydrate(references)
    assert len(rows) == 499
    assert reasons == ["memory_limit", "generation_unavailable"] and len(gaps) == 2


def test_hydration_does_not_start_a_read_below_server_timeout_resolution(hydration_graph, monkeypatch):
    from shyhurricane.graph import query

    store = Store(hydration_graph)
    references = store.read("AS membership_id")
    ticks = iter([0, 119.9995, 119.9995])
    monkeypatch.setattr(query.time, "monotonic", lambda: next(ticks, 120))
    store.read = MagicMock(side_effect=AssertionError("No read should start with less than a millisecond"))
    rows, _, reasons = GraphQuery(store).hydrate(references)
    assert not rows and reasons == ["time_limit"]
    store.read.assert_not_called()


def test_compressed_edges_are_visible_in_flow_traces_and_evidence_but_not_journeys(event):
    graph = extract(event(url="https://example.com/app.js", mime="text/javascript"), javascript_runner=lambda *args: {})
    source = graph.node("symbol", "input", name="input", role="source", url=graph.url)
    sink = graph.node("symbol", "output", name="eval", role="sink", url=graph.url)
    edge = graph.fact(
        source, sink, "SUMMARIZED_FLOW", "js.size-summary", classification="statically_inferred",
        original_hops=25, endpoint_locations=["1:0", "25:0"], witness=["input -> output"],
        summary_notice="Intermediate operations omitted; runtime execution is unproven",
    )
    service = GraphQuery(Store(graph))
    paths = service.paths("example.com", source, end=sink, mode="flow", detail="compact")["results"]
    step = paths[0]["steps"][0]
    assert step["kind"] == "SUMMARIZED_FLOW"
    assert step["original_hops"] == 25
    assert "omitted" in step["summary_notice"]
    assert "witness" not in step
    full = service.paths("example.com", source, end=sink, mode="flow", detail="full")["results"]
    assert full[0]["steps"][0]["witness"] == ["input -> output"]
    proof = service.evidence(graph.edges[edge]["evidence_id"])
    assert proof["original_hops"] == 25
    assert proof["classification"] == "statically_inferred"
    assert not service.paths("example.com", source, end=sink, mode="journey")["results"]


def test_interrupted_frontier_is_unknown_and_pending_is_retained(event, monkeypatch):
    from shyhurricane.graph.traversal import TraversalSnapshot

    graph = extract(event(body="<form><input name='q'></form>"))
    service = GraphQuery(Store(graph))
    reader = TraversalSnapshot(service, "example.com")
    reader.lookup(list(graph.nodes))
    key = next(iter(reader.nodes))

    def interrupted(*args, **kwargs):
        reader.limit("time_limit")
        return {}

    monkeypatch.setattr(reader, "load", interrupted)
    reader.expand([key], "forward", None)
    assert key not in reader.adjacent
    reader.metadata["truncation_reasons"].clear()
    reader.metadata["retrieval_truncated"] = False
    monkeypatch.setattr(reader, "read", lambda *args, **kwargs: interrupted() or [])
    reader.probe([key], "forward", None)
    assert key not in reader.probes


def test_probes_batch_anchors_and_preserve_direction_and_kind(event):
    from shyhurricane.graph.model import Projection
    from shyhurricane.graph.traversal import TraversalSnapshot

    graph = Projection(event())
    nodes = [graph.node("symbol", f"node-{index}") for index in range(1001)]
    graph.fact(nodes[0], nodes[1], "FLOWS_TO", "fixture")
    store = Store(graph)
    service = GraphQuery(store)
    reader = TraversalSnapshot(service, "example.com")
    reader.cache_nodes(graph.nodes.values())
    before = service.budget.reads
    reader.probe(nodes, "forward", {"FLOWS_TO"})
    assert service.budget.reads - before == 3
    assert reader.probes[nodes[0]] and not reader.probes[nodes[1]]
    reader.probe(nodes, "backward", {"FLOWS_TO"})
    assert reader.probes[nodes[1]] and not reader.probes[nodes[0]]
    reader.probe(nodes, "forward", {"LOADS"})
    assert not any(reader.probes.values())
