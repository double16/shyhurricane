import json
import sqlite3
from unittest.mock import Mock

import pytest

from haystack import Document
from haystack.dataclasses import ChatMessage, SparseEmbedding
from haystack_integrations.components.retrievers.qdrant import QdrantHybridRetriever
from haystack_integrations.document_stores.qdrant import QdrantDocumentStore
from haystack_integrations.document_stores.qdrant.converters import convert_id
from qdrant_client.http import models as qm
from qdrant_client.local.persistence import CollectionPersistence

from shyhurricane import retrieval_pipeline as rp


def test_query_clamps_defaults_and_filters_targets():
    result = rp.Query().run("find xss", max_results=5000, targets=["", "example.com"], filters=None)

    assert result["text"] == "find xss"
    assert result["max_results"] == 1000
    assert result["targets"] == ["example.com"]
    assert result["filters"] == {}
    assert result["doc_types"] == []


def test_combine_docs_sorts_and_boosts_requested_doc_types():
    docs = [
        Document(content="a", meta={"type": "network", "timestamp_float": 2}, score=0.6),
        Document(content="b", meta={"type": "content", "timestamp_float": 1}, score=0.2),
        Document(content="c", meta={"type": "content", "timestamp_float": 3}, score=0.1),
    ]

    result = rp.CombineDocs(["content", "network"]).run(doc_types=["content"], content=docs[:2], network=docs[2:])

    assert [doc.content for doc in result["documents"]] == ["b", "c", "a"]
    assert [doc.score for doc in result["documents"]] == [2.0, 1.0, 0.6]
    assert [doc.score for doc in docs] == [0.6, 0.2, 0.1]


def test_trace_docs_writes_debug_markdown(tmp_path):
    file = tmp_path / "trace.md"

    rp.TraceDocs(file).run(
        query="q",
        expanded_queries=["q1", "q2"],
        documents=[Document(content="body" * 400, meta={"url": "https://example.com"}, score=0.5)],
    )

    text = file.read_text()
    assert "# Q: q" in text
    assert "- q1" in text
    assert "https://example.com" in text
    assert "Score: 0.5" in text


def test_vuln_type_parser_accepts_json_iterables_and_ignores_invalid():
    result = rp.VulnTypeParser().run(['["SQL Injection", "XSS"]', '{"bad": "object"}', "not-json"])

    assert result["vuln_types"] == {"sql_injection", "xss"}


def make_expander(pipeline):
    expander = object.__new__(rp.QueryExpander)
    expander.query_expansion_prompt = "prompt"
    expander.doc_type = "nl"
    expander.number = 3
    expander.include_original_query = True
    expander.pipeline = pipeline
    expander.target_placeholders = rp.QueryExpander.target_placeholders
    return expander


class ExpanderPipeline:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def run(self, data):
        self.calls.append(data)
        return {"llm": {"replies": [self.replies.pop(0) if self.replies else ""]}}


@pytest.mark.ollama
@pytest.mark.usefixtures("bounded_ollama_generation")
def test_query_expander_static_and_live_results_apply_targets():
    from shyhurricane.generator_config import GeneratorConfig

    expander = rp.QueryExpander(GeneratorConfig().apply_summarizing_default(), temperature=0)
    try:
        result = expander.run("Find XSS on example.com", targets=["target.local"], vuln_types=["xss"])
        assert result["queries"][0] == "Find XSS on target.local"
        assert all("example.com" not in query for query in result["queries"])
        assert len(result["queries"]) > 1
    finally:
        expander.pipeline.get_component("llm").close()



class Warmable:
    def __init__(self, key, values=None, exc=None):
        self.key = key
        self.values = list(values or [])
        self.exc = exc
        self.warmed = False

    def warm_up(self):
        self.warmed = True

    def run(self, query):
        if self.exc:
            raise self.exc
        return {self.key: self.values.pop(0) if self.values else query}


class Retriever:
    def __init__(self):
        self.calls = []

    def run(self, **kwargs):
        self.calls.append(kwargs)
        docs = [
            Document(content="a", id="same", meta={"url": "https://example.com/a", "timestamp_float": 1}, score=0.4),
            Document(content="b", id="same", meta={"url": "https://example.com/a", "timestamp_float": 2}, score=0.9),
            Document(content="c", id="other", meta={"url": "https://example.com/c", "timestamp_float": 3}, score=0.2),
        ]
        return {"documents": docs}


def test_multi_query_retriever_warms_deduplicates_and_reports_progress():
    embedder = Warmable("embedding", [[1], [2]])
    sparse = Warmable("sparse_embedding", ["s1", "s2"])
    retriever = Retriever()
    messages = []
    component = rp.MultiQueryChromaRetriever("content", embedder, sparse, retriever)

    component.warm_up()
    result = component.run(["q1", "q2"], top_k=5000, filters={"field": "value"}, progress_callback=messages.append)

    assert embedder.warmed is True
    assert sparse.warmed is True
    assert len(result["documents"]) == 2
    assert [call["top_k"] for call in retriever.calls] == [1000, 1000]
    assert messages == ["Querying content: q1", "Querying content: q2"]


def test_multi_query_retriever_applies_collection_candidate_filter_before_top_k():
    retriever = Retriever()
    component = rp.MultiQueryChromaRetriever(
        "html", Warmable("embedding"), Warmable("sparse_embedding"), retriever, collection="html_256",
    )
    native = qm.Filter(must=[qm.HasIdCondition(has_id=[1])])
    component.run(["query"], 10, filters={"predicate_filters": {"html_256": native}})
    assert retriever.calls[0]["filters"] is native
    assert retriever.calls[0]["top_k"] == 10
    retriever.calls.clear()
    for filters in [{}, {"html_256": qm.Filter(must=[qm.HasIdCondition(has_id=[])])}]:
        assert component.run(["query"], 10, filters={"predicate_filters": filters}) == {"documents": []}
    assert retriever.calls == []


def test_candidate_id_filter_restricts_real_qdrant_hybrid_ranking(tmp_path, monkeypatch):
    # Avoid Qdrant's unclosed fallback probe; Python 3.11+ exposes SQLite's thread-safety mode.
    monkeypatch.setattr(CollectionPersistence, "CHECK_SAME_THREAD", sqlite3.threadsafety != 3)
    sparse = SparseEmbedding(indices=[1], values=[1.0])
    store = QdrantDocumentStore(
        path=str(tmp_path), index="html_256", embedding_dim=2, use_sparse_embeddings=True,
    )
    try:
        store.write_documents([
            Document(id="excluded", content="top semantic match", embedding=[1.0, 0.0], sparse_embedding=sparse,
                     meta={"url": "https://other.test/"}),
            Document(id="allowed", content="allowed match", embedding=[0.0, 1.0], sparse_embedding=sparse,
                     meta={"url": "https://example.com/"}),
        ])
        component = rp.MultiQueryChromaRetriever(
            "html", Warmable("embedding", [[1.0, 0.0]]), Warmable("sparse_embedding", [sparse]),
            QdrantHybridRetriever(document_store=store), collection="html_256",
        )
        native = qm.Filter(must=[qm.HasIdCondition(has_id=[convert_id("allowed")])])
        result = component.run(["query"], 1, filters={"predicate_filters": {"html_256": native}})
        assert [document.id for document in result["documents"]] == ["allowed"]
    finally:
        store.close()


def test_chat_message_helpers_filter_merge_and_wrap(caplog):
    system = [ChatMessage.from_system("system")]
    memories = [ChatMessage.from_user("memory")]
    query = [ChatMessage.from_user("query")]

    merged = rp.ChatPromptTemplateBuilder(system).run(memories, query)["messages"]
    filtered = rp.ChatMessageFilter().run(merged + [ChatMessage.from_assistant("")])["messages"]
    wrapped = rp.ChatMessageToListAdapter().run(query[0])["values"]

    rp.ChatMessageLogger("label").run(filtered)
    rp.ChatMessageLogger("label").run([])

    assert merged == system + memories + query
    assert filtered == merged + [ChatMessage.from_assistant("")]
    assert wrapped == [query[0]]


def test_query_expander_number_one_and_retriever_error_path():
    expander = make_expander(ExpanderPipeline([]))
    expander.number = 1

    assert expander.run("original", targets=["example.com"], vuln_types=["xss"]) == {"queries": ["original"]}

    component = rp.MultiQueryChromaRetriever(
        "content",
        Warmable("embedding", exc=RuntimeError("embed failed")),
        Warmable("sparse_embedding"),
        Retriever(),
    )

    assert component.run(["q"], top_k=0)["documents"] == []


def test_build_document_and_website_context_pipelines_are_wired(monkeypatch):
    class Pipe:
        def __init__(self):
            self.components = {}
            self.connections = []

        def add_component(self, name, component):
            self.components[name] = component

        def connect(self, left, right):
            self.connections.append((left, right))

    class Config:
        def __init__(self):
            self.created_text = []

        def create_generator(self, **kwargs):
            return ("generator", kwargs)

        def create_sparse_text_embedder(self, model):
            return "sparse"

        def create_text_embedder(self, model):
            self.created_text.append(model)
            return Warmable("embedding")

    class Store:
        pass

    monkeypatch.setattr(rp, "Pipeline", Pipe)
    monkeypatch.setattr(rp, "QdrantHybridRetriever", lambda document_store: ("retriever", document_store))
    monkeypatch.setattr(rp, "create_qdrant_document_store", lambda **kwargs: Store())
    monkeypatch.setattr(rp, "QueryExpander", lambda *args, **kwargs: ("expander", kwargs))

    import asyncio

    pipe, retrievers, stores = asyncio.run(rp.build_document_pipeline("db", Config()))
    website = rp.build_website_context_pipeline(Config())

    assert {"combine", "query", "vuln_type_prompt", "vuln_type_llm", "vuln_type_parser", "query_expander"}.issubset(
        pipe.components)
    assert retrievers
    assert stores
    assert any(left == "query.max_results" and right.endswith(".top_k") for left, right in pipe.connections)
    assert {"builder", "llm"} == set(website.components)
    assert ("builder", "llm") in website.connections


@pytest.fixture
def expansion_factory(monkeypatch):
    def create(replies, **options):
        pipeline = Mock()
        pipeline.run.side_effect = [{"llm": {"replies": reply}} for reply in replies]
        config = Mock()
        monkeypatch.setattr(rp, "Pipeline", lambda: pipeline)
        expander = rp.QueryExpander(config, number=3, **options)
        return expander, pipeline, config

    return create


def test_expansion_retries_with_remaining_budget_and_filters_echoes(expansion_factory):
    expander, pipeline, config = expansion_factory([
        [json.dumps({"queries": [" original ", " first ", "first", " "]})],
        [json.dumps({"queries": ["second", "third"]})],
    ])

    result = expander.run("original", targets=[], vuln_types=[])

    assert result["queries"][0] == "original"
    assert set(result["queries"][1:]) == {"first", "second", "third"}
    assert [call.args[0]["builder"]["number"] for call in pipeline.run.call_args_list] == [3, 2]
    pipeline.remove_component.assert_called_once_with("llm")
    pipeline.remove_component.return_value.close.assert_called_once_with()
    assert config.create_generator.call_args.kwargs["response_schema"].model_json_schema()[
        "properties"]["queries"]["maxItems"] == 2


@pytest.mark.parametrize("replies", [[[], []], [[""], [""]], [['{"queries": []}'], ['{"queries": []}']]])
def test_expansion_empty_replies_exhaust_retries(expansion_factory, replies):
    expander, pipeline, _ = expansion_factory(replies, include_original_query=False)

    assert expander.run("original", targets=[], vuln_types=[]) == {"queries": []}
    assert pipeline.run.call_count == 2


def test_expansion_static_assets_and_target_replacement(expansion_factory, monkeypatch, tmp_path):
    asset_dir = tmp_path / "assets" / "query"
    asset_dir.mkdir(parents=True)
    (asset_dir / "xss_nl.yaml").write_text(
        'queries:\n  - "example.com/path"\n  - "{NETLOC}/api"\n  - "unscoped"\n'
    )
    monkeypatch.setattr(rp, "__file__", str(tmp_path / "retrieval_pipeline.py"))
    expander, pipeline, _ = expansion_factory([[], []], prompt="{{ query }} {{ number }}",
                                             include_original_query=False)

    result = expander.run("original", targets=["target.local", "example.com"], vuln_types=["missing", "xss"])

    assert set(result["queries"]) == {
        "target.local/path", "example.com/path", "target.local/api", "example.com/api", "unscoped",
    }
    assert [call.args[0]["builder"]["number"] for call in pipeline.run.call_args_list] == [3, 3]


def _static_expansion(expansion_factory, monkeypatch, tmp_path, queries, targets):
    asset_dir = tmp_path / "assets" / "query"
    asset_dir.mkdir(parents=True)
    lines = ["queries:"] + [f"  - {json.dumps(query)}" for query in queries]
    (asset_dir / "xss_nl.yaml").write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(rp, "__file__", str(tmp_path / "retrieval_pipeline.py"))
    expander, _, _ = expansion_factory([[], []], prompt="{{ query }} {{ number }}", include_original_query=False)
    return expander.run("original", targets=targets, vuln_types=["xss"])["queries"]


@pytest.mark.parametrize(
    ("query", "targets", "expected"),
    [
        ("example.com and {NETLOC}", ["target.local"], ["target.local and target.local"]),
        (
            "example.com/{NETLOC}",
            ["target.local", "example.com"],
            ["target.local/target.local", "example.com/example.com"],
        ),
        (
            "example.com example.com {NETLOC} {NETLOC}",
            ["target.local"],
            ["target.local target.local target.local target.local"],
        ),
        (
            "example.com/path",
            ["target.local", "target.local:8000"],
            ["target.local/path", "target.local:8000/path"],
        ),
        (
            "{NETLOC}/api",
            ["target.local", "target.local:8000"],
            ["target.local/api", "target.local:8000/api"],
        ),
        ("unscoped", ["target.local", "target.local:8000"], ["unscoped"]),
    ],
)
def test_expansion_target_substitution_replaces_all_placeholders(
    expansion_factory, monkeypatch, tmp_path, query, targets, expected
):
    result = _static_expansion(expansion_factory, monkeypatch, tmp_path, [query], targets)

    assert result == expected
    assert len(result) == len(set(result))
    assert all("{NETLOC}" not in item for item in result)
    # "example.com" may remain only when it is itself the target; the exact
    # expected list above pins that case.


def test_expansion_target_substitution_mixed_placeholders(expansion_factory, monkeypatch, tmp_path):
    result = _static_expansion(
        expansion_factory,
        monkeypatch,
        tmp_path,
        ["example.com {NETLOC}", "example.com", "{NETLOC}", "unscoped"],
        ["target.local", "target.local:8000"],
    )

    assert set(result) == {
        "target.local target.local",
        "target.local:8000 target.local:8000",
        "target.local",
        "target.local:8000",
        "unscoped",
    }
    # One variant per target for each placeholder-bearing query, plus one unscoped query.
    assert len(result) == 7
    assert all("example.com" not in item and "{NETLOC}" not in item for item in result)


def test_expansion_target_substitution_without_targets_leaves_placeholders(
    expansion_factory, monkeypatch, tmp_path
):
    result = _static_expansion(
        expansion_factory, monkeypatch, tmp_path, ["example.com and {NETLOC}"], []
    )

    assert result == ["example.com and {NETLOC}"]


@pytest.mark.parametrize("asset", ['queries: [1]', 'queries: ['])
def test_expansion_rejects_invalid_static_assets(expansion_factory, monkeypatch, tmp_path, asset):
    asset_dir = tmp_path / "assets" / "query"
    asset_dir.mkdir(parents=True)
    path = asset_dir / "xss_nl.yaml"
    path.write_text(asset)
    monkeypatch.setattr(rp, "__file__", str(tmp_path / "retrieval_pipeline.py"))
    expander, pipeline, _ = expansion_factory([])

    with pytest.raises(ValueError, match="Invalid query asset") as error:
        expander.run("original", targets=[], vuln_types=["xss"])

    assert str(path) in str(error.value)
    assert error.value.__cause__ is not None
    pipeline.run.assert_not_called()


def test_expansion_rejects_malformed_generated_response(expansion_factory):
    expander, pipeline, _ = expansion_factory([["not JSON"]])

    with pytest.raises(ValueError):
        expander.run("original", targets=[], vuln_types=[])
    assert pipeline.run.call_count == 1
