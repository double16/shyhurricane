import asyncio
import json
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from haystack import Document
from haystack.dataclasses import SparseEmbedding
from haystack.document_stores.types import DuplicatePolicy
from haystack_integrations.components.retrievers.qdrant import QdrantHybridRetriever
from haystack_integrations.document_stores.qdrant import QdrantDocumentStore
from qdrant_client.local.persistence import CollectionPersistence

import shyhurricane.db as db


def test_qdrant_persistence_overwrite_filter_and_hybrid_retrieval(tmp_path, monkeypatch):
    # Qdrant's fallback probe uses a transaction context without closing its SQLite connection.
    # Python 3.11+ reports the same build setting directly (3 means serialized/THREADSAFE=1).
    monkeypatch.setattr(CollectionPersistence, "CHECK_SAME_THREAD", sqlite3.threadsafety != 3)
    settings = dict(path=str(tmp_path), index="retrieval", embedding_dim=2,
                    use_sparse_embeddings=True, return_embedding=True, similarity="dot_product")
    document = Document(content="dense and sparse", meta={"type": "network"}, embedding=[0.1, 0.2],
                        sparse_embedding=SparseEmbedding(indices=[1, 3], values=[0.5, 0.25]))
    store = QdrantDocumentStore(**settings)
    try:
        store.write_documents([document], policy=DuplicatePolicy.OVERWRITE)
    finally:
        store.close()

    store = QdrantDocumentStore(**settings)
    try:
        store.write_documents([document], policy=DuplicatePolicy.OVERWRITE)
        assert store.count_documents() == 1
        filters = {"field": "meta.type", "operator": "==", "value": "network"}
        restored = store.filter_documents(filters)[0]
        assert restored.id == document.id
        assert restored.meta == document.meta
        assert restored.embedding == pytest.approx(document.embedding)
        assert restored.sparse_embedding == document.sparse_embedding
        retriever = QdrantHybridRetriever(document_store=store, top_k=10)
        result = retriever.run(query_embedding=document.embedding,
                               query_sparse_embedding=document.sparse_embedding, filters=filters)
        assert [doc.id for doc in result["documents"]] == [document.id]
        assert retriever.run(query_embedding=document.embedding, query_sparse_embedding=document.sparse_embedding,
                             filters={"field": "meta.type", "operator": "==", "value": "absent"}) == {"documents": []}
    finally:
        store.close()


















@pytest.mark.asyncio
async def test_scroll_qdrant_collection_stops_on_none_and_empty_point_id():
    class Offset:
        num = 0
        uuid = ""

    class Client:
        def __init__(self):
            self.calls = 0

        async def scroll(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return ["record-1"], Offset()
            return ["record-2"], None

    assert [record async for record in db.scroll_qdrant_collection(Client(), "network")] == ["record-1"]


@pytest.mark.asyncio
async def test_scroll_reads_beyond_first_thousand_without_timestamp_ordering():
    client = SimpleNamespace(scroll=AsyncMock(side_effect=[
        (list(range(1000)), 999), ([1000, 1001], None),
    ]))
    filters = object()
    records = [record async for record in db.scroll_qdrant_collection(
        client, "network", fields=["meta.domain"], scroll_filter=filters,
    )]
    assert records == list(range(1002))
    calls = client.scroll.call_args_list
    assert [call.kwargs["offset"] for call in calls] == [None, 999]
    assert all(call.kwargs["order_by"] is None for call in calls)
    assert all(call.kwargs["scroll_filter"] is filters for call in calls)
    assert all(call.kwargs["with_vectors"] is False for call in calls)
    client.scroll.side_effect = ConnectionError("offline")
    with pytest.raises(ConnectionError, match="offline"):
        _ = [record async for record in db.scroll_qdrant_collection(client, "network")]


@pytest.mark.asyncio
async def test_scroll_empty_and_explicit_newest_sample():
    client = SimpleNamespace(scroll=AsyncMock(return_value=([], None)))
    assert [record async for record in db.scroll_qdrant_collection(client, "network")] == []
    client.scroll.return_value = (["latest"], 123)
    assert [record async for record in db.scroll_qdrant_collection(client, "content", newest_limit=10000)] == ["latest"]
    assert client.scroll.call_count == 2
    kwargs = client.scroll.call_args.kwargs
    assert kwargs["limit"] == 10000
    assert kwargs["order_by"].key == "meta.timestamp_float"
    assert kwargs["order_by"].direction == "desc"


@pytest.mark.asyncio
async def test_facets_expand_until_complete_and_filter_current_version():
    calls = []

    async def facet(**kwargs):
        calls.append(kwargs)
        hits = [SimpleNamespace(value=f"host-{index}.test", count=2) for index in range(600)]
        return SimpleNamespace(hits=hits[:kwargs["limit"]])

    domains, hosts = await db.get_domain_and_host_counts(SimpleNamespace(facet=facet), 7)
    assert len(domains) == len(hosts) == 600
    assert domains["host-599.test"] == 2
    for key in ("meta.domain", "meta.host"):
        assert [call["limit"] for call in calls if call["key"] == key] == [256, 512, 1024]
    assert all(call["facet_filter"].must[0].match.value == 7 for call in calls)
    assert all(call["timeout"] == 5 and call["exact"] for call in calls)


@pytest.mark.asyncio
async def test_facets_empty_invalid_values_and_dependency_failure():
    client = SimpleNamespace(facet=AsyncMock(return_value=SimpleNamespace(hits=[
        SimpleNamespace(value="", count=1), SimpleNamespace(value=4, count=1),
    ])))
    assert await db.get_domain_and_host_counts(client, 1) == ({}, {})
    client.facet.return_value = SimpleNamespace(hits=[])
    assert await db.get_domain_and_host_counts(client, 1) == ({}, {})
    client.facet.side_effect = RuntimeError("facet index missing")
    with pytest.raises(RuntimeError, match="index missing"):
        await db.get_domain_and_host_counts(client, 1)


@pytest.mark.asyncio
async def test_facets_have_request_and_total_deadlines(monkeypatch):
    timeout = asyncio.timeout
    deadlines = []

    def fast_timeout(seconds):
        deadlines.append(seconds)
        return timeout(0.01)

    monkeypatch.setattr(db.asyncio, "timeout", fast_timeout)
    client = SimpleNamespace(facet=AsyncMock(side_effect=lambda **kwargs: None))

    async def blocked(**kwargs):
        await asyncio.Event().wait()

    client.facet.side_effect = blocked
    with pytest.raises(TimeoutError):
        await db.get_domain_and_host_counts(client, 1)
    assert deadlines == [10, 5, 5]












def test_create_qdrant_store_client_and_list_collections(monkeypatch):
    monkeypatch.delenv("QDRANT_ASYNC_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("QDRANT_DOCUMENT_STORE_TIMEOUT_SECONDS", raising=False)
    created = {}

    class Client:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        async def get_collections(self):
            return type("Collections", (), {"collections": [
                type("Collection", (), {"name": "content"})(),
                type("Collection", (), {"name": "network"})(),
            ]})()

    class Store:
        def __init__(self, **kwargs):
            created.update(kwargs)

    monkeypatch.setattr(db, "qdrant_host_port", lambda database: ("host", 6333))
    monkeypatch.setattr(db, "AsyncQdrantClient", Client)
    monkeypatch.setattr(db, "IndexedQdrantDocumentStore", Store)

    import asyncio

    client = asyncio.run(db.create_qdrant_client("db"))
    store = db.create_qdrant_document_store("db", index="content")
    collections = asyncio.run(db.list_collections("db"))

    assert client.kwargs == {"host": "host", "port": 6333, "timeout": 30}
    assert isinstance(store, Store)
    assert created["host"] == "host"
    assert created["port"] == 6333
    assert created["index"] == "content"
    assert created["timeout"] == 120
    db.create_qdrant_document_store("db", index="content", timeout=17)
    assert created["timeout"] == 17
    assert created["use_sparse_embeddings"] is True
    assert {"field_name": "meta.url", "field_schema": "keyword"} in created["payload_fields_to_index"]
    assert {"field_name": "meta.port", "field_schema": "integer"} in created["payload_fields_to_index"]
    for name, kind in [("timestamp_float", "float"), ("normalized", "bool"),
                       ("targets", "keyword"), ("runtime_ts", "float")]:
        assert {"field_name": f"meta.{name}", "field_schema": kind} in created["payload_fields_to_index"]
    assert collections == ["content", "network"]
    from shyhurricane.search_metadata import SEARCH_FIELDS

    for field in (*SEARCH_FIELDS, "type"):
        assert {"field_name": f"meta.{field}", "field_schema": "keyword"} in created["payload_fields_to_index"]
    from shyhurricane.qdrant_indexes import tuned_indexes

    tuned = {item["field_name"]: item["field_schema"] for item in tuned_indexes(created["payload_fields_to_index"])}
    assert {name for name, params in tuned.items() if params.enable_hnsw} == {
        "meta.version", "meta.netloc", "meta.domain", "meta.http_method", "meta.status_code",
    }
    assert {name for name, params in tuned.items() if params.type == "integer"} == {
        "meta.version", "meta.port", "meta.status_code",
    }
    for params in tuned.values():
        if params.type == "integer":
            assert params.lookup is True
            assert params.range is False
    assert tuned["meta.timestamp_float"].type == "float"
    assert tuned["meta.timestamp"].type == "datetime"
    db.create_qdrant_document_store("db", index="finding")
    finding_fields = {
        field["field_name"] for field in created["payload_fields_to_index"]
        if field["field_name"].startswith("meta.search_") or field["field_name"] == "meta.finding_fingerprint"
    }
    assert finding_fields == {f"meta.{name}" for name in (*db.FINDING_SEARCH_FIELDS, "finding_fingerprint")}
    tuned = {item["field_name"]: item["field_schema"] for item in tuned_indexes(created["payload_fields_to_index"])}
    assert all(tuned[name].enable_hnsw is False for name in finding_fields)
    assert tuned["meta.port"].lookup is True
    assert tuned["meta.port"].range is False


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["0", "-1", "nan", "", "1.5"])
async def test_async_qdrant_timeout_rejects_invalid_values(monkeypatch, value):
    monkeypatch.setenv("QDRANT_ASYNC_TIMEOUT_SECONDS", value)
    with pytest.raises(ValueError):
        await db.create_qdrant_client("unused")


@pytest.mark.asyncio
async def test_async_qdrant_timeout_override(monkeypatch):
    monkeypatch.setenv("QDRANT_ASYNC_TIMEOUT_SECONDS", "47")
    monkeypatch.setattr(db, "qdrant_host_port", lambda database: ("host", 6333))
    client = MagicMock()
    monkeypatch.setattr(db, "AsyncQdrantClient", client)
    await db.create_qdrant_client("db")
    client.assert_called_once_with(host="host", port=6333, timeout=47)


@pytest.mark.parametrize("value", ["0", "-1", "", "nan", "1.5"])
def test_document_store_timeout_rejects_invalid_configuration(monkeypatch, value):
    monkeypatch.setenv("QDRANT_DOCUMENT_STORE_TIMEOUT_SECONDS", value)
    endpoint = MagicMock()
    monkeypatch.setattr(db, "qdrant_host_port", endpoint)
    with pytest.raises(ValueError):
        db.create_qdrant_document_store("unused", index="content")
    endpoint.assert_not_called()


def test_document_store_timeout_override_and_explicit_precedence(monkeypatch):
    monkeypatch.setenv("QDRANT_DOCUMENT_STORE_TIMEOUT_SECONDS", "240")
    monkeypatch.setattr(db, "qdrant_host_port", lambda database: ("host", 6333))
    constructor = MagicMock()
    monkeypatch.setattr(db, "IndexedQdrantDocumentStore", constructor)
    db.create_qdrant_document_store("unused", index="finding")
    assert constructor.call_args.kwargs["timeout"] == 240
    monkeypatch.setenv("QDRANT_DOCUMENT_STORE_TIMEOUT_SECONDS", "invalid")
    db.create_qdrant_document_store("unused", index="finding", timeout=17)
    assert constructor.call_args.kwargs["timeout"] == 17


def facet_error(key="meta.domain", status=400):
    from qdrant_client.http.exceptions import UnexpectedResponse

    return UnexpectedResponse(
        status_code=status, reason_phrase="Bad Request", headers={},
        content=json.dumps({"status": {"error": f"Wrong input: No appropriate index for faceting: `{key}`"}}).encode(),
    )


@pytest.mark.asyncio
async def test_facets_repair_each_missing_index_once():
    repaired = set()

    async def facet(**kwargs):
        if kwargs["key"] not in repaired:
            raise facet_error(kwargs["key"])
        return SimpleNamespace(hits=[SimpleNamespace(value="Example.COM", count=3)])

    async def create_index(**kwargs):
        repaired.add(kwargs["field_name"])

    client = SimpleNamespace(facet=AsyncMock(side_effect=facet),
                             create_payload_index=AsyncMock(side_effect=create_index))
    assert await db.get_domain_and_host_counts(client, 1) == ({"example.com": 3}, {"example.com": 3})
    assert repaired == {"meta.domain", "meta.host"}
    for call in client.create_payload_index.call_args_list:
        assert call.kwargs["collection_name"] == "network"
        assert call.kwargs["field_schema"] == db.qm.PayloadSchemaType.KEYWORD
        assert call.kwargs["wait"] is True and call.kwargs["timeout"] == 5
    await db.get_domain_and_host_counts(client, 1)
    assert client.create_payload_index.call_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [facet_error(status=403), facet_error("meta.other")])
async def test_facets_do_not_repair_unrelated_errors(error):
    client = SimpleNamespace(facet=AsyncMock(side_effect=error), create_payload_index=AsyncMock())
    with pytest.raises(type(error)):
        await db.get_domain_and_host_counts(client, 1)
    client.create_payload_index.assert_not_awaited()


@pytest.mark.asyncio
async def test_facets_stop_after_unsuccessful_repair():
    async def facet(**kwargs):
        raise facet_error(kwargs["key"])

    client = SimpleNamespace(facet=AsyncMock(side_effect=facet), create_payload_index=AsyncMock())
    with pytest.raises(type(facet_error())):
        await db.get_domain_and_host_counts(client, 1)
    assert client.create_payload_index.await_count == 2
    assert client.facet.await_count == 4


@pytest.mark.asyncio
async def test_facets_propagate_index_creation_failure():
    async def facet(**kwargs):
        raise facet_error(kwargs["key"])

    client = SimpleNamespace(facet=AsyncMock(side_effect=facet),
                             create_payload_index=AsyncMock(side_effect=PermissionError("read only")))
    with pytest.raises(PermissionError, match="read only"):
        await db.get_domain_and_host_counts(client, 1)
    assert client.facet.await_count == 2
