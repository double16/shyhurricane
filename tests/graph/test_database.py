from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from shyhurricane.graph import database
from shyhurricane.graph.database import GraphStore, resolve_uri
from shyhurricane.graph.extract import extract


@pytest.fixture(autouse=True)
def memory_settings(monkeypatch):
    for name in ("NEO4J_HEAP_SIZE", "NEO4J_PAGECACHE_SIZE", "NEO4J_TRANSACTION_MEMORY_LIMIT"):
        monkeypatch.delenv(name, raising=False)


def test_connection_acquisition_budget_and_driver_reuse(monkeypatch):
    driver = MagicMock()
    factory = MagicMock(return_value=driver)
    monkeypatch.setattr(database.GraphDatabase, "driver", factory)
    store = GraphStore("bolt://localhost:7687")
    assert store.connect() is driver
    assert store.connect() is driver
    factory.assert_called_once()
    assert factory.call_args.kwargs["connection_acquisition_timeout"] == 5
    assert factory.call_args.kwargs["connection_timeout"] == 3




@pytest.mark.parametrize(
    "name,value",
    [
        ("NEO4J_HEAP_SIZE", ""),
        ("NEO4J_HEAP_SIZE", "-1g"),
        ("NEO4J_PAGECACHE_SIZE", "0m"),
        ("NEO4J_TRANSACTION_MEMORY_LIMIT", "2g"),
        ("NEO4J_HEAP_SIZE", "1g;echo bad"),
    ],
)
def test_invalid_memory_configuration(name, value, monkeypatch):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        database.memory_environment()




@pytest.mark.parametrize("location", ["https://example.com", "bolt://user:secret@example.com", "bolt://"])
def test_invalid_locations(location):
    with pytest.raises(ValueError):
        resolve_uri(location)


def test_driver_read_schema_and_publication_handoff(monkeypatch, event):
    driver = MagicMock()
    session = driver.session.return_value.__enter__.return_value
    session.run.return_value.single.return_value = None
    transaction = MagicMock()
    transaction.run.return_value = [{"value": 1}]
    session.execute_read.side_effect = lambda action: action(transaction)
    session.execute_write.side_effect = lambda action: action(transaction)
    monkeypatch.setattr(database.GraphDatabase, "driver", lambda *args, **kwargs: driver)
    monkeypatch.setenv("NEO4J_PASSWORD", "password")
    store = GraphStore("bolt://localhost:7687")
    cleanup = MagicMock()
    monkeypatch.setattr(store, "cleanup", cleanup)
    assert store.ready()
    assert any("CREATE INDEX graph_publication_capture" in str(call.args[0]) for call in session.run.call_args_list)
    assert all(call.args[0].timeout == 120 for call in session.run.call_args_list[:-1])
    assert str(session.run.call_args.args[0]) == "RETURN 1"
    assert session.run.call_args.args[0].timeout == 15
    cleanup.assert_not_called()
    schema_calls = session.run.call_count
    assert store.ready()
    assert session.run.call_count == schema_calls + 1
    assert store.read("RETURN 1 AS value") == [{"value": 1}]
    publisher = MagicMock()
    monkeypatch.setattr("shyhurricane.graph.publication.GraphPublisher", lambda store: publisher)
    graph = extract(event(body='<a href="/next">next</a>'))
    store.publish(graph)
    publisher.publish.assert_called_once_with(graph)
    monkeypatch.setattr(
        store,
        "read",
        lambda *args, **kwargs: [
            {"resource_key": "GET /", "observed_at": 1, "entity_estimate": 1, "relationship_estimate": 2}
        ],
    )
    assert store.statistics()["entities"] == 1
    store.close()
    store.close()
    driver.close.assert_called_once()
    monkeypatch.setattr(
        "shyhurricane.server_config.get_server_config", lambda: SimpleNamespace(graph_database="custom")
    )
    assert database.graph_location() == "custom"


@pytest.mark.parametrize("timeout,expected", [(0.25, 0.25), (5, 5), (30, 30), (60, 30)])
def test_deadline_reads_use_one_explicit_transaction_without_retries(monkeypatch, timeout, expected):
    driver = MagicMock()
    session = driver.session.return_value.__enter__.return_value
    transaction = session.begin_transaction.return_value.__enter__.return_value
    transaction.run.return_value = [{"value": 2}]
    store = GraphStore("bolt://localhost:7687")
    monkeypatch.setattr(store, "connect", lambda: driver)
    assert store.read("RETURN $value AS value", timeout=timeout, value=2) == [{"value": 2}]
    driver.session.assert_called_once_with(database="neo4j", default_access_mode="READ")
    session.begin_transaction.assert_called_once_with(timeout=expected)
    transaction.run.assert_called_once_with("RETURN $value AS value", value=2)
    session.execute_read.assert_not_called()


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_deadline_read_rejects_invalid_timeout_before_connecting(monkeypatch, timeout):
    store = GraphStore("bolt://localhost:7687")
    connect = MagicMock()
    monkeypatch.setattr(store, "connect", connect)
    with pytest.raises(ValueError, match="finite and positive"):
        store.read("RETURN 1", timeout=timeout)
    connect.assert_not_called()


def test_budget_read_metadata_and_cancellation_termination(monkeypatch):
    from shyhurricane.graph.budget import QueryBudget

    driver = MagicMock()
    session = driver.session.return_value.__enter__.return_value
    tx = session.begin_transaction.return_value.__enter__.return_value
    request = QueryBudget()
    store = GraphStore("bolt://localhost:7687")
    monkeypatch.setattr(store, "connect", lambda: driver)

    def run(*args, **kwargs):
        assert request.terminate is not None
        session.run.return_value = MagicMock()
        session.run.return_value.__iter__.return_value = iter([{"transactionId": "neo4j-42"}])
        request.cancel()
        return [{"value": 1}]

    tx.run.side_effect = run
    with pytest.raises(TimeoutError):
        request.read(store, "RETURN 1")
    assert session.begin_transaction.call_args.kwargs["metadata"] == {"graph_request": request.request_id}
    assert request.terminate is None
    assert any("TERMINATE TRANSACTIONS" in str(call.args[0]) for call in session.run.call_args_list)
    session.run.return_value = []
    store.terminate_read(request.request_id)
    assert "SHOW TRANSACTIONS" in str(session.run.call_args.args[0])
