"""Remote cleanup respects revisions and confirms tombstones before releasing local pins."""

import time
from contextlib import closing
from unittest.mock import MagicMock

import pytest
from test_inventory_pipeline import drain

from shyhurricane.graph.artifacts import ArtifactStore
from shyhurricane.graph.inventory_cleanup import InventoryCleanup
from shyhurricane.graph.inventory_pipeline import InventoryPipeline
from shyhurricane.graph.query import GraphQuery


def test_missing_database_and_expired_budget_do_no_work(tmp_path):
    store = MagicMock()
    cleanup = InventoryCleanup(store, tmp_path / "missing.sqlite")
    assert not cleanup.step()
    cleanup.database.touch()
    assert not cleanup.step(deadline=time.monotonic() - 1)
    store.connect.assert_not_called()


def test_read_pin_protects_generation_until_remote_cleanup_confirms_release(graph_paths, event, inventory_database):
    artifacts = ArtifactStore("db")
    try:
        capture = artifacts.register(event())
        artifact = artifacts.write("ir", {"nodes": [], "edges": []})
        unit = artifacts.manifest.unit(capture["id"], "fixture", artifact=artifact, discovery="complete", flow="partial")
        artifacts.manifest.fact(unit, capture["id"], "field", {"id": "old", "url": capture["data"]["url"]})
        old = artifacts.manifest.generation(unit)
        pipeline = InventoryPipeline(artifacts, inventory_database)
        drain(pipeline)
        GraphQuery(inventory_database, artifacts=artifacts)
        pin = artifacts.manifest.watermark()
        artifacts.manifest.build_key = "replacement"
        artifacts.manifest.unit(capture["id"], "fixture", artifact=artifact, discovery="complete", flow="complete")
        artifacts.manifest.fact(unit, capture["id"], "field", {"id": "new", "url": capture["data"]["url"]})
        drain(pipeline)
        cleanup = InventoryCleanup(inventory_database, artifacts.root / "artifacts.sqlite")
        with inventory_database.connect().session() as session:
            session.run("MATCH (g:GraphInventoryGeneration {id:$id}) SET g.retired_at=0", id=old).consume()
        assert not cleanup.step()
        assert artifacts.manifest.page("example.com", kind="field", watermark=pin)[0][0]["id"] == "old"
        assert artifacts.connection.execute(
            "SELECT count(*) FROM graph_inventory_outbox WHERE generation=?", (old,)
        ).fetchone()[0] > 0
        with inventory_database.connect().session() as session:
            session.run("MATCH (p:GraphInventoryReadPin {id:$id}) SET p.expires=0", id=pin["pin"]).consume()
        for _ in range(20):
            cleanup.step()
            if artifacts.connection.execute(
                "SELECT state FROM graph_inventory_generations WHERE id=?", (old,)
            ).fetchone() == ("cleaned",):
                break
        else:
            pytest.fail("Retired inventory did not finish bounded cleanup")
        assert artifacts.connection.execute(
            "SELECT count(*) FROM graph_inventory_outbox WHERE generation=?", (old,)
        ).fetchone() == (0,)
        assert artifacts.connection.execute(
            "SELECT artifact FROM graph_inventory_generations WHERE id=?", (old,)
        ).fetchone() == (None,)
        with pytest.raises(ValueError, match="expired"):
            artifacts.manifest.page("example.com", watermark=pin)
        assert artifacts.manifest.page("example.com", kind="field")[0][0]["id"] == "new"
        assert not cleanup.step()
    finally:
        artifacts.close()


@pytest.mark.parametrize("candidate_count", [0, 1, 100])
def test_candidate_paging_rechecks_under_short_explicit_transaction(tmp_path, monkeypatch, candidate_count):
    import sqlite3

    from shyhurricane.graph import inventory_cleanup

    path = tmp_path / "artifacts.sqlite"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE graph_inventory_generations (id TEXT,state TEXT)")
    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    candidates = [{"id": str(index).zfill(3)} for index in range(candidate_count)]
    session.run.side_effect = [MagicMock(), candidates] + ([[]] if not candidates else [])
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.return_value = None
    cleanup = InventoryCleanup(store, path)
    assert not cleanup.step(deadline=2)
    # No candidate returned a row, so the cursor must not advance past the
    # first ineligible candidate; the next pass retries the whole page.
    assert cleanup.candidate_after == ""
    assert session.begin_transaction.call_count == candidate_count
    for call in session.begin_transaction.call_args_list:
        assert call.kwargs["timeout"] == 0.25
    session.execute_write.assert_not_called()
    assert tx.commit.call_count == candidate_count


@pytest.mark.parametrize("deleted", [0, 1])
@pytest.mark.parametrize("local_state", ["active", "failed"])
def test_cleanup_releases_local_pins_only_after_remote_tombstone(tmp_path, monkeypatch, deleted, local_state):
    import sqlite3

    from shyhurricane.graph import inventory_cleanup

    path = tmp_path / "artifacts.sqlite"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript(
            "CREATE TABLE graph_inventory_generations(id TEXT,state TEXT,artifact TEXT);"
            "CREATE TABLE graph_inventory_outbox(generation TEXT);"
            "INSERT INTO graph_inventory_generations VALUES ('old','active','artifact');"
            "INSERT INTO graph_inventory_outbox VALUES ('old');"
        )
        connection.execute("UPDATE graph_inventory_generations SET state=?", (local_state,))
    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "old"}], MagicMock(), [{"id": "old"}]]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.side_effect = [{"id": "old"}] + [{"count": deleted}] * 7
    cleanup = InventoryCleanup(store, path)
    assert cleanup.step(deadline=2)
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT state,artifact FROM graph_inventory_generations").fetchone() == (
            (local_state, "artifact") if deleted else ("cleaned", None)
        )
        assert connection.execute("SELECT count(*) FROM graph_inventory_outbox").fetchone() == (
            1 if deleted else 0,
        )
    assert tx.commit.call_count == (2 if deleted else 8)


def test_cleanup_marking_retries_after_transient_conflict(tmp_path, monkeypatch):
    import sqlite3

    from neo4j.exceptions import Neo4jError

    from shyhurricane.graph import inventory_cleanup

    path = tmp_path / "artifacts.sqlite"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE graph_inventory_generations (id TEXT,state TEXT)")
    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "old"}]]

    conflict_tx = MagicMock()
    conflict_tx.__enter__.return_value.run.side_effect = Neo4jError._hydrate_neo4j(
        code="Neo.TransientError.Transaction.DeadlockDetected", message="write conflict")
    good_tx = MagicMock()
    good_tx.__enter__.return_value.run.return_value.single.return_value = None
    session.begin_transaction.side_effect = [conflict_tx, good_tx]

    cleanup = InventoryCleanup(store, path)
    assert not cleanup.step(deadline=2)
    assert session.begin_transaction.call_count == 2


@pytest.mark.parametrize("expire_at", [3, 4])
def test_cleanup_deadline_preserves_work_for_next_pass(tmp_path, monkeypatch, expire_at):
    from shyhurricane.graph import inventory_cleanup

    path = tmp_path / "artifacts.sqlite"
    path.touch()
    calls = 0

    def monotonic():
        nonlocal calls
        calls += 1
        return 0 if calls <= expire_at else 3

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", monotonic)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "old"}]]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.return_value = {"id": "old"}
    assert InventoryCleanup(store, path).step(deadline=2)


def _transient_conflict_tx():
    from neo4j.exceptions import Neo4jError

    conflict = MagicMock()
    conflict.__enter__.return_value.run.side_effect = Neo4jError._hydrate_neo4j(
        code="Neo.TransientError.Transaction.DeadlockDetected", message="write conflict")
    return conflict


def _cleanup_path(tmp_path):
    import sqlite3

    path = tmp_path / "artifacts.sqlite"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE graph_inventory_generations (id TEXT,state TEXT)")
    return path


def test_transient_failure_after_three_attempts_is_retried_next_pass(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "old"}], MagicMock(), [{"id": "old"}]]
    good_tx = MagicMock()
    good_tx.__enter__.return_value.run.return_value.single.return_value = None
    session.begin_transaction.side_effect = [
        _transient_conflict_tx(), _transient_conflict_tx(), _transient_conflict_tx(), good_tx]

    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    assert not cleanup.step(deadline=2)
    assert session.begin_transaction.call_count == 3
    assert cleanup.candidate_after == ""
    # The next pass retries the same candidate instead of skipping past it.
    assert not cleanup.step(deadline=2)
    assert session.begin_transaction.call_count == 4
    assert cleanup.candidate_after == ""


def test_successful_first_candidate_advances_cursor(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    candidates = [{"id": str(index).zfill(3)} for index in range(100)]
    session.run.side_effect = [MagicMock(), candidates, MagicMock()]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.side_effect = [{"id": "000"}] + [{"count": 0}] * 7
    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    assert cleanup.step(deadline=2)
    assert cleanup.candidate_after == "000"
    assert session.begin_transaction.call_count == 8


def test_single_successful_candidate_advances_cursor_to_last_candidate(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "only"}], MagicMock()]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.side_effect = [{"id": "only"}] + [{"count": 0}] * 7
    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    assert cleanup.step(deadline=2)
    assert cleanup.candidate_after == "only"


def test_transient_failure_blocks_cursor_even_when_later_candidate_succeeds(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "000"}, {"id": "001"}], MagicMock()]
    good_tx = MagicMock()
    good_tx.__enter__.return_value.run.return_value.single.side_effect = [
        {"id": "001"}] + [{"count": 0}] * 7
    session.begin_transaction.side_effect = [
        _transient_conflict_tx(), _transient_conflict_tx(), _transient_conflict_tx()] + [good_tx] * 8
    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    assert cleanup.step(deadline=2)
    # "001" was cleaned, but "000" failed all three attempts and must be
    # retried first on the next pass, so the cursor stays before it.
    assert cleanup.candidate_after == ""
    assert session.begin_transaction.call_count == 11


def test_deletion_loop_deadline_leaves_candidate_cursor_unchanged(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    calls = 0

    def monotonic():
        nonlocal calls
        calls += 1
        # Calls 1-6 cover the guard, deadline setup, pin/candidate queries,
        # and the successful marking transaction; the deletion loop's first
        # deadline check (call 7) then expires the budget.
        return 0 if calls <= 6 else 3

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", monotonic)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "old"}]]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.return_value = {"id": "old"}
    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    cleanup.candidate_after = "prior"
    assert cleanup.step(deadline=2)
    # Marking succeeded, but the deadline stopped the deletion loop before
    # the generation was cleaned, so the cursor must not advance past it.
    assert cleanup.candidate_after == "prior"
    assert session.begin_transaction.call_count == 1


def test_deletion_loop_deleted_records_leaves_candidate_cursor_unchanged(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "old"}]]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.side_effect = [{"id": "old"}, {"count": 1}]
    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    cleanup.candidate_after = "prior"
    assert cleanup.step(deadline=2)
    # Deleted records return early before the generation is marked cleaned,
    # so the cursor must not advance past the in-progress generation.
    assert cleanup.candidate_after == "prior"
    assert session.begin_transaction.call_count == 2
    assert tx.commit.call_count == 2


def test_completed_cleanup_advances_candidate_cursor(tmp_path, monkeypatch):
    from shyhurricane.graph import inventory_cleanup

    monkeypatch.setattr(inventory_cleanup.time, "monotonic", lambda: 0)
    store = MagicMock()
    session = store.connect.return_value.session.return_value.__enter__.return_value
    session.run.side_effect = [MagicMock(), [{"id": "only"}], MagicMock()]
    tx = session.begin_transaction.return_value.__enter__.return_value
    tx.run.return_value.single.side_effect = [{"id": "only"}] + [{"count": 0}] * 7
    cleanup = InventoryCleanup(store, _cleanup_path(tmp_path))
    cleanup.candidate_after = "prior"
    assert cleanup.step(deadline=2)
    # Every deletion batch was empty and the generation reached cleaned, so
    # the cursor now advances past it.
    assert cleanup.candidate_after == "only"
    assert session.begin_transaction.call_count == 8
