"""Live-Neo4j verification harness for hunt shyhurricane-a70 candidates a7j and c22.

Requires dedicated instances (see CONTRIBUTING.md):
  NEO4J_TEST_URI=bolt://127.0.0.1:17687
  GRAPH_INVENTORY_TEST_URI=bolt://127.0.0.1:17688

a7j verifies that publication cleanup stage 2 preserves relationships owned
by other publications. c22 verifies that a cleanup pass does not advance the
candidate cursor past an ineligible candidate, so the next pass retries it.
"""

import os
import sqlite3
import time
from contextlib import closing

import pytest

from shyhurricane.graph.database import GraphStore
from shyhurricane.graph.inventory_cleanup import InventoryCleanup
from shyhurricane.graph.inventory_publication import initialize
from shyhurricane.graph.model import identity

pytestmark = pytest.mark.skipif(
    not os.environ.get("NEO4J_TEST_URI") and not os.environ.get("GRAPH_INVENTORY_TEST_URI"),
    reason="Requires isolated Neo4j test instances",
)


@pytest.fixture
def neo4j():
    if not os.environ.get("NEO4J_TEST_URI"):
        pytest.skip("Requires isolated Neo4j test instance")
    store = GraphStore(os.environ["NEO4J_TEST_URI"])
    store.ready()

    def clean():
        scope = (
            "n.url STARTS WITH 'https://graph-test.invalid/' "
            "OR n.url STARTS WITH 'https://cdn.graph-test.invalid/'"
        )
        with store.connect().session() as session:
            while session.run(
                f"MATCH (n) WHERE {scope} MATCH (n)-[r]-() "
                "WITH DISTINCT r LIMIT 500 DELETE r RETURN count(r) AS n"
            ).single()["n"]:
                pass
            while session.run(
                f"MATCH (n) WHERE ({scope}) AND NOT EXISTS {{ MATCH (n)--() }} "
                "WITH n LIMIT 500 DELETE n RETURN count(n) AS n"
            ).single()["n"]:
                pass
            session.run("MATCH (p:GraphPublication) WHERE p.id STARTS WITH 'cleanup-verif-' DELETE p").consume()
            session.run("MATCH (c:GraphCapture) WHERE c.id STARTS WITH 'cleanup-verif-' DELETE c").consume()

    clean()
    try:
        yield store
    finally:
        clean()
        store.close()


def _seed_legacy_publication(store, *, foreign=True):
    """Seed a retired legacy publication with a legacy-owned and a foreign-owned RELATES."""
    capture = "cleanup-verif-cap-a"
    legacy_id = identity("legacy-publication", capture)
    with store.connect().session() as session:
        session.run(
            "CREATE (c:GraphCapture {id:$capture, url:'https://graph-test.invalid/a'}), "
            "(p:GraphPublication:GraphCleanupPending {id:$legacy, capture_id:$capture, "
            "url:'https://graph-test.invalid/a', state:'retired', retired_at:0, published_at:1.0, cleaned:false}), "
            "(legacy:GraphEntity {id:'cleanup-verif-legacy-node', capture_id:$capture, "
            "url:'https://graph-test.invalid/legacy-node'}), "
            "(other:GraphEntity {id:'cleanup-verif-other-node', capture_id:'cleanup-verif-cap-b', "
            "_publication_id:'cleanup-verif-pub-b', url:'https://graph-test.invalid/other-node'}), "
            "(legacy2:GraphEntity {id:'cleanup-verif-legacy-target', capture_id:$capture, "
            "url:'https://graph-test.invalid/legacy-target'})",
            capture=capture, legacy=legacy_id,
        ).consume()
        session.run(
            "MATCH (a:GraphEntity {id:'cleanup-verif-legacy-node'}), "
            "(b:GraphEntity {id:'cleanup-verif-legacy-target'}) "
            "CREATE (a)-[r:RELATES {id:'cleanup-verif-legacy-rel', capture_id:$capture}]->(b)",
            capture=capture,
        ).consume()
        if foreign:
            session.run(
                "MATCH (a:GraphEntity {id:'cleanup-verif-legacy-node'}), "
                "(b:GraphEntity {id:'cleanup-verif-other-node'}) "
                "CREATE (a)-[r:RELATES {id:'cleanup-verif-foreign-rel', "
                "capture_id:'cleanup-verif-cap-b', _publication_id:'cleanup-verif-pub-b'}]->(b)"
            ).consume()
    return legacy_id


def _remaining_relationships(store, rel_id):
    return store.read("MATCH ()-[r:RELATES {id:$id}]-() RETURN r.id AS id", id=rel_id)


def test_cleanup_stage1_deletes_legacy_owned_relationship(neo4j):
    _seed_legacy_publication(neo4j, foreign=False)
    assert neo4j.cleanup()["selected"] == 1
    assert _remaining_relationships(neo4j, "cleanup-verif-legacy-rel") == []


def test_cleanup_stage2_preserves_foreign_owned_relationship(neo4j):
    _seed_legacy_publication(neo4j, foreign=True)
    assert neo4j.cleanup()["selected"] == 1
    assert _remaining_relationships(neo4j, "cleanup-verif-legacy-rel") == []
    assert _remaining_relationships(neo4j, "cleanup-verif-foreign-rel") != []


def test_inventory_cleanup_cursor_does_not_advance_past_ineligible_candidate(tmp_path, inventory_database):
    """c22: a pass of 100 candidates must not move the cursor past an ineligible first candidate."""
    with inventory_database.connect().session() as session:
        initialize(session)
        session.run(
            "UNWIND $rows AS row CREATE (g:GraphInventoryGeneration "
            "{id:row.id, state:'retired', retired_at:0, unit_id:row.unit})",
            rows=[{"id": f"cleanup-verif-gen-{i:03d}", "unit": f"cleanup-verif-unit-{i:03d}"} for i in range(100)],
        ).consume()
        session.run(
            "CREATE (:GraphInventoryUnit {id:'cleanup-verif-unit-000', active:'cleanup-verif-gen-000'})"
        ).consume()
    path = tmp_path / "artifacts.sqlite"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript(
            "CREATE TABLE graph_inventory_generations (id TEXT, state TEXT, artifact TEXT);"
            "CREATE TABLE graph_inventory_outbox (generation TEXT);"
        )
    cleanup = InventoryCleanup(inventory_database, path)
    cleanup.step(deadline=time.monotonic() + 30)
    # The ineligible first candidate blocks cursor advancement, even though a
    # later candidate was cleaned in the same pass.
    assert cleanup.candidate_after == ""
    with inventory_database.connect().session() as session:
        state = session.run(
            "MATCH (g:GraphInventoryGeneration {id:$id}) RETURN g.state AS state",
            id="cleanup-verif-gen-000",
        ).single()["state"]
        assert state == "retired"
        # Make the first candidate eligible; the next pass must retry it
        # before cleaning any later candidate.
        session.run("MATCH (u:GraphInventoryUnit {id:'cleanup-verif-unit-000'}) DELETE u").consume()
    cleanup.step(deadline=time.monotonic() + 30)
    assert cleanup.candidate_after == "cleanup-verif-gen-000"
    with inventory_database.connect().session() as session:
        state = session.run(
            "MATCH (g:GraphInventoryGeneration {id:$id}) RETURN g.state AS state",
            id="cleanup-verif-gen-000",
        ).single()["state"]
    assert state == "cleaned"
