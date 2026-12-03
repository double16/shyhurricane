"""Disk-backed membership accounting for offline IR shard recipes."""

import itertools
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path


class IsolatedNodes:
    def __init__(self, connection):
        self.connection = connection
        self.count = connection.execute("SELECT count(*) FROM isolated").fetchone()[0]

    def __len__(self):
        return self.count

    def __getitem__(self, selected):
        return [row[0] for row in self.connection.execute(
            "SELECT id FROM isolated WHERE rowid>? AND rowid<=? ORDER BY rowid",
            (selected.start, selected.stop),
        )]


@contextmanager
def index_ir(raw):
    diagnostics = os.environ.get("_SHYHURRICANE_PARSE_DIAGNOSTICS")
    parent = os.path.dirname(diagnostics) if diagnostics else None
    with tempfile.TemporaryDirectory(prefix="graph-ir-index-", dir=parent) as directory:
        connection = sqlite3.connect(Path(directory) / "index.sqlite")
        try:
            connection.executescript(
                "PRAGMA cache_size=-2048; PRAGMA temp_store=FILE;"
                "CREATE TABLE nodes(id TEXT PRIMARY KEY); CREATE TABLE covered(id TEXT PRIMARY KEY);"
            )
            nodes = iter(raw.get("nodes", []))
            while batch := list(itertools.islice(nodes, 500)):
                connection.executemany("INSERT OR IGNORE INTO nodes VALUES (?)", ((node["id"],) for node in batch))
                connection.commit()
            count = 0
            edges = iter(raw.get("edges", []))
            while batch := list(itertools.islice(edges, 500)):
                count += len(batch)
                connection.executemany(
                    "INSERT OR IGNORE INTO covered VALUES (?)",
                    ((edge[side],) for edge in batch for side in ("source", "target")),
                )
                connection.commit()
            connection.execute("CREATE TABLE isolated(id TEXT)")
            connection.execute(
                "INSERT INTO isolated SELECT id FROM nodes WHERE NOT EXISTS "
                "(SELECT 1 FROM covered WHERE covered.id=nodes.id) ORDER BY id"
            )
            yield count, IsolatedNodes(connection)
        finally:
            connection.close()
