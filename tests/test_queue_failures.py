"""Durable failure evidence and read-only inspection."""

import sqlite3
from contextlib import closing

from shyhurricane.persistent_queue import open_persistent_queue
from shyhurricane.queue_failures import inspect_failures


def test_failure_history(tmp_path):
    path = tmp_path / "queues" / "doc_type_queue"
    queue = open_persistent_queue(str(path))
    queue.put("payload")
    item = queue.get()
    try:
        raise ValueError("broken")
    except ValueError:
        queue.ack_failed(item)
    row = inspect_failures(tmp_path)[0]
    assert row["error_type"] == "ValueError"
    assert "broken" in row["detail"]
    queue.ack_failed(id=row["id"])
    assert inspect_failures(tmp_path)[0]["attempts"] == 2
    queue.ack(id=row["id"])
    assert inspect_failures(tmp_path) == []
    assert len(inspect_failures(tmp_path, resolved=True)) == 1
    queue.close()


def test_legacy_and_missing(tmp_path):
    assert inspect_failures(tmp_path) == []
    path = tmp_path / "queues" / "doc_type_queue"
    path.mkdir(parents=True)
    with closing(sqlite3.connect(path / "data.db")) as connection:
        connection.execute("CREATE TABLE ack_queue_default (_id INTEGER,status INTEGER)")
        connection.execute("INSERT INTO ack_queue_default VALUES (1,9)")
        connection.commit()
    assert inspect_failures(tmp_path)[0]["detail"] == "Details unavailable"
    assert inspect_failures(tmp_path, queue="graph") == []


def test_bounded_error_and_cleanup(tmp_path):
    queue = open_persistent_queue(str(tmp_path / "queues" / "graph_queue"))
    assert queue.ack_failed(id=999) is None
    queue.put("payload")
    item = queue.get()
    queue.ack_failed(item, error=RuntimeError("x" * 70000), stage="references")
    row = inspect_failures(tmp_path, limit=1)[0]
    assert row["detail"].endswith("[truncated]")
    assert len(row["detail"].encode()) <= 65536
    with queue.tran_lock, queue._putter as connection:
        connection.execute("DELETE FROM ack_queue_default")
        assert connection.execute("SELECT count(*) FROM queue_failure").fetchone()[0] == 0
    queue.close()


def test_cli(tmp_path, monkeypatch, capsys):
    import sys

    import pytest

    from shyhurricane.queue_failures import main

    monkeypatch.setattr(sys, "argv", ["queue_failures", str(tmp_path)])
    main()
    assert capsys.readouterr().out.strip() == "[]"
    monkeypatch.setattr(sys, "argv", ["queue_failures", str(tmp_path), "--limit", "0"])
    with pytest.raises(SystemExit):
        main()


def test_relationship_warnings():
    import logging

    from shyhurricane.logging_config import Neo4jPropertyWarningFilter

    warning_filter = Neo4jPropertyWarningFilter()
    message = "gql_status='01N51' The relationship type `DEPENDS_ON` does not exist in database query: huge"
    record = logging.LogRecord("neo4j.notifications", logging.WARNING, "", 1, message, (), None)
    assert warning_filter.filter(record)
    assert "huge" not in record.getMessage()
    duplicate = logging.LogRecord("neo4j.notifications", logging.WARNING, "", 1, message, (), None)
    assert not warning_filter.filter(duplicate)


def test_cli_detail_and_summary(tmp_path, monkeypatch, capsys):
    import json
    import sys

    from shyhurricane.queue_failures import main

    queue = open_persistent_queue(str(tmp_path / "queues" / "graph_queue"))
    try:
        queue.put("payload")
        queue.ack_failed(queue.get(), error=ValueError("first line\nlast line"))
        for options, expected in [
            ([], "last line"),
            (["--detail"], "ValueError: first line\nlast line\n"),
        ]:
            monkeypatch.setattr(sys, "argv", ["queue_failures", str(tmp_path), "--queue", "graph", *options])
            main()
            rows = json.loads(capsys.readouterr().out)
            assert len(rows) == 1
            assert rows[0]["detail"].endswith(expected)
    finally:
        queue.close()


def test_cli_rejects_excessive_limit(tmp_path, monkeypatch, capsys):
    import sys

    import pytest

    from shyhurricane.queue_failures import main

    monkeypatch.setattr(sys, "argv", ["queue_failures", str(tmp_path), "--limit", "1001"])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 2
    assert "limit must be between" in capsys.readouterr().err


def _synthetic_queue_db(tmp_path, *, failed_ids, acked_failure_ids=(), orphan_ids=(), row_count=5000,
                        null_detail_ids=()):
    """Build a queue database without a status index, failures at the end."""
    path = tmp_path / "queues" / "doc_type_queue"
    path.mkdir(parents=True)
    with closing(sqlite3.connect(path / "data.db")) as connection:
        connection.execute("CREATE TABLE ack_queue_default (_id INTEGER PRIMARY KEY, status INTEGER)")
        connection.executemany(
            "INSERT INTO ack_queue_default VALUES (?, 0)", [(row_id,) for row_id in range(1, row_count + 1)]
        )
        if failed_ids:
            connection.execute(
                "UPDATE ack_queue_default SET status=9 WHERE _id IN (%s)" % ",".join("?" * len(failed_ids)),
                failed_ids)
        if acked_failure_ids:
            connection.execute(
                "UPDATE ack_queue_default SET status=3 WHERE _id IN (%s)" % ",".join("?" * len(acked_failure_ids)),
                acked_failure_ids)
        connection.execute(
            "CREATE TABLE queue_failure (queue_id INTEGER PRIMARY KEY, failed_at REAL, attempts INTEGER, "
            "error_type TEXT, detail TEXT, pid INTEGER, stage TEXT)")
        connection.executemany(
            "INSERT INTO queue_failure VALUES (?, 1.0, 1, 'ValueError', ?, 1, 'graph')",
            [(queue_id, None if queue_id in null_detail_ids else "boom")
             for queue_id in (*failed_ids, *acked_failure_ids, *orphan_ids)],
        )
        connection.commit()


def test_large_queue_without_status_index_returns_bounded_failures(tmp_path):
    failed = list(range(4996, 5001))
    _synthetic_queue_db(tmp_path, failed_ids=failed)
    rows = inspect_failures(tmp_path, limit=3)
    assert [row["id"] for row in rows] == failed[:3]
    assert all(row["error_type"] == "ValueError" and row["status"] == 9 for row in rows)
    assert [row["id"] for row in inspect_failures(tmp_path, limit=20)] == failed
    assert inspect_failures(tmp_path, limit=1)[0]["id"] == failed[0]


def test_resolved_drives_from_failure_table_under_small_budget(tmp_path, monkeypatch):
    failed = list(range(4996, 5001))
    _synthetic_queue_db(tmp_path, failed_ids=failed, acked_failure_ids=(2500,))
    # A budget the old per-row join/probe scan would exceed, but the bounded
    # status scan plus primary-key lookups stay under.
    monkeypatch.setattr("shyhurricane.queue_failures.PROGRESS_HANDLER_BUDGET", 25_000)
    resolved = inspect_failures(tmp_path, resolved=True, limit=20)
    assert [row["id"] for row in resolved] == [2500, *failed]
    assert resolved[0]["status"] == 3
    assert [row["id"] for row in inspect_failures(tmp_path, limit=20)] == failed


def test_resolved_excludes_orphan_failure_rows(tmp_path):
    _synthetic_queue_db(tmp_path, failed_ids=(4999, 5000), orphan_ids=(999_999,))
    assert [row["id"] for row in inspect_failures(tmp_path, resolved=True)] == [4999, 5000]


def test_resolved_small_orphan_does_not_consume_limit_slot(tmp_path):
    # Orphan 1 (no ack_queue_default row) sorts before resolved row 2; with
    # limit=1 the orphan must not push row 2 past the limit in favour of the
    # status-9 row 100. A sparse database is needed: the contiguous helper
    # would give id 1 an ack row, making it a valid resolved candidate.
    path = tmp_path / "queues" / "doc_type_queue"
    path.mkdir(parents=True)
    with closing(sqlite3.connect(path / "data.db")) as connection:
        connection.execute("CREATE TABLE ack_queue_default (_id INTEGER PRIMARY KEY, status INTEGER)")
        connection.executemany("INSERT INTO ack_queue_default VALUES (?, ?)", [(2, 3), (100, 9)])
        connection.execute(
            "CREATE TABLE queue_failure (queue_id INTEGER PRIMARY KEY, failed_at REAL, attempts INTEGER, "
            "error_type TEXT, detail TEXT, pid INTEGER, stage TEXT)")
        connection.executemany(
            "INSERT INTO queue_failure VALUES (?, 1.0, 1, 'ValueError', 'boom', 1, 'graph')",
            [(1,), (2,), (100,)],
        )
        connection.commit()
    rows = inspect_failures(tmp_path, resolved=True, limit=1)
    assert [row["id"] for row in rows] == [2]
    assert rows[0]["status"] == 3
    assert [row["id"] for row in inspect_failures(tmp_path, resolved=True, limit=2)] == [2, 100]


def test_interrupted_scan_returns_partial_instead_of_crashing(tmp_path, monkeypatch, caplog):
    import logging

    _synthetic_queue_db(tmp_path, failed_ids=(4999, 5000))
    monkeypatch.setattr("shyhurricane.queue_failures.PROGRESS_HANDLER_BUDGET", 1)
    with caplog.at_level(logging.WARNING, logger="shyhurricane.queue_failures"):
        assert inspect_failures(tmp_path) == []
    assert "stopped after" in caplog.text


def test_interrupted_scan_returns_partial_with_fallback_details(tmp_path, monkeypatch, caplog):
    import logging

    # With many candidates the progress handler trips mid-scan, after some
    # candidates are collected but before their details are fetched.
    _synthetic_queue_db(tmp_path, failed_ids=list(range(4501, 5001)))
    monkeypatch.setattr("shyhurricane.queue_failures.PROGRESS_HANDLER_BUDGET", 14_500)
    with caplog.at_level(logging.WARNING, logger="shyhurricane.queue_failures"):
        rows = inspect_failures(tmp_path, limit=1000)
    assert "stopped after" in caplog.text
    assert 0 < len(rows) < 500
    assert rows[0]["id"] == 4501
    assert [row["id"] for row in rows] == sorted(row["id"] for row in rows)
    assert all(row["status"] == 9 for row in rows)
    assert all(row["detail"] == "Details unavailable" and row["error_type"] == "Unknown" for row in rows)


def test_nonpositive_limit_returns_empty(tmp_path):
    _synthetic_queue_db(tmp_path, failed_ids=(5000,))
    assert inspect_failures(tmp_path, limit=0) == []


def test_null_failure_detail_falls_back(tmp_path):
    _synthetic_queue_db(tmp_path, failed_ids=(5000,), null_detail_ids=(5000,))
    assert inspect_failures(tmp_path)[0]["detail"] == "Details unavailable"


def test_non_interrupted_database_error_propagates(tmp_path):
    import pytest

    path = tmp_path / "queues" / "doc_type_queue"
    path.mkdir(parents=True)
    with closing(sqlite3.connect(path / "data.db")) as connection:
        connection.execute("CREATE TABLE queue_failure (queue_id INTEGER PRIMARY KEY)")
        connection.commit()
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        inspect_failures(tmp_path)
