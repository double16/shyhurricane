"""Exact-key cache leases without holding filesystem locks across nested parsers."""

import os
import sqlite3
import time
from contextlib import closing, contextmanager
from uuid import uuid4

import psutil

# How long a lease row is trusted before another process may take it over.
# This only bounds crash recovery; live waiters use a much shorter budget.
LEASE_TTL_SECONDS = 3600.0
# Default bound on how long a waiter polls for a live holder. Matches the
# 30-second timeouts used for SQLite connections and ordinary graph reads,
# and keeps a stuck holder from stalling a worker for the full lease TTL.
DEFAULT_WAIT_TIMEOUT_SECONDS = 30.0
POLL_INTERVAL_SECONDS = 0.05


@contextmanager
def cache_lease(root, reference, *, wait_timeout=DEFAULT_WAIT_TIMEOUT_SECONDS):
    """Coordinate factories in a small database independent of artifact write transactions.

    A lease held by this process is re-entrant: nested acquisition for the
    same reference returns immediately without touching the row, and the
    nested release is a no-op so the outer holder keeps the lease. Expired
    leases are taken over regardless of holder. Waiters for a live foreign
    holder poll until the holder exits or ``wait_timeout`` elapses, then
    raise ``TimeoutError``.
    """
    if wait_timeout < 0:
        raise ValueError("wait_timeout must be non-negative")
    path = root / "cache-leases.sqlite"
    token = uuid4().hex
    deadline = time.monotonic() + wait_timeout
    with closing(sqlite3.connect(path, timeout=30)) as connection:
        os.chmod(path, 0o600)
        connection.execute(
            "CREATE TABLE IF NOT EXISTS leases (ref TEXT PRIMARY KEY,pid INTEGER,token TEXT,expires REAL)"
        )
        reentrant = False
        while True:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute("SELECT pid,expires FROM leases WHERE ref=?", (reference,)).fetchone()
                if row is None or row[1] <= time.time() or not psutil.pid_exists(row[0]):
                    connection.execute(
                        "INSERT OR REPLACE INTO leases VALUES (?,?,?,?)",
                        (reference, os.getpid(), token, time.time() + LEASE_TTL_SECONDS),
                    )
                    acquired = True
                elif row[0] == os.getpid():
                    # Same process already holds a live lease (nested use):
                    # acquire without overwriting the row or its token.
                    acquired = reentrant = True
                else:
                    acquired = False
            if acquired:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Timed out after {wait_timeout} seconds waiting for cache lease {reference!r}")
            time.sleep(min(POLL_INTERVAL_SECONDS, remaining))
        try:
            yield
        finally:
            if not reentrant:
                with connection:
                    connection.execute("DELETE FROM leases WHERE ref=? AND token=?", (reference, token))
