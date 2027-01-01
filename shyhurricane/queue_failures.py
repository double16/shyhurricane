"""Read retained queue failures: uv run python -m shyhurricane.queue_failures DATA_DIR."""

import argparse
import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path

from shyhurricane.persistent_queue import PERSISTENT_QUEUES

logger = logging.getLogger(__name__)

# VM-instruction budget for one inspection connection. The progress handler
# returns 1 (abort) once this many instructions have run, so a pathological
# scan cannot hang the CLI. A plain status scan costs a few instructions per
# row when no status index exists, so the budget must comfortably cover a
# full scan of a large queue; index-backed queries use a fraction of it.
PROGRESS_HANDLER_BUDGET = 20_000_000

_UNKNOWN_FAILURE = (None, 0, "Unknown", "Details unavailable", None, None)


def inspect_failures(root, queue=None, limit=20, resolved=False):
    """Read bounded metadata without opening queues or decoding their payloads."""
    results = []
    for name, directory in PERSISTENT_QUEUES.items():
        remaining = limit - len(results)
        if remaining <= 0:
            break
        if queue and name != queue:
            continue
        database = Path(root) / "queues" / directory / "data.db"
        if not database.exists():
            continue
        candidates = {}
        details = {}
        try:
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
                connection.set_progress_handler(lambda: 1, PROGRESS_HANDLER_BUDGET)
                present = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='queue_failure'"
                ).fetchone()
                for queue_id, status in connection.execute(
                    "SELECT _id, status FROM ack_queue_default WHERE status=9 ORDER BY _id LIMIT ?",
                    (remaining,),
                ):
                    candidates[queue_id] = status
                if resolved and present:
                    # Drive this branch from the small, primary-keyed failure
                    # table instead of probing it for every queue row. Join
                    # before LIMIT so orphan queue_failure rows without an
                    # ack_queue_default row cannot consume a limit slot.
                    for queue_id, status in connection.execute(
                        "SELECT ack._id, ack.status FROM queue_failure AS failure "
                        "JOIN ack_queue_default AS ack ON ack._id = failure.queue_id "
                        "ORDER BY ack._id LIMIT ?",
                        (remaining,),
                    ):
                        candidates[queue_id] = status
                if present and candidates:
                    candidate_ids = list(candidates)
                    placeholders = ",".join("?" * len(candidate_ids))
                    details = {
                        row[0]: row[1:]
                        for row in connection.execute(
                            "SELECT queue_id,failed_at,attempts,error_type,detail,pid,stage "
                            f"FROM queue_failure WHERE queue_id IN ({placeholders})",
                            candidate_ids,
                        )
                    }
        except sqlite3.OperationalError as error:
            if "interrupted" not in str(error).lower():
                raise
            logger.warning(
                "Queue failure inspection for %s stopped after %s instructions; "
                "returning %d result(s) collected so far",
                name, PROGRESS_HANDLER_BUDGET, min(len(candidates), remaining),
            )
        for queue_id in sorted(candidates)[:remaining]:
            detail = details.get(queue_id, _UNKNOWN_FAILURE)
            if detail[3] is None:
                detail = (detail[0], detail[1], detail[2], "Details unavailable", detail[4], detail[5])
            results.append(dict(zip(
                ("queue", "id", "status", "failed_at", "attempts", "error_type", "detail", "pid", "stage"),
                (name, queue_id, candidates[queue_id], *detail), strict=True,
            )))
    return results


def main():
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument("data_dir", type=Path)
    parser.add_argument("--queue", choices=PERSISTENT_QUEUES)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--resolved", action="store_true")
    parser.add_argument("--detail", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.limit <= 1000:
        parser.error("limit must be between 1 and 1000")
    rows = inspect_failures(args.data_dir.resolve(), args.queue, args.limit, args.resolved)
    for row in rows:
        if not args.detail:
            row["detail"] = row["detail"].splitlines()[-1][:500]
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
