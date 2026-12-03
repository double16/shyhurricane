"""Killable parser process; captured code is never executed."""

import contextlib
import json
import logging
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from uuid import uuid4

import psutil

from shyhurricane.graph.archive_checkpoint import ArchivePending
from shyhurricane.graph.model import restore_projection
from shyhurricane.graph.parser_diagnostics import stage as parser_stage

logger = logging.getLogger(__name__)

MAX_SECONDS = 240
MAX_RSS = 3 * 1024**3
MAX_OUTPUT_BYTES = 64 * 1024 * 1024


def parse(event, artifacts, *, document_contexts=None, open_world=False, **extract_options):
    name = "shyhurricane-parse-" + uuid4().hex
    marker = None
    if artifacts.reference_epoch == 0:
        marker = artifacts.write(
            name + "-snapshot",
            {
                "epoch": 0,
                "watermark": artifacts.connection.execute("SELECT coalesce(max(rowid),0) FROM captures").fetchone()[0],
                "policies": [],
            },
        )
    temporary_root = artifacts.root / "parser-tmp"
    temporary_root.mkdir(mode=0o700, exist_ok=True)
    invocation = temporary_root / name
    invocation.mkdir(mode=0o700)
    output = invocation / f"{name}.json"
    request = {
        "event": event,
        "root": str(artifacts.root),
        "epoch": artifacts.reference_epoch,
        "document_contexts": document_contexts,
        "open_world": open_world,
        "output": str(output),
        "snapshot_path": str(marker) if marker else artifacts.snapshot_reference,
        "extract_options": extract_options,
    }
    diagnostics = output.with_suffix(".stages")
    environment = {
        **os.environ, "_SHYHURRICANE_PARSE_CONTAINER": name,
        "_SHYHURRICANE_PARSE_DIAGNOSTICS": str(diagnostics),
        "_SHYHURRICANE_PARSE_DEADLINE": str(time.monotonic() + MAX_SECONDS),
    }
    started = time.monotonic()
    logger.debug("Graph parser started capture=%s epoch=%s", event["id"], artifacts.reference_epoch)
    with tempfile.TemporaryFile(mode="w+") as source:
        json.dump(request, source)
        source.seek(0)
        try:
            process = subprocess.Popen(
                [sys.executable, "-m", "shyhurricane.graph.parser_worker"],
                stdin=source,
                stdout=None,
                stderr=None,
                env=environment,
                start_new_session=os.name != "nt",
            )
        except OSError:
            shutil.rmtree(invocation)
            if marker:
                artifacts.delete(marker)
            logger.warning("Graph parser launch failed capture=%s epoch=%s", event["id"], artifacts.reference_epoch)
            raise
        try:
            while process.poll() is None:
                try:
                    rss = psutil.Process(process.pid).memory_info().rss
                except psutil.NoSuchProcess:
                    continue
                if time.monotonic() - started > MAX_SECONDS or rss > MAX_RSS:
                    reason = "rss_limit" if rss > MAX_RSS else "time_limit"
                    raise TimeoutError(f"Graph parser {reason}; retained source needs expansion")
                time.sleep(0.1)
            if process.returncode != 0 or not output.exists():
                raise ValueError("Graph parser failed; retained source remains available")
            if output.stat().st_size > MAX_OUTPUT_BYTES:
                raise TimeoutError("Graph parser output budget reached; expand a smaller analysis unit")
            result = {"nodes": {}, "edges": {}, "evidence": {}}
            with output.open("r") as f:
                for line in f:
                    item = json.loads(line)
                    if item["type"] == "metadata":
                        result.update(item["data"])
                    elif item["type"] in {"nodes", "edges", "evidence"}:
                        result.setdefault(item["type"], {})[item["key"]] = item["data"]
                    elif item["type"] == "error":
                        result = item["data"]
            if result.get("archive_pending"):
                raise ArchivePending()
            if "error" in result:
                detail = result.get("diagnostic", {})
                logger.warning(
                    "Graph parser failed capture=%s epoch=%s stage=%s traceback=%s",
                    event["id"],
                    artifacts.reference_epoch,
                    detail.get("stage"),
                    detail.get("traceback"),
                )
                if "sqlite_errorcode" in detail:
                    error = sqlite3.OperationalError(result["error"])
                    error.sqlite_errorcode = detail["sqlite_errorcode"]
                    error.sqlite_errorname = detail["sqlite_errorname"]
                    logger.warning("Graph parser SQLite code=%s name=%s", error.sqlite_errorcode, error.sqlite_errorname)
                    raise error
                raise ValueError(result["error"])
            return restore_projection(result)
        except ArchivePending:
            logger.info("Graph parser archive pending capture=%s", event["id"])
            raise
        except Exception as error:
            if diagnostics.exists():
                logger.warning("Graph parser stages capture=%s epoch=%s records=%s",
                               event["id"], artifacts.reference_epoch, diagnostics.read_text()[-8192:])
            logger.warning(
                "Graph parser stopped capture=%s epoch=%s elapsed=%.3f exit=%s reason=%s",
                event["id"], artifacts.reference_epoch, time.monotonic() - started,
                process.returncode, type(error).__name__,
            )
            raise
        finally:
            logger.debug("Graph parser finished capture=%s epoch=%s elapsed=%.3f exit=%s",
                         event["id"], artifacts.reference_epoch, time.monotonic() - started, process.returncode)
            if process.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    if os.name == "nt":
                        process.terminate()
                    else:
                        os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        if os.name == "nt":
                            process.kill()
                        else:
                            os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run(
                    ["docker", "rm", "-f", name],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            if diagnostics.exists():
                logger.info("Graph parser stages capture=%s epoch=%s records=%s",
                            event["id"], artifacts.reference_epoch, diagnostics.read_text()[-8192:])
            diagnostics.unlink(missing_ok=True)
            output.unlink(missing_ok=True)
            output.with_suffix(".tmp").unlink(missing_ok=True)
            shutil.rmtree(invocation)
            if marker:
                artifacts.delete(marker)


def main():
    logging.disable(logging.CRITICAL)
    request = json.load(sys.stdin)
    artifacts = None
    stage = "initialization"
    projection = None
    result = None
    try:
        from shyhurricane.graph.epoch_catalog import SnapshotArtifacts
        from shyhurricane.graph.extract import extract

        root = Path(request["root"])
        marker = request["snapshot_path"]
        artifacts = SnapshotArtifacts(root, marker)
        artifacts.map_owner = request["event"]["id"]
        stage = "extraction"
        projection = extract(
            request["event"],
            artifacts,
            document_contexts=request["document_contexts"],
            open_world=request["open_world"],
            **request.get("extract_options", {}),
        )
    except ArchivePending:
        result = {"archive_pending": True}
    except Exception as error:
        # Frame locations retain the call chain without captured values or exception messages.
        frames = traceback.extract_tb(error.__traceback__)[-32:]
        result = {
            "error": f"{type(error).__name__}: graph parser {stage} failed",
            "diagnostic": {
                "stage": stage,
                "type": type(error).__name__,
                "traceback": [f"{Path(frame.filename).name}:{frame.lineno}:{frame.name}" for frame in frames],
            },
        }
        if isinstance(error, sqlite3.Error) and hasattr(error, "sqlite_errorcode"):
            result["diagnostic"].update(sqlite_errorcode=error.sqlite_errorcode,
                                        sqlite_errorname=error.sqlite_errorname)
    finally:
        if artifacts is not None:
            artifacts.close()
        from shyhurricane.graph.performance import flush_child_metrics

        flush_child_metrics()
    output = Path(request["output"])
    temporary = output.with_suffix(".tmp")
    with temporary.open("w") as stream:
        os.chmod(temporary, 0o600)
        with parser_stage("serialization"):
            if projection is not None:
                projection.write_json(stream)
            else:
                json.dump({"type": "error", "data": result}, stream)
                stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, output)


if __name__ == "__main__":
    main()
