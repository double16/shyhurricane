import atexit
import faulthandler
import json
import logging
import multiprocessing
import os
import signal
import time
from typing import TYPE_CHECKING, Optional, Tuple

import persistqueue
import torch
from haystack import Pipeline

from shyhurricane.doc_type_model_map import map_mime_to_type
from shyhurricane.generator_config import GeneratorConfig
from shyhurricane.graph.ingest import GraphCaptureError
from shyhurricane.haystack_lifecycle import close_haystack_resources
from shyhurricane.index.javascript_analysis import analyze_document, javascript_url_from_map, source_map_candidates
from shyhurricane.index.web_resources_pipeline import build_doc_type_pipeline, build_ingest_pipeline, build_stores
from shyhurricane.persistent_queue import (
    get_doc_type_queue,
    get_ingest_queue,
    get_scan_finding_queue,
    persistent_queue_get,
)
from shyhurricane.server_config import get_server_config
from shyhurricane.task_queue.types import prepare_worker_process
from shyhurricane.utils import get_log_path, get_log_timestamp, log_gpu_memory_summary, log_heap_stats

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from shyhurricane.task_queue.types import TaskPool

# Total attempts per ingest item for retryable graph-capture failures before
# ack_failed; matches the four-attempt bound used for finding dependencies.
MAX_INGEST_GRAPH_CAPTURE_ATTEMPTS = 4


def _attempt_key(item):
    """Hashable attempt-counter key for an ingest item (payloads are usually strings)."""
    try:
        hash(item)
    except TypeError:
        return repr(item)
    return item


def _wait_for_health(health_state, stop_event=None) -> bool:
    if stop_event is not None and stop_event.is_set():
        return False
    if health_state is None:
        return True
    while not health_state.is_set():
        if stop_event is not None and stop_event.is_set():
            return False
        if hasattr(health_state, "wait"):
            health_state.wait(timeout=1)
        else:
            return False
    return True


def _ingest_worker(db: str, generator_config: GeneratorConfig, health_state=None,
                   log_timestamp: str | None = None, stop_event=None, open_world: bool | None = None):
    prepare_worker_process(create_process_group=False)
    try:
        faulthandler.register(signal.SIGUSR1)
        logger.info(f"Index worker starting in PID {os.getpid()}")

        queue = get_ingest_queue(db)
        atexit.register(queue.close)
        queue.resume_unack_tasks()

        doc_type_queue = get_doc_type_queue(db)
        atexit.register(doc_type_queue.close)

        scan_finding_queue = None
        content_store = None

        index_log_path = get_log_path(db, f"index-{log_timestamp or get_log_timestamp()}.jsonl")

        if not _wait_for_health(health_state, stop_event):
            return

        pipeline: Pipeline = build_ingest_pipeline(db=db, generator_config=generator_config)
        logger.info(f"Index worker ready in PID {os.getpid()}, logging to {index_log_path}")
        queue_items = iter(persistent_queue_get(queue, shrink_count=1000, stop_event=stop_event))
        # In-memory attempt counts for GraphCaptureError retries: the queue
        # exposes no per-item delivery count, so nack re-delivers the same
        # payload. Entries are removed on ack/ack_failed, so this stays bounded
        # by the number of items currently retrying.
        graph_capture_attempts = {}
        while _wait_for_health(health_state, stop_event):
            try:
                item = next(queue_items)
            except StopIteration:
                break
            if health_state is not None and not health_state.is_set():
                queue.nack(item)
                continue
            logger.debug(f"Processing {item[0:128]} in PID {os.getpid()}")

            if index_log_path is not None:
                try:
                    with open(index_log_path, "a") as index_log:
                        index_log.write(item)
                        if not item.endswith("\n"):
                            index_log.write("\n")
                except Exception as e:
                    logger.error("Failed to write index log at %s: %s", index_log_path, e)
                    index_log_path = None

            try:
                from shyhurricane.graph.artifacts import ArtifactStore
                from shyhurricane.index.next_chunks import TASK, fetch_task

                input_text = str(item)
                if input_text.startswith('{"' + TASK + '":'):
                    artifacts = ArtifactStore(db)
                    try:
                        input_text = fetch_task(
                            input_text,
                            open_world=get_server_config().open_world if open_world is None else open_world,
                            artifacts=artifacts,
                        )
                    finally:
                        artifacts.close()
                    if input_text is not None:
                        queue.put(input_text)
                    graph_capture_attempts.pop(_attempt_key(item), None)
                    queue.ack(item)
                    continue
                output = pipeline.run({"input_router": {"text": input_text}})

                for doc in output.get("output", {}).get("documents", []):
                    if doc.meta.get("type") == "content":
                        doc_type_queue.put(doc)
                        if (map_mime_to_type(doc.meta.get("content_type", "")) == "javascript" or source_map_candidates(
                                doc.meta.get("url", ""))
                                or javascript_url_from_map(doc.meta.get("url", ""))):
                            if scan_finding_queue is None:
                                scan_finding_queue = get_scan_finding_queue(db)
                                atexit.register(scan_finding_queue.close)
                                content_store = build_stores(db, {"content"})["content"]
                            try:
                                from shyhurricane.graph.artifacts import ArtifactStore

                                artifacts = ArtifactStore(db)
                                try:
                                    analyze_document(doc, get_server_config().open_world if open_world is None else open_world,
                                                     content_store, scan_finding_queue, artifacts=artifacts)
                                finally:
                                    artifacts.close()
                            except Exception as exc:
                                logger.warning("JavaScript analysis failed for %s: %s", doc.meta.get("url"), exc)

                graph_capture_attempts.pop(_attempt_key(item), None)
                queue.ack(item)
            except Exception as e:
                cause = e
                while cause is not None and not isinstance(cause, GraphCaptureError):
                    cause = cause.__cause__
                if cause is not None:
                    key = _attempt_key(item)
                    attempts = graph_capture_attempts.get(key, 0) + 1
                    if attempts >= MAX_INGEST_GRAPH_CAPTURE_ATTEMPTS:
                        graph_capture_attempts.pop(key, None)
                        logger.warning(
                            "Graph capture failed %d times for %s; marking ingest item failed",
                            attempts, len(item))
                        queue.ack_failed(item)
                    else:
                        graph_capture_attempts[key] = attempts
                        queue.nack(item)
                        if stop_event is not None:
                            stop_event.wait(1)
                        else:
                            time.sleep(1)
                else:
                    graph_capture_attempts.pop(_attempt_key(item), None)
                    queue.ack_failed(item)
                url = None
                try:
                    url = json.loads(item).get("request", {}).get("endpoint", None)
                except Exception:
                    pass
                logger.error(f"Error in ingestion pipeline for {url} {len(item)} bytes, {e}:\n{item[0:1024]} ...",
                             exc_info=e)
    except KeyboardInterrupt:
        pass
    finally:
        close_haystack_resources()
    logger.info(f"Index worker finished in PID {os.getpid()}")


def _ingest_watcher(db: str, generator_config: GeneratorConfig, health_state=None,
                    log_timestamp: str | None = None, stop_event=None, open_world: bool | None = None):
    log_timestamp = log_timestamp or get_log_timestamp()
    prepare_worker_process()
    process = None
    try:
        while stop_event is None or not stop_event.is_set():
            worker_options = {"stop_event": stop_event}
            if open_world is not None:
                worker_options["open_world"] = open_world
            process = multiprocessing.Process(
                target=_ingest_worker,
                args=(db, generator_config, health_state, log_timestamp),
                kwargs=worker_options,
            )
            process.start()
            process.join()
            exitcode = process.exitcode
            process.close()
            process = None
            if exitcode != 0:
                break
            if health_state is not None:
                _wait_for_health(health_state, stop_event)
    except KeyboardInterrupt:
        pass
    finally:
        if process is not None:
            process.terminate()
            process.join()
            process.close()


def is_current_process_in_bad_state() -> bool:
    """
    Determine if this process is in a bad state. In a unified memory architecture, allocating GPU memory beyond a
    certain amount is considered a bad state. Other conditions should be added here as needed.
    """
    if getattr(torch.backends, "mps", None) and torch.backends.mps.is_available():
        try:
            driver = torch.mps.driver_allocated_memory()
            recommended_max = torch.mps.recommended_max_memory()
            if driver > recommended_max:
                logger.warning(f"MPS driver memory {driver} exceeds recommended max {recommended_max}")
                return True
        except AttributeError:
            logger.debug("PyTorch MPS backend available, but memory APIs unsupported in this version.")

    return False


def _wait_for_indexing_enabled(indexing_enabled=None, stop_event=None) -> bool:
    if stop_event is not None and stop_event.is_set():
        return False
    if indexing_enabled is None:
        return True
    while not indexing_enabled.is_set():
        if stop_event is not None and stop_event.is_set():
            return False
        indexing_enabled.wait(timeout=1)
    return True


def _doc_type_worker(db: str, generator_config: GeneratorConfig, health_state=None, indexing_enabled=None,
                     stop_event=None):
    prepare_worker_process(create_process_group=False)
    exit_code = -1
    try:
        faulthandler.register(signal.SIGUSR1)
        logger.info(f"Document specific index worker starting in PID {os.getpid()}")

        doc_type_queue = get_doc_type_queue(db)
        atexit.register(doc_type_queue.close)
        doc_type_queue.resume_unack_tasks()

        if not _wait_for_health(health_state, stop_event):
            return 0

        pipeline: Pipeline = build_doc_type_pipeline(db=db, generator_config=generator_config)

        logger.info(f"Document specific index worker ready in PID {os.getpid()}")
        queue_items = iter(persistent_queue_get(doc_type_queue, shrink_count=100, stop_event=stop_event))
        while _wait_for_health(health_state, stop_event):
            if not _wait_for_indexing_enabled(indexing_enabled, stop_event):
                break
            if not _wait_for_health(health_state, stop_event):
                break
            try:
                item = next(queue_items)
            except StopIteration:
                break
            if health_state is not None and not health_state.is_set():
                doc_type_queue.nack(item)
                continue
            logger.debug(f"Processing document {item.id} in PID {os.getpid()}")
            try:
                pipeline.run({"input": {"documents": [item]}})
                doc_type_queue.ack(item)
                log_heap_stats()
                log_gpu_memory_summary()
                if is_current_process_in_bad_state():
                    logger.info(f"Document specific index worker exiting PID {os.getpid()}")
                    return 0
            except Exception as e:
                doc_type_queue.ack_failed(item)
                url = item.meta.get("url", "???")
                logger.error(f"Error in document specific pipeline for {url}, {item.id}, {e}", exc_info=e)
    except KeyboardInterrupt:
        exit_code = 137
    finally:
        close_haystack_resources()

    logger.info(f"Document specific index worker finished in PID {os.getpid()}")
    return exit_code


def _doc_type_watcher(db: str, generator_config: GeneratorConfig, health_state=None, indexing_enabled=None,
                      stop_event=None):
    """
    The watcher process maintains a doc type index process. It will start a new one if the process exits successfully,
    indicating it exited due to excessive memory usage.
    """
    prepare_worker_process()
    process: Optional[multiprocessing.Process] = None
    try:
        faulthandler.register(signal.SIGUSR1)
        logger.info(f"Document specific index watcher starting in PID {os.getpid()}")

        while stop_event is None or not stop_event.is_set():
            process = multiprocessing.Process(
                target=_doc_type_worker,
                args=(db, generator_config, health_state, indexing_enabled),
                kwargs={"stop_event": stop_event},
            )
            process.start()
            process.join()
            exitcode = process.exitcode
            process.close()
            process = None
            if exitcode != 0 and (health_state is None or health_state.is_set()):
                break
            if health_state is not None:
                _wait_for_health(health_state, stop_event)

    except KeyboardInterrupt:
        pass

    finally:
        if process is not None:
            try:
                process.terminate()
                process.join()
                process.close()
            except Exception:
                pass

    logger.info(f"Document specific index watcher finished in PID {os.getpid()}")


def start_ingest_worker(db: str, generator_config: GeneratorConfig, pool_size: int = 1, health_state=None,
                        indexing_enabled=None, log_timestamp: str | None = None, stop_event=None,
                        open_world: bool | None = None) -> Tuple[
    persistqueue.SQLiteAckQueue, "TaskPool"]:
    from shyhurricane.task_queue.types import TaskPool

    log_timestamp = log_timestamp or get_log_timestamp()
    processes = []

    if get_server_config().low_power:
        logger.warning(
            "low_power: document type indexing is initialized but paused; queued items will be processed when disabled"
        )
    for idx in range(pool_size):
        # These processes initialize their pipelines immediately, then wait before claiming work if paused.
        process = multiprocessing.Process(
            target=_doc_type_watcher,
            args=(db, generator_config, health_state, indexing_enabled),
            kwargs={"stop_event": stop_event},
        )
        process._shyhurricane_monitor_process_group = hasattr(os, "setsid")
        process.start()
        processes.append(process)

    # this is a light-weight process, we only need one
    ingest_process = multiprocessing.Process(
        target=_ingest_watcher, args=(db, generator_config, health_state, log_timestamp),
        kwargs={"stop_event": stop_event, "open_world": open_world},
    )
    ingest_process._shyhurricane_monitor_process_group = hasattr(os, "setsid")
    ingest_process.start()
    processes.append(ingest_process)

    queue = get_ingest_queue(db)
    return queue, TaskPool(processes)
