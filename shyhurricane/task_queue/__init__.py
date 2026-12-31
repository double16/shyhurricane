from __future__ import annotations

import atexit
import faulthandler
import logging
import multiprocessing
import os
import signal
from multiprocessing import Process, Queue
from queue import Empty

import persistqueue

from shyhurricane.embedder_cache import EmbedderCache
from shyhurricane.generator_config import GeneratorConfig
from shyhurricane.haystack_lifecycle import close_haystack_resources
from shyhurricane.mcp_server.generator_config import get_generator_config
from shyhurricane.persistent_queue import (
    QueueMaintenance,
    get_doc_type_queue,
    get_scan_finding_queue,
    open_persistent_queue,
)
from shyhurricane.task_queue.dir_busting_worker import dir_busting_worker
from shyhurricane.task_queue.finding_retry import run as retry_finding
from shyhurricane.task_queue.finding_worker import FindingContext, save_finding_worker
from shyhurricane.task_queue.port_scan_worker import PortScanContext, port_scan_worker
from shyhurricane.task_queue.spider_worker import spider_worker
from shyhurricane.task_queue.types import (
    DirBustingQueueItem,
    DirBustingResultItem,
    PortScanQueueItem,
    SaveFindingQueueItem,
    SpiderQueueItem,
    SpiderResultItem,
    TaskPool,
    TaskWorkerIPC,
    prepare_worker_process,
)
from shyhurricane.utils import PortScanResults, get_log_timestamp

logger = logging.getLogger(__name__)


def start_task_worker(
        db: str, ingest_queue_path: str, pool_size: int = 1, log_timestamp: str | None = None, stop_event=None
) -> TaskWorkerIPC:
    assert pool_size > 0
    log_timestamp = log_timestamp or get_log_timestamp()
    task_queue = multiprocessing.Queue()
    spider_result_queue = multiprocessing.Queue()
    port_scan_result_queue = multiprocessing.Queue()
    dir_busting_result_queue = multiprocessing.Queue()
    processes = []
    for idx in range(pool_size):
        proc = Process(target=_task_router, kwargs={
            "db": db,
            "ingest_queue_path": ingest_queue_path,
            "task_queue": task_queue,
            "spider_result_queue": spider_result_queue,
            "port_scan_result_queue": port_scan_result_queue,
            "dir_busting_result_queue": dir_busting_result_queue,
            "generator_config": get_generator_config(),
            "log_timestamp": log_timestamp,
            "stop_event": stop_event,
        })
        proc._shyhurricane_monitor_process_group = hasattr(os, "setsid")
        proc.start()
        processes.append(proc)
    return TaskWorkerIPC(
        task_queue=task_queue,
        spider_result_queue=spider_result_queue,
        port_scan_result_queue=port_scan_result_queue,
        dir_busting_result_queue=dir_busting_result_queue,
        task_pool=TaskPool(processes),
    )


def _task_router(db: str,
                 ingest_queue_path: str,
                 task_queue: Queue,
                 spider_result_queue: Queue[SpiderResultItem],
                 port_scan_result_queue: Queue[PortScanResults],
                 dir_busting_result_queue: Queue[DirBustingResultItem],
                 generator_config: GeneratorConfig,
                 log_timestamp: str | None = None,
                 stop_event=None,
                 ):
    log_timestamp = log_timestamp or get_log_timestamp()
    prepare_worker_process()
    try:
        faulthandler.register(signal.SIGUSR1)
        logger.info(f"Starting task router in PID {os.getpid()}")

        embedder_cache = EmbedderCache(generator_config=generator_config)

        ingest_queue = open_persistent_queue(ingest_queue_path, auto_resume=False)
        atexit.register(ingest_queue.close)

        doc_type_queue = get_doc_type_queue(db)
        atexit.register(doc_type_queue.close)

        port_scan_ctx = None
        finding_ctx = None
        scan_finding_queue = get_scan_finding_queue(db)
        scan_finding_queue.resume_unack_tasks()
        atexit.register(scan_finding_queue.close)
        scan_maintenance = QueueMaintenance(scan_finding_queue)

        while stop_event is None or not stop_event.is_set():
            scan_maintenance.check()
            queued_scan = False
            try:
                try:
                    item = task_queue.get(timeout=1)
                except TypeError:
                    item = task_queue.get()
            except Empty:
                if stop_event is not None and stop_event.is_set():
                    break
                try:
                    item = scan_finding_queue.get(block=False)
                    queued_scan = True
                except persistqueue.Empty:
                    continue
            if stop_event is not None and stop_event.is_set():
                if queued_scan:
                    scan_finding_queue.nack(item)
                break
            logger.debug(f"Processing {item.__class__.__name__} in PID {os.getpid()}")
            try:
                if isinstance(item, SpiderQueueItem):
                    spider_worker(item, ingest_queue, spider_result_queue)

                elif isinstance(item, PortScanQueueItem):
                    if port_scan_ctx is None:
                        port_scan_ctx = PortScanContext(db=db, embedder_cache=embedder_cache)
                        port_scan_ctx.warm_up()
                    port_scan_worker(port_scan_ctx, item, port_scan_result_queue, stop_event=stop_event)

                elif isinstance(item, DirBustingQueueItem):
                    dir_busting_worker(item, ingest_queue, dir_busting_result_queue)

                elif isinstance(item, SaveFindingQueueItem):
                    def save():
                        nonlocal finding_ctx
                        if finding_ctx is None:
                            context = FindingContext(
                                db=db,
                                generator_config=generator_config,
                                embedder_cache=embedder_cache,
                                doc_type_queue=doc_type_queue, log_timestamp=log_timestamp)
                            context.warm_up()
                            finding_ctx = context
                        save_finding_worker(finding_ctx, item)
                    retry_finding(save, stop_event)

                if queued_scan:
                    scan_finding_queue.ack(item)
                    scan_maintenance.count += 1

            except KeyboardInterrupt:
                break
            except BaseException as e:
                if queued_scan:
                    scan_finding_queue.ack_failed(item)
                logger.error(f"Error running {item.__class__.__name__} in PID {os.getpid()}", exc_info=e)

    except KeyboardInterrupt:
        pass
    finally:
        close_haystack_resources()
        for result_queue in (spider_result_queue, port_scan_result_queue, dir_busting_result_queue):
            result_queue.cancel_join_thread()
    logger.info(f"Finished task router in PID {os.getpid()}")
