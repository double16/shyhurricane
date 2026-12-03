"""Isolated-process memory regression for retained IR ingestion and expansion."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("scale", [1, 2])
def test_retained_ir_memory_bound(tmp_path, scale):
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), str(tmp_path), str(scale)],
        capture_output=True, text=True, timeout=300, check=False,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2]), "DATA_DIR": str(tmp_path)},
    )
    assert result.returncode == 0, result.stderr
    measurements = json.loads(result.stdout)
    assert measurements["nodes"] == 171175 * scale
    assert measurements["edges"] == 146817 * scale
    assert measurements["payload_bytes"] >= 70862815 * scale
    # The graph projection has fixed budgets; decoded IR must not determine peak memory.
    assert measurements["rss_growth"] < 160 * 1024 * 1024
    assert measurements["projected_nodes"] <= 10000
    assert measurements["projected_edges"] <= 20000
    assert measurements["isolated"] == (171175 - 146818) * scale
    print(json.dumps(measurements, sort_keys=True))


def memory_probe(directory, scale):
    import threading
    import time

    import psutil

    from shyhurricane.graph.archive_checkpoint import ArchivePending
    from shyhurricane.graph.artifacts import ArtifactStore
    from shyhurricane.graph.detail_recipe import resolve
    from shyhurricane.graph.discovery_manifest import archive_ir
    from shyhurricane.graph.extract import apply_javascript
    from shyhurricane.graph.ir import IRResult
    from shyhurricane.graph.ir_index import index_ir
    from shyhurricane.graph.model import Projection, capture_event

    root = Path(directory)
    ir_path = root / "large.jsonl"
    node_count, edge_count, payload_bytes = 171175 * scale, 146817 * scale, 0
    with ir_path.open("w") as stream:
        def emit(kind, data):
            nonlocal payload_bytes
            encoded = json.dumps(data, separators=(",", ":"))
            payload_bytes += len(encoded.encode())
            stream.write('{"type":' + json.dumps(kind) + ',"data":' + encoded + '}\n')

        emit("metadata", {"ir_format": 1, "analysis": {"mode": "full"}})
        for i in range(node_count):
            emit("nodes", {"id": str(i), "kind": "symbol", "snippet": "x" * 350})
        # Each independently scaled block retains the same proportion of isolated nodes.
        for block in range(scale):
            base = block * 171175
            for i in range(146817):
                emit("edges", {"source": str(base + i), "target": str(base + i + 1), "kind": "FLOWS_TO"})
        emit("end", None)
    process = psutil.Process(os.getpid())
    baseline = process.memory_info().rss
    peak = [baseline]
    stopped = threading.Event()

    def sample():
        while not stopped.wait(0.01):
            peak[0] = max(peak[0], process.memory_info().rss)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    started = time.monotonic()
    store = ArtifactStore(str(root / "assessment"))
    reader = IRResult(ir_path, unlink_on_close=True)
    event = capture_event({"url": "https://example.com/app.js", "method": "GET", "response_headers": {},
                           "response_body": "", "timestamp": "2026-01-01T00:00:00Z"})
    try:
        retained = store.write("large-ir", reader)
        reader.close()
        reader = store.read(retained)
        with index_ir(reader) as (_, isolated):
            isolated_count = len(isolated)
        while True:
            try:
                archive_ir(store, event, event["data"]["url"], "app.js", reader)
                break
            except ArchivePending:
                continue
        projection = Projection(event)
        page = projection.resource(projection.url)
        apply_javascript(projection, page, "app.js", reader, lambda *args, **kwargs: None, [])
        assert len(resolve(store, {"ir_artifact": retained, "edge_offset": edge_count - 100,
                                   "edge_limit": 100})["edges"]) == 100
        store.close()
        store = ArtifactStore(str(root / "assessment"))
        assert len(store.read(retained).get("nodes")) == node_count
        peak[0] = max(peak[0], process.memory_info().rss)
        return {"nodes": node_count, "edges": edge_count, "payload_bytes": payload_bytes,
                "rss_growth": peak[0] - baseline, "isolated": isolated_count,
                "projected_nodes": len(projection.nodes), "projected_edges": len(projection.edges),
                "seconds": round(time.monotonic() - started, 2)}
    finally:
        reader.close()
        store.close()
        stopped.set()
        sampler.join()


if __name__ == "__main__":
    print(json.dumps(memory_probe(sys.argv[1], int(sys.argv[2]))))
