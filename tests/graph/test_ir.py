"""File-backed and retained IR use the same bounded expansion contract."""

import json
import subprocess

import pytest

from shyhurricane.graph import archive_checkpoint
from shyhurricane.graph.archive_checkpoint import ArchivePending
from shyhurricane.graph.artifacts import ArtifactStore
from shyhurricane.graph.detail_recipe import resolve
from shyhurricane.graph.discovery_manifest import archive_ir
from shyhurricane.graph.ir import TAG, IRReader, IRResult, Records, open_ir
from shyhurricane.graph.ir_index import index_ir


def write_ir(path, nodes=1201, archive=False):
    with path.open("w") as stream:
        def emit(kind, data):
            stream.write(json.dumps({"type": kind, "data": data}) + "\n")

        emit("metadata", {"ir_format": 1, "source_sha256": "hash", "analysis": {"mode": "full"}})
        for prefix in ("", "archive_") if archive else ("",):
            if prefix:
                emit("archive_metadata", {"analysis": {"mode": "full"}})
            for i in range(nodes):
                emit(prefix + "nodes", {"id": str(i), "kind": "symbol", "snippet": "x" * 20})
            emit(prefix + "edges", {"source": "0", "target": "1", "kind": "FLOWS_TO"})
        emit("end", None)
    return IRResult(path, unlink_on_close=True)


def test_chunk_roundtrip_owned_replay_and_expansion(graph_paths, tmp_path):
    store = ArtifactStore("db")
    ir = write_ir(tmp_path / "ir.jsonl", archive=True)
    try:
        ref = store.write("ir", ir)
        store.blobs.own("test-ir", ref)
        assert store.write("ir", ir) == ref
        ir.close()
        store.close()
        store = ArtifactStore("db")
        restored = store.read(ref)
        assert len(restored.get("nodes")) == 1201
        assert len(restored.get("archive").get("nodes")) == 1201
        assert restored.get("archive").get("source_sha256") == "hash"
        assert [n["id"] for n in restored.get("nodes")[499:502]] == ["499", "500", "501"]
        assert restored.get("nodes")[-1]["id"] == "1200"
        assert len(list(restored.get("nodes"))) == 1201
        detail = resolve(store, {"ir_artifact": ref, "edge_offset": 0, "edge_limit": 1})
        assert [n["id"] for n in detail["nodes"]] == ["0", "1"]
        isolated = resolve(store, {"ir_artifact": ref, "node_ids": ["1200", "missing"]})
        assert [n["id"] for n in isolated["nodes"]] == ["1200"]
        children = store.connection.execute("SELECT count(*) FROM graph_edges WHERE parent=?", (ref,)).fetchone()[0]
        assert children >= 4
        assert not list(graph_paths.rglob("*.jsonl"))
        assert not list(graph_paths.rglob("ir-chunk*"))
    finally:
        ir.close()
        store.close()


def test_file_ranges_and_disk_index(tmp_path):
    ir = write_ir(tmp_path / "ir.jsonl")
    try:
        assert ir.get("nodes")[0]["id"] == "0"
        assert len(ir.get("nodes")[1000:2000]) == 201
        with pytest.raises(IndexError):
            ir.get("nodes")[1201]
        with pytest.raises(ValueError):
            ir.get("nodes")[::2]
        with index_ir(ir) as (count, isolated):
            assert count == 1
            assert len(isolated) == 1199
            assert "0" not in isolated[0:2000] and "1200" in isolated[0:2000]
        ir.close()
        ir.close()
    finally:
        ir.close()


@pytest.mark.parametrize("text", [
    '{"type":"metadata","data":{"ir_format":1}}\n',
    '{"type":"unknown","data":{}}\n',
    '{"type":"nodes","data":{}}',
    '{"type":"end","data":null}\n{"type":"nodes","data":{}}\n',
    'not json\n',
    '[]\n',
    '{"type":0,"data":{}}\n',
    '{"type":"metadata","data":{"nodes":[]}}\n',
    '{"type":"archive_metadata","data":[]}\n',
    '{"type":"archive_nodes","data":{"id":"x"}}\n',
    '{"type":"archive_metadata","data":{}}\n' * 2,
    '{"type":"nodes","data":[]}\n',
    '{"type":"nodes","data":{}}\n',
    '{"type":"edges","data":{}}\n',

])
def test_invalid_stream_rejected(tmp_path, text):
    path = tmp_path / "bad.jsonl"
    path.write_text(text)
    with pytest.raises((ValueError, KeyError)):
        IRResult(path)


@pytest.mark.parametrize("read", [lambda _: {}, lambda _: []])
def test_invalid_chunks_rejected(read):
    records = Records([("missing", 1)], read)
    with pytest.raises(ValueError):
        list(records)
    with pytest.raises(ValueError):
        records[:1]


def test_oversized_record_chunks_and_empty_arrays(graph_paths):
    store = ArtifactStore("db")
    reader = IRReader({}, {"nodes": [{"id": "big", "snippet": "x" * (4 * 1024 * 1024)}, {"id": "small"}]})
    try:
        ref = store.write("ir", reader)
        restored = store.read(ref)
        assert len(restored.get("nodes")) == 2
        assert len(restored.get("edges")) == 0
        assert restored.get("unknown", "default") == "default"
        assert len(reader.persist(store)[TAG]["arrays"]["nodes"]) == 2
        assert open_ir({"old": "artifact"}, store.read) == {"old": "artifact"}
        restored.close()
    finally:
        store.close()


def test_file_backed_archive_resumes_after_reopen(graph_paths, event, tmp_path, monkeypatch):
    store = ArtifactStore("db")
    capture = store.register(event())
    ir = write_ir(tmp_path / "ir.jsonl")
    key = "pinned-ir"
    store.archive_analysis(key, lambda: ir)
    monkeypatch.setattr(archive_checkpoint, "remaining_seconds", lambda: 0)
    with pytest.raises(ArchivePending):
        archive_ir(store, capture, capture["data"]["url"], "app.js", ir)
    ir.close()
    store.close()
    store = ArtifactStore("db")
    try:
        restored = store.archive_analysis(key, lambda: pytest.fail("must replay retained chunks"))
        monkeypatch.setattr(archive_checkpoint, "remaining_seconds", lambda: 240)
        unit = archive_ir(store, capture, capture["data"]["url"], "app.js", restored)
        assert store.connection.execute(
            "SELECT discovery,flow FROM graph_manifest_units WHERE id=?", (unit,)
        ).fetchone() == ("complete", "complete")
        assert store.connection.execute("SELECT count(*) FROM graph_archive_progress").fetchone()[0] == 1
    finally:
        store.close()


@pytest.mark.parametrize("mode", ["full", "summary"])
def test_actual_analyzer_streams_archive(tmp_path, mode):
    path = tmp_path / "actual.jsonl"
    source = "\n".join(f"const x{i} = location.hash;" for i in range(2100))
    with path.open("wb") as stream:
        subprocess.run(
            ["node", "src/docker/unix_command/graph-analysis/analyze.cjs"],
            input=json.dumps({"source": source, "mode": mode}).encode(), stdout=stream,
            check=True, timeout=60,
        )
    reader = IRResult(path)
    assert len(reader.get("nodes")) > 0
    if mode == "summary":
        archive = reader.get("archive")
        assert len(archive.get("nodes")) > len(reader.get("nodes"))
        assert len(archive.get("components")["groups"]) > 0
        assert "archive" not in reader.metadata
    else:
        assert reader.get("archive") is None
    reader.close()


@pytest.mark.parametrize("cache", ["0", "268435456"])
def test_failed_persistence_closes_factory_reader(graph_paths, tmp_path, monkeypatch, cache):
    store = ArtifactStore("db")
    path = tmp_path / "failed.jsonl"
    reader = write_ir(path, nodes=1)
    monkeypatch.setenv("GRAPH_ARTIFACT_CACHE_MAX_BYTES", cache)

    def fail(*args, **kwargs):
        raise ValueError("storage failed")

    monkeypatch.setattr(store.blobs, "put", fail)
    try:
        with pytest.raises(ValueError, match="storage failed"):
            store.archive_analysis("failing", lambda: reader)
        assert not path.exists()
    finally:
        store.close()


@pytest.mark.parametrize("pending", [False, True])
def test_deferred_file_backed_source_expands_and_replays(graph_paths, event, tmp_path, monkeypatch, pending):
    from unittest.mock import MagicMock

    from shyhurricane.graph import expansion
    from shyhurricane.graph.expansion import Expansions

    store = ArtifactStore("db")
    capture = store.register(event())
    path = store.write("source", {"source": "const a=1", "filename": "a.js", "contexts": []})
    unit = store.manifest.unit(capture["id"], "deferred.js", artifact=path)
    reader_path = tmp_path / "deferred.jsonl"
    reader = write_ir(reader_path, nodes=2)
    runner = MagicMock(return_value=reader)
    monkeypatch.setattr("shyhurricane.graph.extract.run_javascript", runner)
    publish = MagicMock()
    monkeypatch.setattr(expansion.UnitPublisher, "publish", publish)
    jobs = Expansions(store, MagicMock())
    try:
        jobs.accept({**capture, "analysis_unit_id": unit}, 1)
        if pending:
            with monkeypatch.context() as patch:
                patch.setattr("shyhurricane.graph.discovery_manifest.archive_ir",
                              MagicMock(side_effect=ArchivePending()))
                assert jobs.step() and jobs.available()
            assert not reader_path.exists()
            store.close()
            store = ArtifactStore("db")
            jobs = Expansions(store, MagicMock())
        assert jobs.step()
        assert store.connection.execute("SELECT state,error FROM graph_expansions").fetchone() == ("done", "")
        runner.assert_called_once()
        assert not reader_path.exists()
        publish.assert_called_once()
        assert len(publish.call_args.args[0].nodes) >= 2
    finally:
        store.close()


def test_projection_stream_matches_snapshot(event):
    import io

    from shyhurricane.graph.model import Projection, projection_snapshot

    projection = Projection(event())
    source = projection.resource(projection.url)
    target = projection.node("symbol", "x", context_urls=["https://example.com/"])
    projection.fact(source, target, "CONTAINS", "fixture")
    output = io.StringIO()
    projection.write_json(output)
    snapshot = {"nodes": {}, "edges": {}, "evidence": {}}
    for line in output.getvalue().splitlines():
        record = json.loads(line)
        if record["type"] == "metadata":
            snapshot.update(record["data"])
        else:
            snapshot[record["type"]][record["key"]] = record["data"]
    assert snapshot == projection_snapshot(projection)
