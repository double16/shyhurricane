"""Bounded readers for analyzer streams and packed, owned IR chunks."""

import json
import os
from collections.abc import Mapping, Sequence

ARRAYS = ("nodes", "edges", "references", "next_manifest_chunks", "next_modules", "component_groups", "component_edges")
TAG = "$graph_ir_v1"
CHUNK_BYTES = 4 * 1024 * 1024


class Records(Sequence):
    """Replayable records with bounded range reads."""

    def __init__(self, chunks, read):
        self.chunks = chunks
        self.read = read
        self.count = sum(chunk[1] for chunk in chunks)

    def __len__(self):
        return self.count

    def __iter__(self):
        for reference, count in self.chunks:
            records = self.read(reference)
            if not isinstance(records, list) or len(records) != count:
                raise ValueError("Invalid IR chunk")
            yield from records

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self.count)
            if step != 1:
                raise ValueError("IR ranges require a forward unit step")
        else:
            start = index if index >= 0 else self.count + index
            if not 0 <= start < self.count:
                raise IndexError(index)
            stop, step = start + 1, 1
        result, offset = [], 0
        for reference, count in self.chunks:
            if offset >= stop:
                break
            if offset + count > start:
                records = self.read(reference)
                if not isinstance(records, list) or len(records) != count:
                    raise ValueError("Invalid IR chunk")
                result.extend(records[max(0, start - offset):stop - offset])
            offset += count
        return result if isinstance(index, slice) else result[0]


class IRReader(Mapping):
    """Metadata mapping with explicit, replayable record collections."""

    def __init__(self, metadata, arrays, archive=None):
        self.metadata = metadata
        self.arrays = arrays
        self.archive = archive

    def __iter__(self):
        return iter(self.metadata)

    def __len__(self):
        return len(self.metadata)

    def __getitem__(self, key):
        if key == "components" and "component_groups" in self.arrays:
            return {"groups": self.arrays["component_groups"], "edges": self.arrays.get("component_edges", ())}
        if key in ARRAYS:
            return self.arrays.get(key, ())
        if key == "archive" and self.archive is not None:
            return self.archive
        return self.metadata[key]

    def __setitem__(self, key, value):
        self.metadata[key] = value

    def close(self):
        pass

    def persist(self, store):
        if hasattr(self, "_descriptor"):
            self._descriptor[TAG]["metadata"] = dict(self.metadata)
            self._descriptor[TAG]["archive"] = self.archive.persist(store) if self.archive is not None else None
            return self._descriptor
        arrays = {}
        for key, records in self.arrays.items():
            chunks, batch, size = [], [], 2
            for record in records:
                encoded = len(json.dumps(record, ensure_ascii=False).encode("utf-8")) + 1
                if batch and (len(batch) >= 500 or size + encoded > CHUNK_BYTES):
                    chunks.append([store.put("ir-chunk", batch), len(batch)])
                    batch, size = [], 2
                batch.append(record)
                size += encoded
            if batch:
                chunks.append([store.put("ir-chunk", batch), len(batch)])
            arrays[key] = chunks
        self._descriptor = {TAG: {"metadata": dict(self.metadata), "arrays": arrays,
                                  "archive": self.archive.persist(store) if self.archive is not None else None}}
        return self._descriptor


def open_ir(value, read):
    if isinstance(value, dict) and TAG in value:
        state = value[TAG]
        reader = IRReader(state["metadata"],
                        {key: Records(chunks, read) for key, chunks in state["arrays"].items()},
                        open_ir(state["archive"], read) if state["archive"] is not None else None)
        reader._descriptor = value
        return reader
    return value


class IRResult(IRReader):
    """Index file ranges rather than retaining decoded analyzer arrays."""

    def __init__(self, file_path, unlink_on_close=False):
        self.file_path = file_path
        self.unlink_on_close = unlink_on_close
        metadata, archive_metadata, chunks, pending = {}, None, {}, {}
        ended = False
        with open(file_path, "rb") as stream:
            while True:
                offset = stream.tell()
                line = stream.readline()
                if not line:
                    break
                if ended or not line.endswith(b"\n"):
                    raise ValueError("Truncated or trailing IR output")
                item = json.loads(line)
                if not isinstance(item, dict) or set(item) != {"type", "data"}:
                    raise ValueError("Invalid IR envelope")
                kind, data = item["type"], item["data"]
                if not isinstance(kind, str):
                    raise ValueError("Invalid IR record type")
                if kind == "metadata":
                    if not isinstance(data, dict) or any(key in data for key in (*ARRAYS, "archive", "components")):
                        raise ValueError("Invalid IR metadata")
                    metadata.update(data)
                elif kind == "archive_metadata":
                    if (not isinstance(data, dict) or archive_metadata is not None
                            or any(key in data for key in (*ARRAYS, "archive", "components"))):
                        raise ValueError("Invalid archived IR metadata")
                    archive_metadata = data
                elif kind == "end":
                    ended = True
                elif kind.removeprefix("archive_") in ARRAYS:
                    field = kind.removeprefix("archive_")
                    if field in {"component_groups", "next_manifest_chunks"}:
                        valid = isinstance(data, list)
                    else:
                        valid = isinstance(data, dict)
                    if not valid:
                        raise ValueError("Invalid IR record data")
                    if field == "nodes" and not isinstance(data.get("id"), str):
                        raise ValueError("Invalid IR node identity")
                    if field in {"edges", "component_edges"} and not {"source", "target"} <= data.keys():
                        raise ValueError("Invalid IR edge endpoints")
                    entry = pending.get(kind)
                    if entry and (entry[2] >= 500 or stream.tell() - entry[0] > CHUNK_BYTES):
                        chunks.setdefault(kind, []).append(((entry[0], entry[1], kind), entry[2]))
                        entry = None
                    if entry is None:
                        entry = [offset, stream.tell(), 0]
                        pending[kind] = entry
                    entry[1], entry[2] = stream.tell(), entry[2] + 1
                else:
                    raise ValueError("Unknown IR record type")
        if any(key.startswith("archive_") for key in chunks.keys() | pending.keys()) and archive_metadata is None:
            raise ValueError("Missing archived IR metadata")
        if metadata.get("ir_format") == 1 and not ended:
            raise ValueError("Incomplete IR output")
        for kind, (start, end, count) in pending.items():
            chunks.setdefault(kind, []).append(((start, end, kind), count))
        if archive_metadata is not None and "source_sha256" in metadata:
            archive_metadata["source_sha256"] = metadata["source_sha256"]
        arrays = {key: Records(value, self._read_range) for key, value in chunks.items()}
        archive = None if archive_metadata is None else IRReader(
            archive_metadata, {key: arrays["archive_" + key] for key in ARRAYS if "archive_" + key in arrays})
        super().__init__(metadata, {key: value for key, value in arrays.items() if key in ARRAYS}, archive)

    def _read_range(self, reference):
        start, end, kind = reference
        with open(self.file_path, "rb") as stream:
            stream.seek(start)
            records = []
            while stream.tell() < end:
                item = json.loads(stream.readline())
                if item["type"] == kind:
                    records.append(item["data"])
            return records

    def close(self):
        if self.unlink_on_close:
            try:
                os.unlink(self.file_path)
            except FileNotFoundError:
                pass
