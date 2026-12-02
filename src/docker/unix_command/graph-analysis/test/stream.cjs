const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const { analyze } = require("../analyze.cjs");

for (const mode of ["full", "summary"]) {
  test(`CLI streams ${mode} graphs and archived arrays without embedding payloads in metadata`, () => {
    const source = Array.from({ length: 2100 }, (_, i) => `const x${i} = location.hash;`).join("\n");
    const expected = analyze(source, "source.js", mode);
    const result = spawnSync(process.execPath, [path.join(__dirname, "../analyze.cjs")], {
      input: JSON.stringify({ source, mode }), encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
    });
    assert.equal(result.status, 0, result.stderr);
    const records = result.stdout.trim().split("\n").map((line) => JSON.parse(line));
    assert.equal(records.at(-1).type, "end");
    const metadata = records.find((record) => record.type === "metadata").data;
    assert.equal(metadata.archive, undefined);
    assert.equal(metadata.nodes, undefined);
    assert.equal(metadata.ir_format, 1);
    assert.deepEqual(records.filter((record) => record.type === "nodes").map((record) => record.data), expected.nodes);
    assert.deepEqual(records.filter((record) => record.type === "edges").map((record) => record.data), expected.edges);
    if (expected.archive) {
      const archived = records.find((record) => record.type === "archive_metadata").data;
      assert.equal(archived.nodes, undefined);
      assert.equal(archived.components, undefined);
      for (const key of ["nodes", "edges", "references"]) {
        assert.deepEqual(records.filter((record) => record.type === `archive_${key}`).map((record) => record.data), expected.archive[key]);
      }
      assert.deepEqual(records.filter((record) => record.type === "archive_component_groups").map((record) => record.data), expected.archive.components.groups);
    } else {
      assert.equal(records.some((record) => record.type.startsWith("archive_")), false);
    }
  });
}
