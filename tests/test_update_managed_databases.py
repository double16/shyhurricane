import json

import pytest

from scripts import update_managed_databases as updater


def test_patch_selection():
    assert updater.latest_patch("2026.10.2", ["2026.11.0", "2026.10.3", "2026.10.12"]) == "2026.10.12"
    assert updater.latest_patch("1.20.2", ["1.21.0", "1.20.1"]) == "1.20.2"


def test_neo4j_discovery_and_dry_run(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "pins.json"
    original = {"neo4j": {"version": "2026.10.0", "sha256": {"windows.zip": "a" * 64}}}
    manifest.write_text(json.dumps(original))
    monkeypatch.setattr(updater, "MANIFEST", manifest)
    requests = []

    def fetch(url):
        requests.append(url)
        return '<a href="/neo4j-2026102/">Neo4j 2026.10.2</a>' if url == updater.NEO4J_NOTES else "B" * 64

    monkeypatch.setattr(updater, "fetch", fetch)
    assert updater.main(["--latest-patch", "neo4j", "--dry-run"]) == 0
    assert json.loads(manifest.read_text()) == original
    assert json.loads(capsys.readouterr().out)["neo4j"]["version"] == "2026.10.2"
    assert requests[1].endswith("2026.10.2-windows.zip.sha256")
    assert updater.main(["--neo4j", "2026.10.2"]) == 0
    assert json.loads(manifest.read_text())["neo4j"]["sha256"]["windows.zip"] == "b" * 64


@pytest.mark.parametrize("version", ["2026.9.2", "2026.10.2-rc1", "2026.11.0"])
def test_reject_invalid_exact_update(version):
    with pytest.raises(ValueError):
        updater.update({"neo4j": {"version": "2026.10.0"}}, {"neo4j": version})


def test_qdrant_assets_and_prereleases(monkeypatch):
    asset = {"name": "qdrant-test.zip", "digest": f"sha256:{'a' * 64}", "state": "uploaded"}
    stable = {"tag_name": "v1.20.3", "draft": False, "prerelease": False, "assets": [asset]}
    early = {**stable, "tag_name": "v1.20.4", "prerelease": True}
    monkeypatch.setattr(updater, "fetch", lambda url: json.dumps([stable, early]))
    manifest = {"qdrant": {"version": "1.20.2", "sha256": {"test.zip": "b" * 64}}}
    result = updater.update(manifest, {"qdrant": None}, discover=True)["qdrant"]
    assert result["version"] == "1.20.3"
    assert result["sha256"] == {"test.zip": "a" * 64}
    asset["digest"] = None
    with pytest.raises(ValueError, match="missing a published"):
        updater.update(manifest, {"qdrant": None}, discover=True)


def test_error_leaves_manifest_intact(monkeypatch, tmp_path, capsys):
    manifest = tmp_path / "pins.json"
    original = '{"neo4j": {"version": "2026.10.0", "sha256": {"windows.zip": "old"}}}'
    manifest.write_text(original)
    monkeypatch.setattr(updater, "MANIFEST", manifest)
    monkeypatch.setattr(updater, "fetch", lambda url: "malformed")
    assert updater.main(["--neo4j", "2026.10.2"]) == 1
    assert manifest.read_text() == original
    assert "Expected a published SHA-256" in capsys.readouterr().err
