"""Refresh the pinned managed database release manifest from upstream metadata."""

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "shyhurricane" / "managed_database_releases.json"
NEO4J_NOTES = "https://neo4j.com/release-notes/database/"
QDRANT_RELEASES = "https://api.github.com/repos/qdrant/qdrant/releases"
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def fetch(url):
    headers = {"User-Agent": "ShyHurricane-managed-database-updater"}
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith(QDRANT_RELEASES):
        headers["Authorization"] = f"Bearer {token}"
    with urlopen(Request(url, headers=headers), timeout=30) as response:
        return response.read().decode("utf-8")


def qdrant_releases():
    for page in range(1, 51):
        batch = json.loads(fetch(f"{QDRANT_RELEASES}?per_page=100&page={page}"))
        for release in batch:
            version = release["tag_name"].removeprefix("v")
            if VERSION.fullmatch(version) and not (release["draft"] or release["prerelease"]):
                yield version, release
        if len(batch) < 100:
            return
    raise ValueError("Qdrant release pagination exceeded 50 pages")


def parts(version):
    return tuple(map(int, version.split(".")))


def latest_patch(current, candidates):
    baseline = parts(current)
    return max(
        (version for version in candidates if parts(version)[:2] == baseline[:2] and parts(version) > baseline),
        key=parts, default=current,
    )


def checksum(value):
    if not SHA256.fullmatch(value):
        raise ValueError("Expected a published SHA-256 digest")
    return value.lower()


def neo4j_pins(version, suffixes):
    return {
        suffix: checksum(fetch(f"https://dist.neo4j.org/neo4j-community-{version}-{suffix}.sha256").strip())
        for suffix in suffixes
    }


def qdrant_pins(release, suffixes):
    assets = {asset["name"]: asset for asset in release["assets"] if asset["state"] == "uploaded"}
    pins = {}
    for suffix in suffixes:
        name = f"qdrant-{suffix}"
        digest = assets.get(name, {}).get("digest") or ""
        if not digest.startswith("sha256:"):
            raise ValueError(f"Qdrant release is missing a published SHA-256 digest for {name}")
        pins[suffix] = checksum(digest.removeprefix("sha256:"))
    return pins


def update(manifest, requested, *, discover=False, allow_series_change=False):
    result = {}
    for database, explicit in requested.items():
        current = manifest[database]["version"]
        releases = dict(qdrant_releases()) if database == "qdrant" else None
        if discover:
            candidates = releases if releases is not None else re.findall(
                r">\s*Neo4j ([0-9]+\.[0-9]+\.[0-9]+)\s*<", fetch(NEO4J_NOTES),
            )
            if releases is None:
                if not candidates:
                    raise ValueError("No Neo4j database releases found in the official release notes")
            version = latest_patch(current, candidates)
        else:
            version = explicit
        if not VERSION.fullmatch(version) or parts(version) < parts(current):
            raise ValueError(f"{database} requires a stable version at or above {current}")
        if not allow_series_change and parts(version)[:2] != parts(current)[:2]:
            raise ValueError(f"{database} series changes require --allow-series-change")
        if version == current:
            continue
        suffixes = manifest[database]["sha256"]
        if releases is None:
            digests = neo4j_pins(version, suffixes)
            notes = NEO4J_NOTES
        else:
            if version not in releases:
                raise ValueError(f"No published stable Qdrant release for {version}")
            digests = qdrant_pins(releases[version], suffixes)
            notes = f"https://github.com/qdrant/qdrant/releases/tag/v{version}"
        result[database] = {"previous": current, "version": version, "notes": notes, "sha256": digests}
    return result


def write_manifest(manifest, changes, path):
    updated = {**manifest, **{
        database: {"version": change["version"], "sha256": change["sha256"]}
        for database, change in changes.items()
    }}
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False, encoding="utf-8") as output:
        temporary = Path(output.name)
        json.dump(updated, output, indent=2, sort_keys=True)
        output.write("\n")
    try:
        os.chmod(temporary, path.stat().st_mode & 0o777)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--latest-patch", choices=("all", "neo4j", "qdrant"), nargs="?", const="all")
    parser.add_argument("--neo4j")
    parser.add_argument("--qdrant")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-series-change", action="store_true")
    args = parser.parse_args(argv)
    requested = {db: version for db in ("neo4j", "qdrant") if (version := getattr(args, db)) is not None}
    if bool(args.latest_patch) == bool(requested):
        parser.error("Select --latest-patch or supply explicit database versions")
    if args.latest_patch:
        requested = dict.fromkeys(("neo4j", "qdrant") if args.latest_patch == "all" else (args.latest_patch,))
    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        changes = update(manifest, requested, discover=bool(args.latest_patch),
                         allow_series_change=args.allow_series_change)
        if changes and not args.dry_run:
            write_manifest(manifest, changes, MANIFEST)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Managed database update failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(changes, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
