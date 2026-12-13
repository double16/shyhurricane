# Native database setup

Start ShyHurricane with `uv run python3 mcp_service.py --data-dir /Volumes/ExternalData/shyhurricane`.
On Windows, use a Windows path such as `D:/ShyHurricane`. Quote paths containing spaces.

Managed databases support x86-64 on macOS, Linux, and Windows, plus ARM64 on macOS and Linux.
Install Java 21 or newer for managed Neo4j and set `JAVA_HOME` or put Java on `PATH`. The initial start
downloads verified Neo4j and Qdrant releases. Neo4j documents support for Java 21 and 25. The ShyHurricane startup log shows download, checksum verification, and installation progress.
Subsequent starts reuse the installed releases.

Installations, configuration, logs, and stores live under `<data-dir>/databases/neo4j` and
`<data-dir>/databases/qdrant`. Each database writes startup output to `logs/console.log` in
its directory. Stop ShyHurricane to stop its databases. The managed stores start empty.
Use a fresh application data directory when switching from the old container-managed stores.

To keep using an external server, set its endpoint before starting ShyHurricane. Either
database can be external while the other is managed.

| Variable | Example | Purpose |
| --- | --- | --- |
| `NEO4J` | `bolt://127.0.0.1:17687` | Connect to an existing Neo4j instance |
| `NEO4J_USERNAME` | `neo4j` | Neo4j login username |
| `NEO4J_PASSWORD` | Set in the environment | Password for the connection and initial managed store |
| `QDRANT` | `127.0.0.1:6333` | Connect to an existing Qdrant instance |

For a separately installed Neo4j, see the [Neo4j installation guide](https://neo4j.com/docs/operations-manual/current/installation/).

## Run a separate Neo4j with Homebrew

On macOS, `brew install neo4j` installs a separate Neo4j server. Edit
`$(brew --prefix neo4j)/libexec/conf/neo4j.conf` to set `server.directories.data`,
`server.directories.transaction.logs.root`, and `server.directories.logs` to writable
directories on the mounted volume. Set `server.bolt.listen_address=127.0.0.1:17687`
and `server.bolt.advertised_address=127.0.0.1:17687`. Keep the default listen address
on loopback.

Initialize credentials with `neo4j-admin dbms set-initial-password` before starting a
fresh store. Start with `neo4j console` and verify it with
`cypher-shell -a bolt://127.0.0.1:17687 -u neo4j 'RETURN 1'`. Set the external Neo4j
environment variables above before starting ShyHurricane.


## Recover after an interrupted shutdown

Each managed database runs under its own guardian. If ShyHurricane and its database supervisor
both crash, the next launch can reconnect to a surviving guardian and reuse a healthy database.
Startup checks the PID and process creation time in `runtime.json`, verifies the guardian command
line for the selected data directory and database, and authenticates the guardian response.
After a reboot, startup clears a record whose process identity fails validation and whose recorded
creation time predates the current boot, provided it can acquire the guardian lock and the record
is unchanged. The replacement guardian starts the database using the existing store.
A verified database that fails readiness is stopped and started once. If graceful shutdown
times out, startup reports the database PID and log path.

Check `logs/guardian.log` and `logs/console.log` under the database directory if startup
cannot verify a guardian. For older or unverified orphans, identify and stop the process using
the store before removing its stale `runtime.json` and restarting. Keep the store directory.

## Upgrade managed database releases

The **Managed database patches** workflow checks each pinned release series on the first
of every month at 06:23 UTC. It can also be run from the Actions tab. It opens a draft PR
per validated update. Enable **Allow GitHub Actions to create and approve pull requests**
in the repository's Actions settings. GitHub may require approval to start PR checks.

To inspect or prepare the same updates locally from the repository root:

```sh
python3 scripts/update_managed_databases.py --latest-patch --dry-run
python3 scripts/update_managed_databases.py --neo4j 2026.10.2
```

Use `--qdrant VERSION` for Qdrant and `--allow-series-change` for a reviewed update
to a different series. Version and checksum changes go into the managed release manifest.

Before deploying new pins, stop ShyHurricane and its managed databases and take a verified
backup. The next clean start installs the new releases and opens the existing stores. If
ShyHurricane reattaches to a surviving guardian, the old release runs until that database
is stopped and started cleanly.
