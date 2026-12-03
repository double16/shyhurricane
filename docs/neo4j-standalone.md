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
A verified database that fails readiness is stopped and started once. If graceful shutdown
times out, startup reports the database PID and log path.

Check `logs/guardian.log` and `logs/console.log` under the database directory if startup
cannot verify a guardian. For older or unverified orphans, identify and stop the process using
the store before removing its stale `runtime.json` and restarting. Keep the store directory.
