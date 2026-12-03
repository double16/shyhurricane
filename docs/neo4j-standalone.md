# Run Neo4j on macOS with Homebrew

Run Neo4j directly on macOS and put its database files, transaction logs, and
diagnostic logs on an external volume. ShyHurricane connects to it over Bolt.

These examples use `/Volumes/ExternalData/neo4j` for Neo4j and
`/Volumes/ExternalData/shyhurricane` for ShyHurricane. Substitute your own paths.
Mount the external volume before starting Neo4j and run the commands as a user
who can write to it.

## Install and configure Neo4j

Homebrew installs Neo4j Community Edition along with Java and Cypher Shell.
Check the installed version if you are comparing behavior with an existing
container or restoring an older backup.
See the [Homebrew formula](https://formulae.brew.sh/formula/neo4j).

```sh
brew install neo4j
neo4j --version
mkdir -p /Volumes/ExternalData/neo4j/{data,transactions,logs}
nano "$(brew --prefix neo4j)/libexec/conf/neo4j.conf"
```

Set the following values in `neo4j.conf`. Replace existing entries for the same
keys, including Homebrew's default data and log paths. Port `17687` lets this
instance run alongside one using the default Bolt port `7687`.
See [Neo4j file locations](https://neo4j.com/docs/operations-manual/current/configuration/file-locations/).

```properties
server.directories.data=/Volumes/ExternalData/neo4j/data
server.directories.transaction.logs.root=/Volumes/ExternalData/neo4j/transactions
server.directories.logs=/Volumes/ExternalData/neo4j/logs
server.default_listen_address=127.0.0.1
server.bolt.listen_address=127.0.0.1:17687
server.bolt.advertised_address=127.0.0.1:17687
server.http.enabled=false
server.https.enabled=false
```

## Start Neo4j and verify Bolt

For a new store, set the initial password before the first startup. The example
uses zsh to read the password without echoing it or putting it in shell history.
See [Set an initial password](https://neo4j.com/docs/operations-manual/current/configuration/set-initial-password/).

```zsh
read -rs 'neo4j_initial_password?Neo4j password: '
neo4j-admin dbms set-initial-password "$neo4j_initial_password"
unset neo4j_initial_password
neo4j console
```

In another terminal, verify that the `neo4j` database accepts a query. Enter the
password when prompted.

```sh
cypher-shell -a bolt://127.0.0.1:17687 -u neo4j -d neo4j 'RETURN 1'
```

To start Neo4j at login, stop the foreground process with Ctrl-C and run
`brew services start neo4j`. Use `brew services list` to check its status and
`brew services stop neo4j` to stop it. After a Homebrew upgrade, verify the
settings in the installed configuration file before restarting.
See [Neo4j macOS installation](https://neo4j.com/docs/operations-manual/current/installation/osx/).

## Connect ShyHurricane

From the ShyHurricane checkout on the Mac, set `NEO4J` to the Bolt URI. The URI
tells ShyHurricane to connect to the existing server.

```zsh
export NEO4J=bolt://127.0.0.1:17687
export NEO4J_USERNAME=neo4j
read -rs 'NEO4J_PASSWORD?Neo4j password: '
export NEO4J_PASSWORD
uv run python3 mcp_service.py --data-dir /Volumes/ExternalData/shyhurricane
```

An empty Neo4j data directory starts with an empty graph. If your existing
ShyHurricane data directory already contains graph publication state, restore a
matching verified backup or follow the project's graph rebuild workflow so the
application state and the new graph agree.
