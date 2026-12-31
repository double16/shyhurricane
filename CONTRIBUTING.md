# dev mode

python3 virtualenv:

```shell
$(command -v python3.14) -m venv .venv
source .venv/bin/activate
uv sync --all-extras
```

Start mcp_server:

```shell
python3 mcp_service.py
```

Start MCP Inspector:

```shell
npx @modelcontextprotocol/inspector
```

The default transport retains legacy HTTP sessions. To exercise modern request-local workflows:

```shell
UV_CACHE_DIR="$PWD/.uv-cache" uv run python mcp_service.py --transport streamable-http-modern
```

Connect a client supporting protocol 2026-07-28 to `/mcp`. With MCP SDK 2.2, `Client(url)` discovers modern
support and `Client(url, mode="legacy")` uses the legacy initialization handshake. Set
`DISABLE_ELICITATION=False` and provide an elicitation callback to test target selection and scan confirmation.
Persistent registration tools are available only to clients with legacy sessions. Use `--transport sse` and
`/sse` to test legacy SSE clients.

The transport tests bind localhost sockets. Run them in an environment that permits loopback listening.
Include `--cov=mcp_service` when collecting coverage to measure the service entry point alongside the package.

## colima docker build cache

The `shyhurricane_unix_command` image can be large (~6GB) and the build cache size may need to be increased. For `colima`, use the following
command and config.

```shell
colima start --edit

docker:
  builder:
    gc:
      enabled: true
      defaultKeepStorage: 10G
```

# Dev Notes

## Quality checks

Install and test the JavaScript graph analyzer before running Python tests that exercise its real AST output:

```shell
npm --prefix src/docker/unix_command/graph-analysis ci --ignore-scripts
npm --prefix src/docker/unix_command/graph-analysis test
```

The Node tests enforce 80% line and branch coverage per analyzer file. Python graph unit tests use
mocked database clients; optional Neo4j integration tests exercise real transactions and temporal queries.

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `NEO4J_TEST_URI` | Unset; Neo4j integration tests skipped | Bolt URI for an isolated test Neo4j; tests clean only resources under `https://graph-test.invalid/` |
| `GRAPH_INVENTORY_TEST_URI` | Unset; inventory integration tests skipped | Bolt URI for a dedicated fresh Neo4j without authentication. Inventory tests accept an empty database or their own marked test database and clear it between fixtures. Never use application data or the general graph-test database. |
| `GRAPH_ANALYZER_TEST_IMAGE` | Unset; analyzer container test skipped | Built command image containing `/opt/graph-analysis/analyze.cjs`; tests run it with networking disabled |

```shell
NEO4J_TEST_URI=bolt://127.0.0.1:17687 KMP_DUPLICATE_LIB_OK=TRUE UV_CACHE_DIR="$PWD/.uv-cache" \
  uv run pytest tests/graph/test_neo4j_integration.py -q
```

Graph publication integration tests include a 9,905-entity, 20,000-relationship, 15,140-evidence
regression case, generation activation/replay, legacy compatibility, and retained evidence.
For the memory regression, run against a dedicated Neo4j instance with a 512 MiB initial/maximum
heap, 128 MiB page cache, and a 128 MiB transaction budget. Allow at least 2 GiB of container memory
for JVM native overhead; the transaction budget is separate from the container limit. For example:

```shell
docker run -d --name graph-publication-tests --memory=2g -p 127.0.0.1:17687:7687 \
  -e NEO4J_AUTH=none -e NEO4J_server_memory_heap_initial__size=512m \
  -e NEO4J_server_memory_heap_max__size=512m -e NEO4J_server_memory_pagecache_size=128m \
  -e NEO4J_dbms_memory_transaction_total_max=128m neo4j:2026.10.0-community
```

Wait for the container's startup log to report `Started`, run the integration tests above, then
remove only this temporary test container with `docker rm -f graph-publication-tests`.

The cleanup verification harness, `tests/graph/test_cleanup_verification.py`, additionally
requires a second dedicated inventory instance on a separate port
(`GRAPH_INVENTORY_TEST_URI=bolt://127.0.0.1:17688`); run it with both URIs set. Its
`a7j` test is a strict `xfail` until publication cleanup stage 2 preserves
foreign-owned relationships.

Run the test suite with the project-local UV cache:

```shell
KMP_DUPLICATE_LIB_OK=TRUE UV_CACHE_DIR="$PWD/.uv-cache" uv run pytest tests/ -q
```

Run Ruff and enforce 80% line and branch coverage for every measured Python file:

```shell
UV_CACHE_DIR="$PWD/.uv-cache" uv run ruff check .
UV_CACHE_DIR="$PWD/.uv-cache" uv run ./.github/scripts/run-python-coverage.sh
UV_CACHE_DIR="$PWD/.uv-cache" uv run python .github/scripts/check-python-coverage-floor.py coverage.json
```

Tests marked `ollama` are skipped unless `--ollama` is supplied and Ollama is reachable. Proxy integration tests skip
only when the environment prohibits loopback socket binding.

## Queries that benefit from a longer context

- End-to-end data/taint flow
  “Where does user input from /signup end up being eval’ed?” (requires following variables across multiple
  functions/files.)
- Potential vulnerability chains
  “Which captured evidence links weak JWT signing, a debug endpoint, and exposed credentials?”
  Needs many code/docs sections linked; inferred links remain unverified.
- Protocol / state-machine reasoning
  “How does the OAuth handshake proceed across frontend JS, backend handlers, and config?” The steps are scattered.
- Config + code coupling
  “Is CSP configured but bypassed by inline scripts elsewhere?” You need CSP headers + HTML + JS.
- Framework/template inheritance
  “Where is this Twig/React/Handlebars variable sanitised before render?” Base template and partials are far apart.
- Large log or scan result synthesis
  “What ports were open in all scans across the week and which ones changed?” Requires holistic view.
- Spec compliance checks
  “Does this payment flow meet PCI requirements?” Pulls from long policy docs + code.

## Vulnerability classification

Classifier responses use an internal `candidates` array constrained to supported labels by the
structured schema. Each candidate includes a `vuln_type` and a supporting `evidence` substring.
The parser collapses whitespace in both evidence and query before checking a case-insensitive
substring match, preserving punctuation and operators. It deduplicates
retained classes, and returns the existing `vuln_types` set normalized to lowercase with underscores.
Malformed or unsupported responses are ignored by the parser; provider responses are schema-validated.
The enum retains existing labels and covers common web-app/API classes, including injection,
authentication and authorization, sessions, uploads and file inclusion, HTTP parsing and caching,
browser messaging, configuration, denial of service, and supply-chain/integrity failures.
Coverage references are the [OWASP Top 10](https://top10.owasp.org/2025/) and
[Web Security Testing Guide](https://owasp.org/projects/web-security-testing-guide). Live classifier tests
use the production schema with temperature zero and `--ollama`. Candidate assertions require
relevant classes while allowing additional supported labels; empty input must still return no classes.

## Query Expander prompts

Query expansion uses structured JSON with a `queries` array of strings.
Each pattern is limited to 256 characters, including newlines; use focused snippets.
The requested count is a total across all inferred vulnerabilities. The JSON schema enforces
that count with `maxItems`, adjusted to the remaining count on each generation attempt. Prompts favor concise,
complementary patterns that cover the input and allow an empty array when none are relevant.
Static patterns in `shyhurricane/assets/query/*.yaml` use the same schema:

```yaml
queries:
  - |-
    eval(userInput);
  - |-
    element.innerHTML = userInput;
```

Use YAML block scalars for code to preserve newlines without quote escaping.
Assets are loaded safely and validated; invalid assets report their filename.
Run live expansion tests with `--ollama`; these tests use temperature zero.

### queries seen from gemini-2.5-flash

```
  - example.com "IDOR" OR "access control" OR "unauthorized"
  - example.com "encryption" OR "cryptographic" OR "sensitive data" OR "weak algorithm" OR "key exposure"
  - example.com "SQL injection" OR "XSS" OR "command injection" OR "LDAP injection" OR "NoSQL injection" OR "XPath injection" OR "code injection" OR "template injection"
  - example.com "insecure design" OR "business logic flaw" OR "design flaw" OR "unhandled exception"
  - example.com "security misconfiguration" OR "default credentials" OR "unpatched" OR "unnecessary features" OR "open port" OR "misconfigured"
  - example.com "outdated component" OR "vulnerable library" OR "known vulnerability" OR "unpatched software"
  - example.com "authentication bypass" OR "session fixation" OR "broken authentication" OR "weak password" OR "credential stuffing" OR "MFA bypass"
  - example.com "insecure deserialization" OR "software integrity" OR "data integrity" OR "untrusted input" OR "supply chain" OR "auto-update"
  - example.com "logging" OR "monitoring" OR "alerting" OR "audit trail" OR "event logs" OR "detection"
  - example.com "SSRF" OR "server-side request forgery" OR "URL parsing" OR "external entity"
  - example.com error
  - example.com debug
  - example.com admin
  - example.com .env
  - example.com api
  - example.com user info
  - example.com config
  - example.com server header
```


## Finding predicate index integration checks

| Environment variable | Default | Description |
|----------------------|---------|-------------|
| `QDRANT_TEST_URL` | Unset; integration check skipped | HTTP URL for a test Qdrant 1.17+ server. The test creates and deletes only its own uniquely named collection. |

```shell
QDRANT_TEST_URL=http://127.0.0.1:6333 KMP_DUPLICATE_LIB_OK=TRUE UV_CACHE_DIR="$PWD/.uv-cache" \
  uv run pytest tests/test_finding_search_integration.py -q -s
```

The check verifies payload index tuning, retrieval correctness, and candidate reduction, and reports
median version-only scan and indexed query latency without imposing timing-sensitive assertions.

The same Qdrant test module checks exact semantic ranking over 5,348 scoped findings and
out-of-scope distractors using deterministic vectors, including thresholds and bounded hydration.
It reuses existing indexes and reports elapsed search time without enforcing timing thresholds.

Classifier precision regressions reject unrelated candidates as well as requiring relevant classes.
Production classification uses temperature zero and treats the enum as vocabulary, not a checklist.

Classifier generation now returns internal candidates with a canonical vuln_type and an evidence
substring of 1–256 characters. The parser retains case-insensitive substring matches and returns
the existing normalized vuln_types set. Evidence matching does not prove semantic relevance.

Classification uses a 1,024-token output budget; query expansion retains 4,096 tokens.
Empty classification input bypasses generation and returns no candidates.

Classifier provider or validation failures continue expansion without classified labels or class-specific
assets. Warnings report the fallback category. Expansion favors query relevance over filling counts;
partial code snippets remain useful for vector comparisons.
