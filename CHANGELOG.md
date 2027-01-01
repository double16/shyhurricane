# shyhurricane Change Log

## Unreleased

### Features

- Fetch explicitly declared Next.js chunks through background ingestion when open-world access is enabled.
- Show the data directory beneath the dashboard configuration header, abbreviating the home directory as `~`.
- Run managed Neo4j and Qdrant as native processes on macOS, Linux, and Windows.
- Show assessment title, aggregate health dot, and work status in interactive iTerm2 tabs.
- Ingest Burp issues XML as findings and index complete evidence exchanges.
- Accept optional structured finding metadata across HTTP, MCP, Opengrep, and Nuclei, expose stable
  finding IDs, and enrich duplicate submissions while retaining conflicting producer values.
- Materialize passive finding/graph correlations in a restartable background worker; expose ranked
  investigation targets, shared hotspots, evidence-backed relationships and broader chain hypotheses
  through `find_investigation_targets`, saved pages, assessment prompts, status, and dashboard progress.
- Expose per-scan `rate_limit_requests_per_second` on spidering and directory busting:
  positive integers set requests/second, zero means unlimited, and omitted public-target limits default to 5 requests/second.
- Analyze standalone and inline SVG links, resources, scripts, and event handlers in the
  application graph, including SVG document context for external scripts.
- Add indexed `site:`, `inurl:`, and `filetype:`/`ext:` predicates to `query_findings`, with
  tuned hostname-suffix, extension, scheme, and URL-trigram indexes. Replaced `target` with `query`
  and consider any non-predicate text as search for embedding vectors.
- Add a read-only ingestion recovery exporter for `index.jsonl` and `findings.jsonl`,
  preferring original `graph_state` captures and supplementing them from Qdrant, with
  deterministic output and a recovery report describing missing or partial data.
- Pause ingest, graph, and type-specific indexing on configurable low data-directory disk space,
  with automatic recovery margins. Show cached disk readiness in the terminal monitor and `/status`;
  retrieval reports disk-blocked indexing as paused. Submissions and scan/finding workers continue.
- Add opt-in `ENABLE_HEAP_PROFILING` for expensive heap summaries; disable profiling by default,
  independently of diagnostic DEBUG logging. Pass the setting through Docker Compose.
- Replace `--database` with `--data-dir`/`DATA_DIR` across the server and
  graph maintenance commands. Consolidate local application state, including database storage,
  queues, certificates, logs, tool results, and session work. Preserve automatic `/data` detection,
  otherwise use native OS state directories; resolve relative selections beneath that default.
  Keep Compose volume mappings and remote database endpoints. Existing data is not migrated.
- Accept dictionary request bodies in `index_http_url`, using URL form encoding by default and JSON
  serialization for JSON request Content-Types. Store the serialized request body during ingestion.
- Wait up to a configurable 60 seconds for query-relevant indexing before web-resource and graph
  retrieval. Send MCP progress and return explicit indexing status with available results.
  Configure `INDEXING_WAIT_TIMEOUT_SECONDS` or `--indexing-wait-timeout-seconds`; zero disables waiting.
  Persist transactional URL/document scope metadata and backfill outstanding legacy queue records.
- Add persistent Neo4j application graph built incrementally from existing HTTP ingestion,
  with versioned evidence, out-of-order reference reconciliation, shared JavaScript/source-map preparation,
  browser/framework/Vite static analysis, and resumable offline backfill.
- Add read-only graph tools for element discovery, relationships, data-flow traces, possible user journeys,
  and evidence retrieval.
- Rename the monitor tool panel to MCP tools and append the last five completed calls, with
  yellow, green, and red dots for running, complete, and failed calls.
- Add monitor `f` command to mark failed persistent queue items pending, with per-queue results.
  Show scan-finding queue counts and append positive failed counts to persistent queue rows.
- Replace `/status` fields `index_active` and `type_specific_index_active` with `queues`, containing
  pending, processing, and failed counts for ingest, type-specific indexing, scan findings, and graph.
  All queue count fields are present even when zero.
- Add ten MCP assessment prompts for attack-surface mapping, focused vulnerability hunting,
  authentication/configuration reviews, graph data-flow tracing, and vulnerability-chain analysis.
  Accept scoped targets and optional analysis/active modes; render workflows without executing tools.

### Fixes

- Report an invalid `TEMPERATURE` value as a clear configuration error instead of a bare `ValueError` traceback at startup.
- Return `None` instead of crashing on malformed `web://` URIs in `fetch_web_resource_content`.
- Raise a single `ValueError` naming the input from `coerce_to_list` on malformed JSON-array or comma-separated values instead of leaking raw parse errors.
- Bound graph cache-lease waits and allow same-process re-entry, so a live holder no longer stalls workers for up to an hour.
- Tolerate progress-report send failures (e.g. a disconnected client) instead of aborting the tool operation.
- Retry ineligible or transiently failing inventory generations on the next cleanup pass instead of advancing past them.
- Reject non-HTTP(S) and malformed URLs in `spider_website` and `directory_buster` before queueing, normalizing bare hosts to `http://` URLs.
- Keep `queue_failures` working on large queue databases instead of aborting on the progress-handler limit.
- Bound Burp issue markdown fields to 1024 characters, matching the existing evidence clips.
- Fall back to explicit targets when the LLM website-context pipeline fails instead of aborting `find_web_resources`.
- Accept Burp CSV plain-text header blocks with one or two headers, so minimal exchanges are no longer dropped.
- Match investigation `response_to_sink` and `navigation` rules against host and host:port finding targets, not only full URLs.
- Buffer non-blocking directory-busting output until a complete line is available, so partial JSON lines are no longer discarded.
- Bound `ingest.py` health and submission requests with a timeout and exit non-zero when submissions fail or katana lines are skipped.
- Fix `index_http_url` additional-host munging for IPv6 and userinfo URLs, so requests reach the replacement host with the original Host header.
- Substitute every target placeholder in each expanded query, so queries containing both placeholders no longer retain one.
- Normalize netloc queries before matching indexed resources, so case, leading-zero port, and unbracketed IPv6 variants match canonical netlocs.
- Set the managed Neo4j initial password before first start, and rotate the password when `NEO4J_PASSWORD` changes on an existing store.
- Recover stale guardian records when the guardian dies on the same boot instead of requiring manual deletion of `runtime.json`.
- Match IP-literal graph scopes only against the exact IP address, instead of also matching hostnames ending in the literal.
- Bracket IPv6 hosts in target netlocs and URLs, accept bare and bracketed IPv6 targets without a port, and make `with_port` update URL-form targets.
- Decode alternate IPv4 encodings (decimal, hex, octal, and short forms) when classifying public targets, so encoded public addresses receive the default scan rate limit.
- Return a well-formed empty result instead of `None` from graph queries when no result is produced, preventing crashes in graph tools.
- HTML-escape URLs in the replay proxy 404 page to prevent reflected XSS.
- Preserve relationships owned by other publications when cleaning up retired graph publications.
- Reject out-of-range or non-numeric ports and reversed port ranges in `port_scan` instead of queueing them.
- Skip malformed stored records in the replay proxy instead of crashing, and return generic 500 responses without exception details.
- Fix `site:` netloc matching raising on bare IPv6 addresses, including zone IDs.
- Record findings with invalid targets as queue failures instead of silently acknowledging them.
- Verify Qdrant identity during native-database readiness and retry launches when allocated ports are taken before the child binds.
- Reject type-malformed Nuclei findings with HTTP 400 instead of crashing with HTTP 500 during rendering.
- Reject active scanning tools (spidering, directory busting, port scanning) with an explicit error when open-world access is disabled, instead of relying on an assert that `PYTHONOPTIMIZE` strips.
- Use OpenAI embedders when `OPENAI_MODEL` is configured instead of falling back to local SentenceTransformers.
- Use a read-only `/health` check in `ingest.py` instead of posting an empty ingest item, so verification no longer creates bogus queue entries.
- Skip malformed Katana entries instead of discarding the whole batch, so valid entries are no longer lost.
- Drop stored response headers with CRLF, control characters, or invalid names when replaying through the proxy,
  preventing response splitting while replaying the remaining headers.
- Reject invalid SNI and CONNECT hosts when minting proxy certificates, so traversal payloads no longer write
  private keys outside the certificate directory.
- Bound graph-capture retries in the ingest worker so a permanently failing item is marked failed instead of blocking later items.
- Treat only explicit true-like boolean configuration values as enabled, so `OPEN_WORLD=off` and unrecognized values disable open-world access instead of enabling it.
- Reject unsafe wordlist paths containing shell metacharacters in directory busting instead of interpolating them into a shell command.
- Bound port scans so a slow scan no longer blocks the task-router worker indefinitely.
- Stream and discard replay-proxy request bodies in bounded chunks instead of buffering them in full,
  so large POST/PUT bodies no longer exhaust proxy memory.
- Support Google GenAI Haystack 8.0 retry counting, where `max_retries` counts retries after the initial attempt.
- Serialize all `ArtifactStore` schema DDL under the existing `schema` file lock so concurrent openers of
  a fresh store no longer fail with `database schema has changed`.
- Harden inventory registration and cleanup against concurrent publication: `register_capture` is now
  idempotent via MERGE, and cleanup marking retries transient write conflicts so a pin winning the race
  is re-checked instead of deleted. Fix the stale graph-analyzer NDJSON parsing in the Neo4j integration
  test runner.
- Report port-scan failures promptly: nmap exit failures and unparseable XML now queue a `PortScanResults`
  carrying an `error` instead of leaving callers waiting for the full timeout; the tool returns
  `scan_complete=true` with the failure surfaced.
- Fix Burp Logger++ CSV ingestion dropping or mis-parsing rows: default missing timestamps to ingestion
  time instead of crashing the batch, honor plain-text method columns, parse base64 responses after plain
  request headers, and stop later header columns overwriting response headers.
- Fix the replay proxy's CONNECT handling: accept port-less and IPv6 authorities, retain the port for
  inner HTTP/1.1 lookups, close the writer when the tunnel fails, and match Host, scheme, and body
  headers case-insensitively. Decode stored `Content-Transfer-Encoding: base64` bodies regardless of
  header casing and keep the body when decoding fails.
- Fix directory busting routing `FUZZY`/`FUZZER` user agents, URIs, and headers to ffuf, and emit exactly
  one terminal result sentinel on early mitmdump exit and buster start failure.
- Fix utility parsing: bracket IPv6 netlocs when userinfo precedes the address, raise `ValueError` (not
  `KeyError`) for unknown timezone abbreviations, reject `query_to_netloc` hosts containing spaces or
  extra colons, honor description meta priority and always extract it, require object containers in
  Katana/HAR detectors, and strip quotes and braces from `coerce_to_dict` fallback keys.
- Update managed qdrant from 1.20.2 to 1.20.3.
- Update managed neo4j from 2026.10.0 to 2026.10.2.
- Validate query expansion as structured JSON and load static patterns from editable YAML assets.
- Validate model-generated JSON against task schemas and bound output generation, with cached
  compatibility fallback for providers that reject structured outputs.
- Pin Compose and managed Qdrant Docker images to major version 1 instead of `latest`.
- Bound document embedding chunks and full-document previews to 2048 tokens.
- Preserve Ollama model tags when pulling and pull required models once at startup instead of
  repeatedly during component creation. Skip installed models, matching explicit tags exactly.
  Failed model inventory requests or required pulls stop startup.
- Include macOS purgeable capacity in reported free space and indexing disk readiness, using
  PyObjC with an ordinary-free-space fallback when the native estimate is unavailable.
- Return normalized XML and SVG content as text so ingestion accepts it instead of failing
  Haystack document validation.
- Support Google GenAI Haystack 7.0 client warm-up and cleanup, using upstream retry
  configuration with ten total attempts and the SDK default backoff multiplier of 2.0.
- Start the server while Qdrant is unavailable and retry collection initialization in background
  health checks. Keep indexing workers paused until database readiness recovers.
- Close the ingestion exporter's Qdrant client explicitly; installed client versions do not
  support the context manager protocol and previously caused exports to fail before collection reads.
- Reduce monitoring load with five-minute background graph/reference statistics caches, distinct-URL
  reference lookups, five-second Neo4j statistics transactions without retries, and domain/host-only
  Qdrant payload reads. Preserve cached counts and expose reference freshness and refresh errors.
- Use batched native Qdrant document-ID lookups for ingestion duplicate checks, avoiding unindexed
  payload scans and preserving document order.
- Check pending indexing before treating search targets as absent or offering another scan.
  Preserve an explicit incomplete status when pending content or graph evidence is unavailable.
- Always show the primary Qdrant findings collection count first in dashboard database statistics,
  including when it is zero or outside the top five collections.
- Skip duplicate finding points returned by a live Qdrant scroll instead of aborting the ingestion export.
- Return `http://hostname` for port-less recommended URLs instead of raising a `TypeError`.
- Reject port 0 in bare `host:0` targets, matching URL-form targets.

## 0.2.0

### Features

- Add `--log-file` and `LOG_FILE` for append-only diagnostic logs at all Python logger levels,
  including logged tracebacks, server access messages, and worker-process logs during dashboard use.
- Add filesystem-backed tool result pagination with opaque next/previous page tokens and `get_result_page`.
  Preserve snapshots across calls and restarts for 24 hours by default; configure `TOOL_RESULT_TTL_SECONDS`.
  Clean expired and corrupt results on startup, shutdown, and before new queries.
- Reduce default search and finding pages to 20 and 10 records; cap enumeration and scan response pages.
  Separate search retrieval depth from page size, and allow list limits down to one result.
- Return structured JavaScript previews and port-scan summaries with saved content/XML navigation.
- Add hard search predicates to `find_web_resources`: `site:`, `inurl:`, `filetype:`/`ext:`, `mime:`,
  `method:`, `status:`, and `type:`, with quoted values, exclusions, and predicate-only low-power retrieval.
- Add an `r` keyboard shortcut to refresh the monitoring dashboard immediately.
- Accept Burp Suite request/response XML exports in `ingest.py` with `--burp-xml`.
- Use a shared UTC startup timestamp for index and finding JSONL log filenames.
- Compress new and updated persistent queue payloads with zlib level 1 before base64 encoding;
  use a versioned marker and continue reading existing raw pickle and uncompressed base64 records.
- Upgrade the MCP Python SDK to 2.2.0 and support modern multi-round target selection and scan confirmation.
- Add the `streamable-http-modern` transport preset and `MCP_TRANSPORT` configuration.
- Scan indexed JavaScript with Opengrep, recover source-map files with shuji, and save matches as findings.
- Fetch `.js.map` alongside indexed JavaScript when open-world access is enabled, and use cached Opengrep rules when updates fail.
- Replace Wakaru with webcrack for JavaScript deobfuscation.
- Add a single character command 'l' to the monitor to toggle low power mode.
- Show low power setting status in the TTY monitoring Configuration panel.
- Show the Qdrant data path and endpoint on the same line in the TTY monitoring Configuration panel.
- Show model and Qdrant health states with green and red indicators in the TTY monitoring Configuration panel.
- Pause index workers while Qdrant or the configured LLM is unhealthy, while retaining queued `/index` requests for automatic recovery.
- Add a TTY monitoring dashboard for server configuration, queues, database activity, and MCP tools.
- Migrate generator setup from deprecated `OpenAIGenerator`, `AmazonBedrockGenerator`, and `OllamaGenerator`
  to chat-based generators.
- Add LiteLLM generator support with provider-qualified models and optional proxy configuration.

### Fixes

- Handle missing `Content-Type` in `index_http_url` and binary detection. Report invalid request
  inputs, disabled network access, and ingestion failures as explicit tool errors; distinguish
  preview storage failures after queueing and retain original JavaScript on operational command failures.
- Index complete textual URL response bodies independently of preview size and `Content-Length`.
  Limit previews after JavaScript expansion without dropping indexed content.
- Distinguish queries with no matches from targets with no indexed documents in `find_web_resources`;
  recommend populating the index only for unindexed targets.
- Send idle MCP progress every 20 seconds for scans, search, JavaScript deobfuscation, and URL indexing;
  existing progress resets the deadline, and search target detection runs asynchronously.
- Upgrade Haystack to 3.3 with native document IDs and splitting behavior while retaining provider
  settings and synchronous pipelines; release provider resources after workers drain.
- Replace deprecated MCP client logging with progress notifications for search, spidering, and directory busting.
- Refresh the monitoring dashboard every 30 seconds instead of every 5 seconds to reduce polling overhead.
- Create new persistent queue indexes on `status` alone, retaining existing `(status, _id)` indexes.
- Index persistent queue status counts and move HTTP ingest writes and queue reporting off the event loop
  to keep acceptance responsive with large queues; reporting no longer resumes processing items.
- Shut down nested indexing workers without orphaned Python processes; allow current work up to five minutes
  to finish when quitting, and retain pending persistent queue items for restart.
- Increase the default runtime queue cleanup interval from 60 seconds to 10 minutes.
- Skip queue vacuuming at startup and vacuum during runtime with at least 64 MiB and 25% free database pages,
  or more than 1 GiB of free pages regardless of the ratio.
- Remove the persistent queue cleanup deletion cap, retain 200 successful acknowledgements at runtime,
  clear successful history on startup, and maintain the scan-finding queue.
- Require scan confirmation when indexed retrieval has no data; unavailable elicitation no longer starts a scan.
- Remove unused OAST provider configuration options.
- Prevent the server-context unit test from creating a Docker-managed Qdrant container.
- Select available localhost ports through Python before creating the Docker-managed Qdrant database.
- Probe Qdrant using its configured endpoint after the database is restarted instead of reusing private state from a failed client.
- Allow the health monitor to report Qdrant healthy again after a temporary disconnection.
- Keep the monitoring dashboard running when Qdrant disconnects while loading document counts.
- Keep the health monitor alive when Qdrant disconnects during a health check.
- Prevent persistent queue workers from racing to create queue directories during first-time initialization.
