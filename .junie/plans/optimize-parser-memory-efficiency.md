---
sessionId: session-261125-033906-1oyq
---

# Requirements

### Overview & Goals
The goal of this task is to improve the memory efficiency of the ShyHurricane graph parser to ensure it can process large JavaScript bundles (such as 6 MiB+ files) without exceeding the 3 GiB RSS limit. The current implementation suffers from multiple stages of redundant memory consumption, including capturing large subprocess output in strings, building massive intermediate dictionaries, and performing deep copies of graph projections.

### Scope
- **In Scope**:
    - `shyhurricane/graph/extract.py`: Streaming subprocess output and incremental IR processing.
    - `shyhurricane/graph/parser_worker.py`: Optimized serialization and process handoff.
    - `shyhurricane/graph/model.py`: Direct-to-stream serialization for `Projection` objects.
- **Out of Scope**:
    - Modifying the JavaScript analyzer (Node.js) binary or its core logic.
    - Changing the Neo4j or SQLite storage schemas.

### Functional Requirements
- **Efficiency**: The `parser_worker` process must handle IR sets containing >100k nodes/edges within a 3 GiB RSS limit.
- **Budget Compliance**: The parser must respect `node_limit` (default 10,000) and `edge_limit` (default 20,000) by stopping IR processing early once limits are reached.
- **Robustness**: The parser must safely clean up all temporary files used during analysis.

# Technical Design

### Current Implementation
1.  **Memory Capture**: `run_javascript` uses `subprocess.run(capture_output=True)`, loading the entire JSON IR into a Python string.
2.  **Eager Parsing**: `json.loads` builds a complete dictionary of the IR, which can be several times larger than the raw JSON string.
3.  **Exhaustive Processing**: `apply_javascript` iterates over every node/edge in the IR, even if the graph budget has been reached, and maintains a `symbols` mapping for all IR IDs.
4.  **Redundant Copies**: `projection_snapshot` creates a full dictionary copy of the `Projection` for serialization, doubling memory usage at the peak.

### Proposed Changes

#### 1. Streaming Analyzer Output
- Change `run_javascript` to redirect `stdout` to a temporary file on disk.
- This prevents the large IR string from ever being held in Python memory.

#### 2. Incremental IR Processing
- Implement a generator-based "pseudo-streaming" JSON parser. It will read the IR file in chunks and yield individual node/edge objects as they are decoded.
- Update `apply_javascript` to consume this generator.
- **Early Exit**: Stop reading the file once the `Projection` node/edge limits are met.

#### 3. Optimized Symbols Mapping
- Limit the `symbols` dictionary in `apply_javascript` to only include mappings for nodes that were successfully added to the `Projection`.

#### 4. Direct Serialization
- Implement `Projection.write_json(stream)` which writes the JSON representation directly to a file handle.
- This method will perform context URL interning during the write process, avoiding the need for `projection_snapshot` to create a giant intermediate dictionary.

### Architecture Diagram
```mermaid
graph LR
    subgraph "Parser Worker Process"
        E[Extract Logic] -->|Subprocess| A[JS Analyzer]
        A -->|stdout| F[(Temp IR File)]
        F -->|Incremental Parse| E
        E -->|Projection| S[Direct Stream]
        S -->|JSON| O[(Output File)]
    end
    subgraph "Parent Process"
        P[Epoch Manager] -->|Monitor| E
        O -->|Result| P
    end
```

# Testing

### Validation Approach
Verification will focus on monitoring the peak RSS of the `parser_worker` process when processing a large input.

### Key Scenarios
1.  **Large IR Simulation**: Create a test that generates a 200 MiB IR file (mocking a large JS bundle) and verify that `extract` processes it with < 500 MiB peak RSS.
2.  **Budget Truncation**: Verify that for an IR with 50,000 nodes, only the first 10,000 (default limit) are processed and the rest of the file is not loaded.
3.  **Memory Monitoring**: Run a full graph epoch on a large production bundle and confirm the `rss_limit` error no longer occurs.

### Test Changes
- Add `tests/graph/test_parser_efficiency.py` to benchmark memory usage.
- Update `tests/graph/test_extract.py` to verify streaming logic.

# Delivery Steps

### ✓ Step 1: Implement temporary file storage for JavaScript analyzer output
- Modify `shyhurricane/graph/extract.py`: Update `run_javascript` to redirect the analyzer's `stdout` to a temporary file instead of using `capture_output=True`.
- Ensure the temporary file is created in a way that respects the `_SHYHURRICANE_PARSE_CONTAINER` naming and cleanup rules.

### ✓ Step 2: Implement incremental IR parsing and early budget enforcement
- Implement a lightweight streaming parser in `shyhurricane/graph/extract.py` that can yield individual node and edge objects from the IR JSON file.
- Update `apply_javascript` to use this streaming parser instead of receiving a fully-loaded `result` dictionary.
- Modify the loop in `apply_javascript` to stop reading the IR file as soon as `graph.nodes` or `graph.edges` reach their respective limits.
- Ensure the `symbols` mapping only stores IDs for nodes actually added to the projection.

### ✓ Step 3: Optimize Projection serialization and handoff logic
- Add a `write_json` method to the `Projection` class in `shyhurricane/graph/model.py` that streams its content to a file object, implementing the context URL interning logic on the fly.
- Update `parser_worker.py` to use this streaming method instead of `projection_snapshot` followed by `json.dump`.
- Remove redundant `projection_snapshot` / `restore_projection` calls in `parser_worker.py` and `epochs.py` where the serialized form can be used directly.

### ✓ Step 4: Validate memory efficiency and functional correctness
- Create a unit test fixture using a large mock IR file to simulate memory-intensive parsing scenarios.
- Verify that the `parser_worker` process stays well within the 3 GiB RSS limit.
- Run existing graph parsing tests to ensure no regressions in extraction logic or connectivity.