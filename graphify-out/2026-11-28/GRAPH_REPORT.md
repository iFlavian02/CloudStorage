# Graph Report - tema  (2026-11-28)

## Corpus Check
- 12 files · ~3,000 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 2)

## Summary
- 49 nodes · 86 edges · 14 communities (4 shown, 10 thin omitted)
- Extraction: 58% EXTRACTED · 42% INFERRED · 0% AMBIGUOUS · INFERRED: 36 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `76b5efb5`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- test_serialization_bounds
- protocol.c
- test_framing_socketpair
- main

## God Nodes (most connected - your core abstractions)
1. `test_serialization_roundtrip()` - 12 edges
2. `test_serialization_bounds()` - 12 edges
3. `test_framing_socketpair()` - 12 edges
4. `main()` - 6 edges
5. `pcsp_write_exact()` - 5 edges
6. `pcsp_recv_frame()` - 5 edges
7. `pcsp_send_frame()` - 4 edges
8. `pcsp_buf_put_str()` - 4 edges
9. `pcsp_buf_get_str()` - 4 edges
10. `pcsp_buf_put_u32()` - 4 edges

## Surprising Connections (you probably didn't know these)
- `send_fragmented_thread()` --calls--> `pcsp_write_exact()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c
- `test_framing_socketpair()` --calls--> `pcsp_buf_put_str()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c
- `test_framing_socketpair()` --calls--> `pcsp_buf_get_str()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c
- `test_framing_socketpair()` --calls--> `pcsp_buf_put_u32()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c
- `test_framing_socketpair()` --calls--> `pcsp_buf_get_u32()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c

## Import Cycles
- None detected.

## Communities (14 total, 10 thin omitted)

### Community 2 - "test_serialization_bounds"
Cohesion: 0.39
Nodes (9): pcsp_buf_get_str(), pcsp_buf_get_u32(), pcsp_buf_get_u64(), pcsp_buf_get_u8(), pcsp_buf_put_str(), pcsp_buf_put_u32(), pcsp_buf_put_u8(), test_serialization_bounds() (+1 more)

### Community 3 - "protocol.c"
Cohesion: 0.40
Nodes (3): pcsp_buf_get_bytes(), pcsp_buf_put_bytes(), pcsp_buf_put_u64()

### Community 4 - "test_framing_socketpair"
Cohesion: 0.31
Nodes (8): pcsp_read_exact(), pcsp_recv_frame(), pcsp_send_frame(), pcsp_write_exact(), send_fragmented_thread(), send_frame_thread(), test_framing_socketpair(), test_premature_eof()

### Community 7 - "main"
Cohesion: 0.50
Nodes (4): pcsp_opcode_name(), pcsp_status_name(), main(), test_names()

## Knowledge Gaps
- **10 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `test_framing_socketpair()` connect `test_framing_socketpair` to `test_protocol.c`, `test_serialization_bounds`, `protocol.c`, `main`?**
  _High betweenness centrality (0.066) - this node is a cross-community bridge._
- **Are the 10 inferred relationships involving `test_serialization_roundtrip()` (e.g. with `pcsp_buf_get_bytes()` and `pcsp_buf_get_str()`) actually correct?**
  _`test_serialization_roundtrip()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **Why does `test_serialization_roundtrip()` connect `test_serialization_bounds` to `test_protocol.c`, `protocol.c`, `main`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Are the 10 inferred relationships involving `test_serialization_bounds()` (e.g. with `pcsp_buf_get_bytes()` and `pcsp_buf_get_str()`) actually correct?**
  _`test_serialization_bounds()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **Why does `test_serialization_bounds()` connect `test_serialization_bounds` to `test_protocol.c`, `protocol.c`, `main`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Are the 10 inferred relationships involving `test_framing_socketpair()` (e.g. with `pcsp_buf_get_str()` and `pcsp_buf_get_u32()`) actually correct?**
  _`test_framing_socketpair()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **Are the 3 inferred relationships involving `pcsp_write_exact()` (e.g. with `send_fragmented_thread()` and `test_framing_socketpair()`) actually correct?**
  _`pcsp_write_exact()` has 3 INFERRED edges - model-reasoned connections that need verification._