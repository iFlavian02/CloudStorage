# Graph Report - tema  (2026-11-28)

## Corpus Check
- 12 files · ~7,082 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 2)

## Summary
- 102 nodes · 296 edges · 13 communities (7 shown, 6 thin omitted)
- Extraction: 76% EXTRACTED · 24% INFERRED · 0% AMBIGUOUS · INFERRED: 70 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `6e2f0658`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- test_protocol.c
- protocol.c
- main.c
- client_thread_fn
- pcsp_buf_get_str
- ClientContext
- test_server_concurrency.py
- client_handler.c

## God Nodes (most connected - your core abstractions)
1. `client_thread_fn()` - 17 edges
2. `send_text_response()` - 16 edges
3. `pcsp_buf_get_str()` - 15 edges
4. `handle_upload_init()` - 14 edges
5. `handle_upload_finish()` - 13 edges
6. `run_client_suite()` - 13 edges
7. `test_serialization_bounds()` - 12 edges
8. `test_serialization_roundtrip()` - 12 edges
9. `test_framing_socketpair()` - 12 edges
10. `check_token()` - 11 edges

## Surprising Connections (you probably didn't know these)
- `send_frame_thread()` --calls--> `pcsp_send_frame()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c
- `send_fragmented_thread()` --calls--> `pcsp_write_exact()`  [INFERRED]
  tests/test_protocol.c → common/protocol.c
- `send_text_response()` --calls--> `pcsp_buf_put_str()`  [INFERRED]
  server/client_handler.c → common/protocol.c
- `send_text_response()` --calls--> `pcsp_send_frame()`  [INFERRED]
  server/client_handler.c → common/protocol.c
- `handle_register()` --calls--> `pcsp_buf_get_str()`  [INFERRED]
  server/client_handler.c → common/protocol.c

## Import Cycles
- None detected.

## Communities (13 total, 6 thin omitted)

### Community 2 - "protocol.c"
Cohesion: 0.23
Nodes (20): pcsp_buf_get_bytes(), pcsp_buf_get_u64(), pcsp_buf_get_u8(), pcsp_buf_put_bytes(), pcsp_buf_put_str(), pcsp_buf_put_u32(), pcsp_buf_put_u64(), pcsp_buf_put_u8() (+12 more)

### Community 3 - "main.c"
Cohesion: 0.24
Nodes (4): install_signal_handlers(), main(), parse_port(), server_log()

### Community 4 - "client_thread_fn"
Cohesion: 0.57
Nodes (7): client_thread_fn(), handle_ping(), handle_register(), handle_share(), handle_unshare(), is_valid_username(), send_text_response()

### Community 5 - "pcsp_buf_get_str"
Cohesion: 0.46
Nodes (8): pcsp_buf_get_str(), pcsp_buf_get_u32(), check_token(), handle_download_chunk(), handle_file_id_cmd(), handle_upload_chunk(), handle_upload_finish(), next_file_id()

### Community 7 - "ClientContext"
Cohesion: 0.60
Nodes (4): generate_session_token(), handle_login(), handle_logout(), reset_upload_state()

### Community 8 - "test_server_concurrency.py"
Cohesion: 0.25
Nodes (13): get_str(), get_u32(), main(), put_bytes(), put_str(), put_u32(), put_u64(), put_u8() (+5 more)

### Community 11 - "client_handler.c"
Cohesion: 0.29
Nodes (6): handle_list(), handle_upload_init(), is_valid_dir_path(), is_valid_filename(), is_valid_sha256(), next_transfer_id()

## Knowledge Gaps
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `test_framing_socketpair()` connect `protocol.c` to `test_protocol.c`, `pcsp_buf_get_str`?**
  _High betweenness centrality (0.042) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `client_thread_fn()` (e.g. with `pcsp_opcode_name()` and `pcsp_recv_frame()`) actually correct?**
  _`client_thread_fn()` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Why does `client_thread_fn()` connect `client_thread_fn` to `protocol.c`, `main.c`, `pcsp_buf_get_str`, `ClientContext`, `client_handler.c`?**
  _High betweenness centrality (0.041) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `send_text_response()` (e.g. with `pcsp_buf_put_str()` and `pcsp_send_frame()`) actually correct?**
  _`send_text_response()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Why does `test_serialization_bounds()` connect `protocol.c` to `test_protocol.c`, `pcsp_buf_get_str`?**
  _High betweenness centrality (0.036) - this node is a cross-community bridge._
- **Are the 14 inferred relationships involving `pcsp_buf_get_str()` (e.g. with `handle_download_chunk()` and `handle_file_id_cmd()`) actually correct?**
  _`pcsp_buf_get_str()` has 14 INFERRED edges - model-reasoned connections that need verification._
- **Are the 5 inferred relationships involving `handle_upload_init()` (e.g. with `pcsp_buf_get_str()` and `pcsp_buf_get_u64()`) actually correct?**
  _`handle_upload_init()` has 5 INFERRED edges - model-reasoned connections that need verification._