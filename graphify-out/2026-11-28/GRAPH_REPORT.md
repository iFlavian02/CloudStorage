# Graph Report - tema  (2026-11-28)

## Corpus Check
- 12 files · ~9,604 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 2)

## Summary
- 137 nodes · 470 edges · 11 communities (9 shown, 2 thin omitted)
- Extraction: 79% EXTRACTED · 21% INFERRED · 0% AMBIGUOUS · INFERRED: 98 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `00e09b20`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- pcsp_buf_put_str
- send_and_recv_locked
- protocol.c
- main.c
- PcsResponse
- PcsClient
- test_server_concurrency.py
- net_client.c
- client_handler.c

## God Nodes (most connected - your core abstractions)
1. `pcsp_buf_put_str()` - 19 edges
2. `pcsp_buf_get_str()` - 19 edges
3. `set_resp_error()` - 18 edges
4. `client_thread_fn()` - 17 edges
5. `send_text_response()` - 16 edges
6. `exchange_text_cmd_locked()` - 15 edges
7. `handle_upload_init()` - 14 edges
8. `send_and_recv_locked()` - 13 edges
9. `handle_upload_finish()` - 13 edges
10. `run_client_suite()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `send_and_recv_locked()` --calls--> `pcsp_recv_frame()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `send_and_recv_locked()` --calls--> `pcsp_send_frame()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `parse_text_payload()` --calls--> `pcsp_buf_get_str()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `pcs_cmd_login()` --calls--> `pcsp_buf_get_str()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `pcs_cmd_login()` --calls--> `pcsp_buf_put_str()`  [INFERRED]
  client/net_client.c → common/protocol.c

## Import Cycles
- None detected.

## Communities (11 total, 2 thin omitted)

### Community 0 - "pcsp_buf_put_str"
Cohesion: 0.53
Nodes (9): exchange_text_cmd_locked(), pcs_cmd_download_chunk(), pcs_cmd_list(), pcs_cmd_logout(), pcs_cmd_register(), pcs_cmd_share(), pcs_cmd_unshare(), set_resp_error() (+1 more)

### Community 1 - "send_and_recv_locked"
Cohesion: 0.32
Nodes (8): init_resp(), parse_text_payload(), pcs_cmd_login(), pcs_cmd_upload_finish(), pcs_cmd_upload_init(), send_and_recv_locked(), upload_finish_locked(), upload_init_locked()

### Community 2 - "protocol.c"
Cohesion: 0.18
Nodes (21): pcsp_buf_get_bytes(), pcsp_buf_get_u64(), pcsp_buf_get_u8(), pcsp_buf_put_bytes(), pcsp_buf_put_u32(), pcsp_buf_put_u64(), pcsp_buf_put_u8(), pcsp_opcode_name() (+13 more)

### Community 3 - "main.c"
Cohesion: 0.14
Nodes (4): install_signal_handlers(), main(), parse_port(), server_log()

### Community 4 - "PcsResponse"
Cohesion: 0.60
Nodes (5): file_id_cmd_locked(), pcs_cmd_delete(), pcs_cmd_download_init(), pcs_cmd_file_info(), pcs_cmd_recover()

### Community 5 - "PcsClient"
Cohesion: 0.70
Nodes (4): disconnect_locked(), pcs_client_connect(), pcs_client_destroy(), pcs_client_disconnect()

### Community 8 - "test_server_concurrency.py"
Cohesion: 0.25
Nodes (13): get_str(), get_u32(), main(), put_bytes(), put_str(), put_u32(), put_u64(), put_u8() (+5 more)

### Community 9 - "net_client.c"
Cohesion: 0.28
Nodes (5): pcs_client_init(), pcs_cmd_ping(), pcs_cmd_upload_chunk(), pcs_cmd_upload_demo(), upload_chunk_locked()

### Community 11 - "client_handler.c"
Cohesion: 0.25
Nodes (25): pcsp_buf_get_str(), pcsp_buf_get_u32(), check_token(), client_thread_fn(), generate_session_token(), handle_download_chunk(), handle_file_id_cmd(), handle_list() (+17 more)

## Knowledge Gaps
- **2 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `pcsp_buf_put_str()` connect `pcsp_buf_put_str` to `send_and_recv_locked`, `protocol.c`, `PcsResponse`, `net_client.c`, `client_handler.c`?**
  _High betweenness centrality (0.063) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `pcsp_buf_put_str()` (e.g. with `file_id_cmd_locked()` and `pcs_cmd_download_chunk()`) actually correct?**
  _`pcsp_buf_put_str()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `main.c` be split into smaller, more focused modules?**
  _Cohesion score 0.14210526315789473 - nodes in this community are weakly interconnected._
- **Why does `pcsp_buf_get_str()` connect `client_handler.c` to `send_and_recv_locked`, `protocol.c`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `pcsp_buf_get_str()` (e.g. with `parse_text_payload()` and `pcs_cmd_login()`) actually correct?**
  _`pcsp_buf_get_str()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Why does `send_and_recv_locked()` connect `send_and_recv_locked` to `pcsp_buf_put_str`, `protocol.c`, `PcsResponse`, `PcsClient`, `net_client.c`, `client_handler.c`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._