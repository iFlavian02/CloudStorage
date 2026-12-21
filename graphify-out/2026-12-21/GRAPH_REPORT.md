# Graph Report - tema  (2026-11-28)

## Corpus Check
- 12 files · ~12,288 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 2)

## Summary
- 183 nodes · 638 edges · 10 communities (9 shown, 1 thin omitted)
- Extraction: 82% EXTRACTED · 18% INFERRED · 0% AMBIGUOUS · INFERRED: 116 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `4d2c2895`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- net_client.c
- GtkButton
- protocol.c
- main.c
- AppState
- gpointer
- test_server_concurrency.py
- gui_main.c
- client_handler.c

## God Nodes (most connected - your core abstractions)
1. `pcsp_buf_put_str()` - 19 edges
2. `pcsp_buf_get_str()` - 19 edges
3. `set_resp_error()` - 18 edges
4. `client_thread_fn()` - 17 edges
5. `send_text_response()` - 16 edges
6. `worker_thread_fn()` - 15 edges
7. `exchange_text_cmd_locked()` - 15 edges
8. `alloc_task()` - 14 edges
9. `handle_upload_init()` - 14 edges
10. `launch_task()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `console_log_response()` --calls--> `pcsp_opcode_name()`  [INFERRED]
  client/gui_main.c → common/protocol.c
- `console_log_response()` --calls--> `pcsp_status_name()`  [INFERRED]
  client/gui_main.c → common/protocol.c
- `pcs_cmd_download_chunk()` --calls--> `pcsp_buf_put_u32()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `pcs_cmd_share()` --calls--> `pcsp_buf_put_u32()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `pcs_cmd_share()` --calls--> `pcsp_buf_put_u8()`  [INFERRED]
  client/net_client.c → common/protocol.c

## Import Cycles
- None detected.

## Communities (10 total, 1 thin omitted)

### Community 0 - "net_client.c"
Cohesion: 0.24
Nodes (32): worker_thread_fn(), disconnect_locked(), exchange_text_cmd_locked(), file_id_cmd_locked(), init_resp(), parse_text_payload(), pcs_client_connect(), pcs_client_destroy() (+24 more)

### Community 1 - "GtkButton"
Cohesion: 0.31
Nodes (11): alloc_task(), launch_task(), on_auth_clicked(), on_connect_clicked(), on_list_clicked(), on_login_clicked(), on_logout_clicked(), on_ping_clicked() (+3 more)

### Community 2 - "protocol.c"
Cohesion: 0.17
Nodes (21): pcsp_buf_get_bytes(), pcsp_buf_get_u64(), pcsp_buf_get_u8(), pcsp_buf_put_bytes(), pcsp_buf_put_u32(), pcsp_buf_put_u64(), pcsp_buf_put_u8(), pcsp_opcode_name() (+13 more)

### Community 3 - "main.c"
Cohesion: 0.14
Nodes (4): install_signal_handlers(), main(), parse_port(), server_log()

### Community 4 - "AppState"
Cohesion: 0.29
Nodes (10): append_table_row(), build_console_pane(), build_dashboard_page(), build_login_page(), console_append(), console_log_response(), main(), on_task_complete() (+2 more)

### Community 5 - "gpointer"
Cohesion: 0.31
Nodes (7): launch_file_id_task(), on_delete_clicked(), on_download_clicked(), on_file_info_clicked(), on_recover_clicked(), on_tree_selection_changed(), on_window_destroy()

### Community 8 - "test_server_concurrency.py"
Cohesion: 0.25
Nodes (13): get_str(), get_u32(), main(), put_bytes(), put_str(), put_u32(), put_u64(), put_u8() (+5 more)

### Community 9 - "gui_main.c"
Cohesion: 0.21
Nodes (7): add_text_column(), format_size(), get_target_file_id(), on_clear_log_clicked(), on_share_clicked(), on_unshare_clicked(), run_share_dialog()

### Community 11 - "client_handler.c"
Cohesion: 0.26
Nodes (25): pcsp_buf_get_str(), pcsp_buf_get_u32(), check_token(), client_thread_fn(), generate_session_token(), handle_download_chunk(), handle_file_id_cmd(), handle_list() (+17 more)

## Knowledge Gaps
- **1 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `worker_thread_fn()` connect `net_client.c` to `gui_main.c`?**
  _High betweenness centrality (0.053) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `pcsp_buf_put_str()` (e.g. with `file_id_cmd_locked()` and `pcs_cmd_download_chunk()`) actually correct?**
  _`pcsp_buf_put_str()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `main.c` be split into smaller, more focused modules?**
  _Cohesion score 0.14210526315789473 - nodes in this community are weakly interconnected._
- **Why does `pcsp_buf_put_str()` connect `net_client.c` to `protocol.c`, `client_handler.c`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `pcsp_buf_get_str()` (e.g. with `parse_text_payload()` and `pcs_cmd_login()`) actually correct?**
  _`pcsp_buf_get_str()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Why does `console_log_response()` connect `AppState` to `net_client.c`, `gui_main.c`, `protocol.c`?**
  _High betweenness centrality (0.030) - this node is a cross-community bridge._