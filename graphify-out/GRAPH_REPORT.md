# Graph Report - tema  (2026-12-21)

## Corpus Check
- 23 files · ~21,954 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: (none) 2, .zip 1, .tex 1)

## Summary
- 288 nodes · 917 edges · 10 communities (9 shown, 1 thin omitted)
- Extraction: 82% EXTRACTED · 18% INFERRED · 0% AMBIGUOUS · INFERRED: 169 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `65fbfc57`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- net_client.c
- gui_main.c
- protocol.c
- db.c
- Personal Cloud Storage — Prototip (Livrabil 2)
- storage.c
- test_server_concurrency.py
- crypto.c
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
10. `send_and_recv_locked()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `block_path()` --calls--> `storage_node_name()`  [INFERRED]
  tests/test_storage.c → server/storage.c
- `storage_verify_file()` --calls--> `crypto_sha256_file()`  [INFERRED]
  server/storage.c → common/crypto.c
- `parse_text_payload()` --calls--> `pcsp_buf_get_str()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `pcs_cmd_login()` --calls--> `pcsp_buf_get_str()`  [INFERRED]
  client/net_client.c → common/protocol.c
- `pcs_cmd_share()` --calls--> `pcsp_buf_put_u8()`  [INFERRED]
  client/net_client.c → common/protocol.c

## Import Cycles
- None detected.

## Communities (10 total, 1 thin omitted)

### Community 0 - "net_client.c"
Cohesion: 0.23
Nodes (33): worker_thread_fn(), disconnect_locked(), exchange_text_cmd_locked(), file_id_cmd_locked(), init_resp(), parse_text_payload(), pcs_client_connect(), pcs_client_destroy() (+25 more)

### Community 1 - "gui_main.c"
Cohesion: 0.13
Nodes (35): add_text_column(), alloc_task(), append_table_row(), build_console_pane(), build_dashboard_page(), build_login_page(), console_append(), console_log_response() (+27 more)

### Community 2 - "protocol.c"
Cohesion: 0.13
Nodes (26): pcsp_buf_get_bytes(), pcsp_buf_get_u64(), pcsp_buf_get_u8(), pcsp_buf_put_bytes(), pcsp_buf_put_u64(), pcsp_buf_put_u8(), pcsp_opcode_name(), pcsp_read_exact() (+18 more)

### Community 3 - "db.c"
Cohesion: 0.14
Nodes (21): copy_col_blob(), copy_col_text(), db_close(), db_create_user(), db_delete_file(), db_delete_share(), db_get_file(), db_get_permission() (+13 more)

### Community 4 - "Personal Cloud Storage — Prototip (Livrabil 2)"
Cohesion: 0.29
Nodes (6): Compilare, Dependențe, Personal Cloud Storage — Prototip (Livrabil 2), Rulare, Structura proiectului, Verificare și teste

### Community 5 - "storage.c"
Cohesion: 0.19
Nodes (23): crypto_sha256_buf(), build_block_path(), build_subdir_path(), ensure_dir_0700(), next_tmp_seq(), read_block_exact(), storage_delete_file(), storage_init() (+15 more)

### Community 8 - "test_server_concurrency.py"
Cohesion: 0.25
Nodes (13): get_str(), get_u32(), main(), put_bytes(), put_str(), put_u32(), put_u64(), put_u8() (+5 more)

### Community 9 - "crypto.c"
Cohesion: 0.07
Nodes (24): bytes_to_hex(), crypto_aes_gcm_decrypt(), crypto_aes_gcm_encrypt(), crypto_hash_password(), crypto_load_or_create_key(), crypto_random_bytes(), crypto_random_hex(), crypto_sha256_file() (+16 more)

### Community 11 - "client_handler.c"
Cohesion: 0.30
Nodes (25): pcsp_buf_get_str(), pcsp_buf_get_u32(), check_token(), client_thread_fn(), generate_session_token(), handle_download_chunk(), handle_file_id_cmd(), handle_list() (+17 more)

## Knowledge Gaps
- **1 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `worker_thread_fn()` connect `net_client.c` to `gui_main.c`?**
  _High betweenness centrality (0.021) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `pcsp_buf_put_str()` (e.g. with `file_id_cmd_locked()` and `pcs_cmd_download_chunk()`) actually correct?**
  _`pcsp_buf_put_str()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `gui_main.c` be split into smaller, more focused modules?**
  _Cohesion score 0.13429951690821257 - nodes in this community are weakly interconnected._
- **Why does `pcsp_buf_put_str()` connect `net_client.c` to `protocol.c`, `client_handler.c`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `pcsp_buf_get_str()` (e.g. with `parse_text_payload()` and `pcs_cmd_login()`) actually correct?**
  _`pcsp_buf_get_str()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `protocol.c` be split into smaller, more focused modules?**
  _Cohesion score 0.12701612903225806 - nodes in this community are weakly interconnected._
- **Why does `pcsp_send_frame()` connect `protocol.c` to `net_client.c`, `client_handler.c`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._