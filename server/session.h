#ifndef PCS_SESSION_H
#define PCS_SESSION_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <openssl/ssl.h>

#include "common/crypto.h"
#include "common/protocol.h"
#include "common/transport.h"
#include "server/db.h"

typedef struct {
    SSL_CTX *ssl_ctx;
    char     db_path[256];
    char     storage_dir[256];
    uint8_t  master_key[CRYPTO_AES_KEY_LEN];
} ServerState;

typedef struct {
    PcspConn      conn;
    char          ip[INET_ADDRSTRLEN];
    uint16_t      port;
    unsigned long client_id;
    ServerState  *server;

    /* Session state */
    int      authenticated;
    uint32_t user_id;
    char     username[DB_USERNAME_MAX];
    char     session_token[PCSP_TOKEN_LEN + 1];

    /* Active upload transfer state */
    int      active_upload;
    uint32_t current_transfer_id;
    char     current_filename[DB_FILENAME_MAX];
    uint64_t expected_size;
    char     expected_sha256[CRYPTO_SHA256_HEX];
    FILE    *tmp_fp;
    char     tmp_path[512];
    uint64_t received_bytes;
    uint32_t next_chunk_idx;

    /* Active download transfer state */
    uint32_t dl_file_id;
    uint8_t *dl_buf;
    size_t   dl_size;
    uint32_t dl_total_chunks;
} ClientContext;

/* Create a new session mapping a random 32-char hex token to (user_id, username).
 * Allows the same user to hold multiple concurrent sessions.
 * Returns 0 on success, -1 on error. */
int session_create(uint32_t user_id, const char *username,
                   char out_token[PCSP_TOKEN_LEN + 1]);

/* Look up an active session by token.
 * Populates out_user_id and out_username when non-NULL.
 * Returns 0 if found, -1 otherwise. */
int session_lookup(const char *token, uint32_t *out_user_id,
                   char out_username[DB_USERNAME_MAX]);

/* Remove an active session by token.
 * Returns 0 if removed, -1 if not found. */
int session_remove(const char *token);

/* Remove and free all active sessions (used during server shutdown). */
void session_clear_all(void);

#endif
