#include "server/client_handler.h"
#include "common/crypto.h"
#include "common/protocol.h"
#include "common/transport.h"
#include "server/db.h"
#include "server/session.h"
#include "server/storage.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define PCSP_MAX_UPLOAD_SIZE (100ULL * 1024ULL * 1024ULL)

static pthread_mutex_t g_id_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_next_transfer_id = 1000;

static uint32_t next_transfer_id(void)
{
    pthread_mutex_lock(&g_id_mutex);
    uint32_t id = g_next_transfer_id++;
    if (g_next_transfer_id == 0) {
        g_next_transfer_id = 1;
    }
    pthread_mutex_unlock(&g_id_mutex);
    return id;
}

static int send_text_response(PcspConn *conn, uint16_t status, const char *msg)
{
    uint8_t out[1024];
    size_t off = 0;
    if (pcsp_buf_put_str(out, &off, sizeof(out), msg) != 0) {
        return -1;
    }
    return pcsp_send_frame(conn, RESP_GENERIC, status, out, (uint32_t)off);
}

static int is_valid_username(const char *s)
{
    size_t len = strlen(s);
    if (len < 3 || len > 32) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '_') {
            return 0;
        }
    }
    return 1;
}

static int is_valid_dir_path(const char *p)
{
    if (p[0] != '/') {
        return 0;
    }
    if (strstr(p, "..") != NULL) {
        return 0;
    }
    return 1;
}

static int is_valid_filename(const char *f)
{
    if (f[0] == '\0' || strcmp(f, ".") == 0) {
        return 0;
    }
    if (strchr(f, '/') != NULL || strstr(f, "..") != NULL) {
        return 0;
    }
    return 1;
}

static int is_valid_sha256(const char *h)
{
    if (strlen(h) != 64) {
        return 0;
    }
    for (size_t i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)h[i])) {
            return 0;
        }
    }
    return 1;
}

static void normalize_hex_lower(char *s)
{
    for (size_t i = 0; s[i] != '\0'; i++) {
        s[i] = (char)tolower((unsigned char)s[i]);
    }
}

static int validate_session(const ClientContext *ctx, const char *token,
                            uint32_t *out_user_id,
                            char out_username[DB_USERNAME_MAX])
{
    if (!ctx->authenticated || token == NULL || strlen(token) != PCSP_TOKEN_LEN) {
        return 0;
    }
    if (CRYPTO_memcmp(token, ctx->session_token, PCSP_TOKEN_LEN) != 0) {
        return 0;
    }
    if (session_lookup(token, out_user_id, out_username) != 0) {
        return 0;
    }
    return 1;
}

static void abort_upload(ClientContext *ctx)
{
    if (ctx->tmp_fp != NULL) {
        fclose(ctx->tmp_fp);
        ctx->tmp_fp = NULL;
    }
    if (ctx->tmp_path[0] != '\0') {
        unlink(ctx->tmp_path);
        ctx->tmp_path[0] = '\0';
    }
    ctx->active_upload = 0;
    ctx->current_transfer_id = 0;
    ctx->current_filename[0] = '\0';
    ctx->expected_size = 0;
    ctx->expected_sha256[0] = '\0';
    ctx->received_bytes = 0;
    ctx->next_chunk_idx = 0;
}

static void free_download_state(ClientContext *ctx)
{
    if (ctx->dl_buf != NULL) {
        if (ctx->dl_size > 0) {
            OPENSSL_cleanse(ctx->dl_buf, ctx->dl_size);
        }
        free(ctx->dl_buf);
        ctx->dl_buf = NULL;
    }
    ctx->dl_file_id = 0;
    ctx->dl_size = 0;
    ctx->dl_total_chunks = 0;
}

static void fill_meta_from_file(const DbFile *file, StorageBlockMeta *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->block_size = file->block_size;
    snprintf(meta->hash[0], CRYPTO_SHA256_HEX, "%s", file->hash_b0);
    snprintf(meta->hash[1], CRYPTO_SHA256_HEX, "%s", file->hash_b1);
    snprintf(meta->hash[2], CRYPTO_SHA256_HEX, "%s", file->hash_b2);
    snprintf(meta->hash[3], CRYPTO_SHA256_HEX, "%s", file->hash_bp);
}

static void fill_meta_from_entry(const DbFileListEntry *entry, StorageBlockMeta *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->block_size = entry->block_size;
    snprintf(meta->hash[0], CRYPTO_SHA256_HEX, "%s", entry->hash_b0);
    snprintf(meta->hash[1], CRYPTO_SHA256_HEX, "%s", entry->hash_b1);
    snprintf(meta->hash[2], CRYPTO_SHA256_HEX, "%s", entry->hash_b2);
    snprintf(meta->hash[3], CRYPTO_SHA256_HEX, "%s", entry->hash_bp);
}

static int read_entire_file(const char *path, uint8_t *buf, size_t expected_size)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }

    size_t total = 0;
    while (total < expected_size) {
        size_t n = fread(buf + total, 1, expected_size - total, fp);
        if (n == 0) {
            fclose(fp);
            return -1;
        }
        total += n;
    }

    uint8_t extra = 0;
    size_t trailing = fread(&extra, 1, 1, fp);
    int err = ferror(fp);
    fclose(fp);

    if (err || trailing != 0) {
        return -1;
    }
    return 0;
}

static int handle_ping(ClientContext *ctx, const PcspHeader *hdr)
{
    if (hdr->payload_len != 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "CMD_PING nu accepta payload");
    }
    return send_text_response(&ctx->conn, STATUS_OK, "PONG");
}

static int handle_register(ClientContext *ctx, const PcspHeader *hdr,
                           const uint8_t *payload)
{
    size_t off = 0;
    char username[DB_USERNAME_MAX];
    char password[128];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         username, sizeof(username)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         password, sizeof(password)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_REGISTER");
    }

    if (!is_valid_username(username)) {
        OPENSSL_cleanse(password, sizeof(password));
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "username invalid (3-32 caractere alfanumerice sau _)");
    }
    if (strlen(password) < 8) {
        OPENSSL_cleanse(password, sizeof(password));
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "password invalid (minim 8 caractere)");
    }

    uint8_t salt[CRYPTO_SALT_LEN];
    uint8_t pass_hash[CRYPTO_HASH_LEN];
    int rc = crypto_random_bytes(salt, sizeof(salt));
    if (rc == 0) {
        rc = crypto_hash_password(password, salt, pass_hash);
    }
    OPENSSL_cleanse(password, sizeof(password));

    if (rc != 0) {
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(pass_hash, sizeof(pass_hash));
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare criptografica la inregistrare");
    }

    uint32_t user_id = 0;
    int db_rc = db_create_user(username, pass_hash, salt, &user_id);
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(pass_hash, sizeof(pass_hash));

    if (db_rc == DB_ERR_EXISTS) {
        return send_text_response(&ctx->conn, ERR_AUTH_FAILED,
                                  "Numele de utilizator exista deja");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date la inregistrare");
    }

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_REGISTER]: user='%s' creat (id=%" PRIu32 ")",
             username, user_id);
    return send_text_response(&ctx->conn, STATUS_OK, ack);
}

static int handle_login(ClientContext *ctx, const PcspHeader *hdr,
                        const uint8_t *payload)
{
    size_t off = 0;
    char username[DB_USERNAME_MAX];
    char password[128];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         username, sizeof(username)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         password, sizeof(password)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_LOGIN");
    }

    if (username[0] == '\0') {
        OPENSSL_cleanse(password, sizeof(password));
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "username nu poate fi vid");
    }
    if (password[0] == '\0') {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "password nu poate fi vid");
    }

    DbUser user;
    int db_rc = db_get_user_by_name(username, &user);
    if (db_rc == DB_ERR_NOT_FOUND) {
        OPENSSL_cleanse(password, sizeof(password));
        return send_text_response(&ctx->conn, ERR_AUTH_FAILED,
                                  "Utilizator sau parola incorecta");
    }
    if (db_rc != DB_OK) {
        OPENSSL_cleanse(password, sizeof(password));
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date la autentificare");
    }

    int verify_rc = crypto_verify_password(password, user.salt, user.pass_hash);
    OPENSSL_cleanse(password, sizeof(password));
    OPENSSL_cleanse(user.pass_hash, sizeof(user.pass_hash));
    OPENSSL_cleanse(user.salt, sizeof(user.salt));

    if (verify_rc == 0) {
        return send_text_response(&ctx->conn, ERR_AUTH_FAILED,
                                  "Utilizator sau parola incorecta");
    }
    if (verify_rc < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare parola");
    }

    if (ctx->authenticated && ctx->session_token[0] != '\0') {
        (void)session_remove(ctx->session_token);
    }
    abort_upload(ctx);
    free_download_state(ctx);

    char new_token[PCSP_TOKEN_LEN + 1];
    if (session_create(user.id, user.username, new_token) != 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare creare sesiune");
    }

    ctx->authenticated = 1;
    ctx->user_id = user.id;
    snprintf(ctx->username, sizeof(ctx->username), "%s", user.username);
    memcpy(ctx->session_token, new_token, sizeof(ctx->session_token));
    OPENSSL_cleanse(new_token, sizeof(new_token));

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_LOGIN]: user='%s' autentificat", ctx->username);

    uint8_t out[512];
    size_t out_off = 0;
    if (pcsp_buf_put_str(out, &out_off, sizeof(out), ctx->session_token) != 0 ||
        pcsp_buf_put_str(out, &out_off, sizeof(out), ack) != 0) {
        return -1;
    }
    return pcsp_send_frame(&ctx->conn, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
}

static int handle_logout(ClientContext *ctx, const PcspHeader *hdr,
                         const uint8_t *payload, int *should_disconnect)
{
    size_t off = 0;
    char token[65];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_LOGOUT");
    }
    if (!validate_session(ctx, token, NULL, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }

    (void)session_remove(token);
    ctx->authenticated = 0;
    ctx->user_id = 0;
    memset(ctx->username, 0, sizeof(ctx->username));
    OPENSSL_cleanse(ctx->session_token, sizeof(ctx->session_token));
    abort_upload(ctx);
    free_download_state(ctx);

    *should_disconnect = 1;
    return send_text_response(&ctx->conn, STATUS_OK,
                              "ACK [CMD_LOGOUT]: sesiune inchisa");
}

static int handle_list(ClientContext *ctx, const PcspHeader *hdr,
                       const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    char dir_path[DB_DIR_PATH_MAX];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         dir_path, sizeof(dir_path)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_LIST");
    }

    uint32_t user_id = 0;
    if (!validate_session(ctx, token, &user_id, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!is_valid_dir_path(dir_path)) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "dir_path invalid (trebuie sa inceapa cu '/' si fara '..')");
    }

    DbFileListEntry *entries = NULL;
    size_t count = 0;
    if (db_list_files_for_user(user_id, dir_path, &entries, &count) != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date la listare fisiere");
    }

    uint8_t *out = malloc(PCSP_MAX_PAYLOAD);
    if (out == NULL) {
        free(entries);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare alocare memorie");
    }

    size_t out_off = 4; /* Reserve space for u32 count */
    uint32_t serialized = 0;

    for (size_t i = 0; i < count; i++) {
        StorageBlockMeta meta;
        StorageHealth health;
        fill_meta_from_entry(&entries[i], &meta);

        uint8_t healthy_blocks = 0;
        if (storage_verify_file(entries[i].file_id, &meta, &health) == 0) {
            healthy_blocks = health.valid_count;
        }

        size_t need = 4u + (2u + strlen(entries[i].filename)) + 8u +
                      (2u + strlen(entries[i].owner_username)) + 1u + 1u;
        if (need > PCSP_MAX_PAYLOAD - out_off) {
            break;
        }

        if (pcsp_buf_put_u32(out, &out_off, PCSP_MAX_PAYLOAD, entries[i].file_id) != 0 ||
            pcsp_buf_put_str(out, &out_off, PCSP_MAX_PAYLOAD, entries[i].filename) != 0 ||
            pcsp_buf_put_u64(out, &out_off, PCSP_MAX_PAYLOAD, entries[i].orig_size) != 0 ||
            pcsp_buf_put_str(out, &out_off, PCSP_MAX_PAYLOAD, entries[i].owner_username) != 0 ||
            pcsp_buf_put_u8(out, &out_off, PCSP_MAX_PAYLOAD, entries[i].perm) != 0 ||
            pcsp_buf_put_u8(out, &out_off, PCSP_MAX_PAYLOAD, healthy_blocks) != 0) {
            free(out);
            free(entries);
            return -1;
        }
        serialized++;
    }

    free(entries);

    size_t hdr_off = 0;
    (void)pcsp_buf_put_u32(out, &hdr_off, 4, serialized);

    int rc = pcsp_send_frame(&ctx->conn, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
    free(out);
    return rc;
}

static int handle_upload_init(ClientContext *ctx, const PcspHeader *hdr,
                              const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    char filename[DB_FILENAME_MAX];
    uint64_t file_size = 0;
    char sha256[CRYPTO_SHA256_HEX];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         filename, sizeof(filename)) != 0 ||
        pcsp_buf_get_u64(payload, &off, hdr->payload_len, &file_size) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         sha256, sizeof(sha256)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UPLOAD_INIT");
    }
    if (!validate_session(ctx, token, NULL, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!is_valid_filename(filename)) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "filename invalid (nevid, fara '/' si fara '..')");
    }
    if (file_size == 0 || file_size > PCSP_MAX_UPLOAD_SIZE) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_size invalid (interval permis: 1 byte .. 100 MB)");
    }
    if (!is_valid_sha256(sha256)) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "sha256 invalid (exact 64 caractere hexazecimale)");
    }

    /* Clean up any unfinished upload on this connection before starting a new one */
    abort_upload(ctx);

    uint32_t transfer_id = next_transfer_id();
    char tmp_path[sizeof(ctx->tmp_path)];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s/tmp/up_%lu_%" PRIu32 ".tmp",
                     ctx->server->storage_dir, ctx->client_id, transfer_id);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare creare cale temporara upload");
    }

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare deschidere fisier temporar upload");
    }

    FILE *fp = fdopen(fd, "wb");
    if (fp == NULL) {
        close(fd);
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare initializare stream temporar upload");
    }

    normalize_hex_lower(sha256);

    ctx->active_upload = 1;
    ctx->current_transfer_id = transfer_id;
    snprintf(ctx->current_filename, sizeof(ctx->current_filename), "%s", filename);
    ctx->expected_size = file_size;
    memcpy(ctx->expected_sha256, sha256, sizeof(ctx->expected_sha256));
    ctx->tmp_fp = fp;
    snprintf(ctx->tmp_path, sizeof(ctx->tmp_path), "%s", tmp_path);
    ctx->received_bytes = 0;
    ctx->next_chunk_idx = 0;

    char ack[512];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UPLOAD_INIT]: file='%s', size=%" PRIu64 ", transfer=%" PRIu32,
             ctx->current_filename, ctx->expected_size, transfer_id);

    uint8_t out[640];
    size_t out_off = 0;
    if (pcsp_buf_put_u32(out, &out_off, sizeof(out), transfer_id) != 0 ||
        pcsp_buf_put_u32(out, &out_off, sizeof(out), PCSP_CHUNK_SIZE) != 0 ||
        pcsp_buf_put_str(out, &out_off, sizeof(out), ack) != 0) {
        return -1;
    }
    return pcsp_send_frame(&ctx->conn, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
}

static int handle_upload_chunk(ClientContext *ctx, const PcspHeader *hdr,
                               const uint8_t *payload, uint8_t *chunk_buf)
{
    size_t off = 0;
    char token[65];
    uint32_t transfer_id = 0;
    uint32_t chunk_idx = 0;
    uint32_t raw_len = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &transfer_id) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &chunk_idx) != 0 ||
        pcsp_buf_get_bytes(payload, &off, hdr->payload_len,
                           chunk_buf, PCSP_CHUNK_SIZE, &raw_len) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UPLOAD_CHUNK");
    }
    if (!validate_session(ctx, token, NULL, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!ctx->active_upload || ctx->tmp_fp == NULL || transfer_id == 0 ||
        transfer_id != ctx->current_transfer_id) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "transfer_id invalid sau nu exista upload activ");
    }
    if (raw_len == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "raw_data nu poate fi vid");
    }
    if (chunk_idx != ctx->next_chunk_idx) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "chunk_idx neasteptat (ordine invalida)");
    }
    if ((uint64_t)raw_len > ctx->expected_size - ctx->received_bytes) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Datele depasesc dimensiunea declarata a fisierului");
    }

    if (fwrite(chunk_buf, 1, raw_len, ctx->tmp_fp) != raw_len) {
        abort_upload(ctx);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare scriere chunk temporar");
    }

    ctx->next_chunk_idx++;
    ctx->received_bytes += (uint64_t)raw_len;

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UPLOAD_CHUNK]: transfer=%" PRIu32 ", chunk=%" PRIu32 ", bytes=%" PRIu32,
             transfer_id, chunk_idx, raw_len);
    return send_text_response(&ctx->conn, STATUS_OK, ack);
}

static int handle_upload_finish(ClientContext *ctx, const PcspHeader *hdr,
                                const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t transfer_id = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &transfer_id) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UPLOAD_FINISH");
    }

    uint32_t user_id = 0;
    if (!validate_session(ctx, token, &user_id, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!ctx->active_upload || ctx->tmp_fp == NULL || transfer_id == 0 ||
        transfer_id != ctx->current_transfer_id) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "transfer_id invalid sau nu exista upload activ");
    }

    /* Detach transfer metadata from ctx so tmp_path is always cleaned up locally */
    char tmp_path[sizeof(ctx->tmp_path)];
    char filename[DB_FILENAME_MAX];
    char expected_sha256[CRYPTO_SHA256_HEX];
    uint64_t expected_size = ctx->expected_size;
    uint64_t received_bytes = ctx->received_bytes;

    snprintf(tmp_path, sizeof(tmp_path), "%s", ctx->tmp_path);
    snprintf(filename, sizeof(filename), "%s", ctx->current_filename);
    memcpy(expected_sha256, ctx->expected_sha256, sizeof(expected_sha256));

    int close_rc = fclose(ctx->tmp_fp);
    ctx->tmp_fp = NULL;
    ctx->tmp_path[0] = '\0';
    abort_upload(ctx);

    if (close_rc != 0) {
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare inchidere fisier temporar");
    }

    if (received_bytes != expected_size) {
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED,
                                  "Dimensiunea primita nu corespunde cu expected_size");
    }

    char actual_sha256[CRYPTO_SHA256_HEX];
    if (crypto_sha256_file(tmp_path, actual_sha256) != 0) {
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare calcul SHA-256 pe fisierul incarcat");
    }
    if (strcmp(actual_sha256, expected_sha256) != 0) {
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED,
                                  "Integritate esuata: SHA-256 nu corespunde");
    }

    size_t pt_len = (size_t)expected_size;
    uint8_t *pt_buf = malloc(pt_len);
    uint8_t *ct_buf = malloc(pt_len);
    if (pt_buf == NULL || ct_buf == NULL) {
        free(pt_buf);
        free(ct_buf);
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare alocare memorie pentru criptare");
    }

    if (read_entire_file(tmp_path, pt_buf, pt_len) != 0) {
        OPENSSL_cleanse(pt_buf, pt_len);
        free(pt_buf);
        free(ct_buf);
        unlink(tmp_path);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare citire fisier temporar");
    }

    /* Temporary staging file is no longer needed once read into memory */
    unlink(tmp_path);

    uint8_t iv[CRYPTO_AES_IV_LEN];
    uint8_t tag[CRYPTO_AES_TAG_LEN];
    int enc_rc = crypto_aes_gcm_encrypt(ctx->server->master_key,
                                        pt_buf, pt_len, iv, tag, ct_buf);
    OPENSSL_cleanse(pt_buf, pt_len);
    free(pt_buf);

    if (enc_rc != 0) {
        free(ct_buf);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare criptare AES-256-GCM");
    }

    DbFile dbf;
    memset(&dbf, 0, sizeof(dbf));
    dbf.owner_id = user_id;
    snprintf(dbf.filename, sizeof(dbf.filename), "%s", filename);
    snprintf(dbf.dir_path, sizeof(dbf.dir_path), "/");
    dbf.orig_size = expected_size;
    dbf.enc_size = expected_size;
    dbf.block_size = 0;
    memcpy(dbf.sha256, actual_sha256, sizeof(dbf.sha256));
    memcpy(dbf.enc_iv, iv, sizeof(dbf.enc_iv));
    memcpy(dbf.enc_tag, tag, sizeof(dbf.enc_tag));

    uint32_t file_id = 0;
    if (db_insert_file(&dbf, &file_id) != DB_OK) {
        free(ct_buf);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare salvare metadate in baza de date");
    }

    StorageBlockMeta meta;
    int save_rc = storage_save_file(file_id, ct_buf, pt_len, &meta);
    free(ct_buf);

    if (save_rc != 0) {
        (void)db_delete_file(file_id);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare salvare blocuri redundante pe disc");
    }

    if (db_update_file_blocks(file_id, meta.block_size,
                              meta.hash[0], meta.hash[1],
                              meta.hash[2], meta.hash[3]) != DB_OK) {
        (void)storage_delete_file(file_id);
        (void)db_delete_file(file_id);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare actualizare hash-uri blocuri in DB");
    }

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UPLOAD_FINISH]: transfer=%" PRIu32 ", file_id=%" PRIu32,
             transfer_id, file_id);

    uint8_t out[320];
    size_t out_off = 0;
    if (pcsp_buf_put_u32(out, &out_off, sizeof(out), file_id) != 0 ||
        pcsp_buf_put_str(out, &out_off, sizeof(out), ack) != 0) {
        return -1;
    }
    return pcsp_send_frame(&ctx->conn, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
}

static int handle_download_init(ClientContext *ctx, const PcspHeader *hdr,
                                const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_DOWNLOAD_INIT");
    }

    uint32_t user_id = 0;
    if (!validate_session(ctx, token, &user_id, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }

    DbFile file;
    int db_rc = db_get_file(file_id, &file);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }

    int perm = db_get_permission(user_id, file_id);
    if (perm < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare permisiuni");
    }
    if (perm < DB_PERM_R) {
        return send_text_response(&ctx->conn, ERR_FORBIDDEN,
                                  "Acces interzis la acest fisier");
    }

    if (file.enc_size != file.orig_size || file.orig_size > PCSP_MAX_UPLOAD_SIZE) {
        return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED,
                                  "Metadate fisier invalide");
    }

    StorageBlockMeta meta;
    fill_meta_from_file(&file, &meta);

    uint8_t *enc_buf = NULL;
    if (storage_load_file(file_id, &meta, (size_t)file.enc_size, &enc_buf) != 0) {
        return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED,
                                  "Integritate esuata: blocuri corupte nerecuperabile");
    }

    size_t orig_size = (size_t)file.orig_size;
    uint8_t *pt_buf = malloc(orig_size > 0 ? orig_size : 1u);
    if (pt_buf == NULL) {
        free(enc_buf);
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare alocare memorie pentru download");
    }

    int dec_rc = crypto_aes_gcm_decrypt(ctx->server->master_key,
                                        enc_buf, (size_t)file.enc_size,
                                        file.enc_iv, file.enc_tag, pt_buf);
    free(enc_buf);

    if (dec_rc != 0) {
        if (orig_size > 0) {
            OPENSSL_cleanse(pt_buf, orig_size);
        }
        free(pt_buf);
        return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED,
                                  "Integritate esuata: autentificare AES-GCM respinsa");
    }

    char actual_sha256[CRYPTO_SHA256_HEX];
    if (crypto_sha256_buf(pt_buf, orig_size, actual_sha256) != 0 ||
        strcmp(actual_sha256, file.sha256) != 0) {
        if (orig_size > 0) {
            OPENSSL_cleanse(pt_buf, orig_size);
        }
        free(pt_buf);
        return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED,
                                  "Integritate esuata: SHA-256 plaintext nu corespunde");
    }

    uint32_t total_chunks = (orig_size == 0)
        ? 1u
        : (uint32_t)((file.orig_size + (uint64_t)PCSP_CHUNK_SIZE - 1ULL) /
                     (uint64_t)PCSP_CHUNK_SIZE);

    free_download_state(ctx);
    ctx->dl_file_id = file_id;
    ctx->dl_buf = pt_buf;
    ctx->dl_size = orig_size;
    ctx->dl_total_chunks = total_chunks;

    uint8_t out[512];
    size_t out_off = 0;
    if (pcsp_buf_put_str(out, &out_off, sizeof(out), file.filename) != 0 ||
        pcsp_buf_put_u64(out, &out_off, sizeof(out), file.orig_size) != 0 ||
        pcsp_buf_put_u32(out, &out_off, sizeof(out), total_chunks) != 0 ||
        pcsp_buf_put_str(out, &out_off, sizeof(out), file.sha256) != 0) {
        return -1;
    }
    return pcsp_send_frame(&ctx->conn, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
}

static int handle_download_chunk(ClientContext *ctx, const PcspHeader *hdr,
                                 const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;
    uint32_t chunk_idx = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &chunk_idx) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_DOWNLOAD_CHUNK");
    }
    if (!validate_session(ctx, token, NULL, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }
    if (ctx->dl_buf == NULL || file_id != ctx->dl_file_id) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Nu exista download initializat pentru acest file_id");
    }
    if (chunk_idx >= ctx->dl_total_chunks) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "chunk_idx in afara intervalului");
    }

    size_t slice_off = (size_t)chunk_idx * (size_t)PCSP_CHUNK_SIZE;
    uint32_t slice_len = 0;
    if (slice_off < ctx->dl_size) {
        size_t rem = ctx->dl_size - slice_off;
        slice_len = (rem > (size_t)PCSP_CHUNK_SIZE)
            ? (uint32_t)PCSP_CHUNK_SIZE
            : (uint32_t)rem;
    }

    size_t out_cap = 8u + (size_t)slice_len;
    uint8_t *out = malloc(out_cap);
    if (out == NULL) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare alocare memorie");
    }

    size_t out_off = 0;
    if (pcsp_buf_put_u32(out, &out_off, out_cap, chunk_idx) != 0 ||
        pcsp_buf_put_bytes(out, &out_off, out_cap,
                           (slice_len > 0) ? (ctx->dl_buf + slice_off) : NULL,
                           slice_len) != 0) {
        free(out);
        return -1;
    }

    int rc = pcsp_send_frame(&ctx->conn, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
    free(out);

    if (chunk_idx + 1u == ctx->dl_total_chunks) {
        free_download_state(ctx);
    }
    return rc;
}

static int handle_delete(ClientContext *ctx, const PcspHeader *hdr,
                         const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_DELETE");
    }

    uint32_t user_id = 0;
    if (!validate_session(ctx, token, &user_id, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }

    DbFile file;
    int db_rc = db_get_file(file_id, &file);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }

    int perm = db_get_permission(user_id, file_id);
    if (perm < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare permisiuni");
    }
    if (perm < DB_PERM_RW) {
        return send_text_response(&ctx->conn, ERR_FORBIDDEN,
                                  "Permisiune insuficienta pentru stergere (necesar OWNER sau RW)");
    }

    (void)storage_delete_file(file_id);
    db_rc = db_delete_file(file_id);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare stergere fisier din baza de date");
    }

    if (ctx->dl_file_id == file_id) {
        free_download_state(ctx);
    }

    char ack[256];
    snprintf(ack, sizeof(ack), "ACK [CMD_DELETE]: file_id=%" PRIu32 " sters", file_id);
    return send_text_response(&ctx->conn, STATUS_OK, ack);
}

static int handle_share(ClientContext *ctx, const PcspHeader *hdr,
                        const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;
    char target_user[DB_USERNAME_MAX];
    uint8_t perm = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         target_user, sizeof(target_user)) != 0 ||
        pcsp_buf_get_u8(payload, &off, hdr->payload_len, &perm) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_SHARE");
    }

    uint32_t user_id = 0;
    char username[DB_USERNAME_MAX];
    if (!validate_session(ctx, token, &user_id, username)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }
    if (!is_valid_username(target_user)) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "target_user invalid (3-32 caractere alfanumerice sau _)");
    }
    if (perm != DB_PERM_R && perm != DB_PERM_RW) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "perm invalid (valori permise: 1=R, 2=RW)");
    }

    DbFile file;
    int db_rc = db_get_file(file_id, &file);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }

    int cur_perm = db_get_permission(user_id, file_id);
    if (cur_perm < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare permisiuni");
    }
    if (cur_perm != DB_PERM_OWNER) {
        return send_text_response(&ctx->conn, ERR_FORBIDDEN,
                                  "Doar proprietarul poate partaja fisierul");
    }

    if (strcmp(target_user, username) == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Nu este permisa auto-partajarea");
    }

    DbUser target;
    db_rc = db_get_user_by_name(target_user, &target);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Utilizatorul tinta nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }
    OPENSSL_cleanse(target.pass_hash, sizeof(target.pass_hash));
    OPENSSL_cleanse(target.salt, sizeof(target.salt));

    if (target.id == user_id) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Nu este permisa auto-partajarea");
    }

    db_rc = db_upsert_share(file_id, target.id, perm);
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare salvare partajare");
    }

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_SHARE]: file_id=%" PRIu32 ", target='%s', perm=%s",
             file_id, target_user, (perm == DB_PERM_R) ? "R" : "RW");
    return send_text_response(&ctx->conn, STATUS_OK, ack);
}

static int handle_unshare(ClientContext *ctx, const PcspHeader *hdr,
                          const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;
    char target_user[DB_USERNAME_MAX];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         target_user, sizeof(target_user)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UNSHARE");
    }

    uint32_t user_id = 0;
    char username[DB_USERNAME_MAX];
    if (!validate_session(ctx, token, &user_id, username)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }
    if (!is_valid_username(target_user)) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "target_user invalid (3-32 caractere alfanumerice sau _)");
    }

    DbFile file;
    int db_rc = db_get_file(file_id, &file);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }

    int cur_perm = db_get_permission(user_id, file_id);
    if (cur_perm < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare permisiuni");
    }
    if (cur_perm != DB_PERM_OWNER) {
        return send_text_response(&ctx->conn, ERR_FORBIDDEN,
                                  "Doar proprietarul poate revoca partajarea");
    }

    if (strcmp(target_user, username) == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Nu puteti revoca accesul propriului cont");
    }

    DbUser target;
    db_rc = db_get_user_by_name(target_user, &target);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Utilizatorul tinta nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }
    OPENSSL_cleanse(target.pass_hash, sizeof(target.pass_hash));
    OPENSSL_cleanse(target.salt, sizeof(target.salt));

    db_rc = db_delete_share(file_id, target.id);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Partajarea nu exista pentru acest utilizator");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare revocare partajare");
    }

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UNSHARE]: file_id=%" PRIu32 ", target='%s'",
             file_id, target_user);
    return send_text_response(&ctx->conn, STATUS_OK, ack);
}

static int handle_file_info(ClientContext *ctx, const PcspHeader *hdr,
                            const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_FILE_INFO");
    }

    uint32_t user_id = 0;
    if (!validate_session(ctx, token, &user_id, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }

    DbFile file;
    int db_rc = db_get_file(file_id, &file);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }

    int perm = db_get_permission(user_id, file_id);
    if (perm < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare permisiuni");
    }
    if (perm < DB_PERM_R) {
        return send_text_response(&ctx->conn, ERR_FORBIDDEN,
                                  "Acces interzis la acest fisier");
    }

    DbUser owner;
    const char *owner_name = "unknown";
    if (db_get_user_by_id(file.owner_id, &owner) == DB_OK) {
        owner_name = owner.username;
        OPENSSL_cleanse(owner.pass_hash, sizeof(owner.pass_hash));
        OPENSSL_cleanse(owner.salt, sizeof(owner.salt));
    }

    StorageBlockMeta meta;
    StorageHealth health;
    fill_meta_from_file(&file, &meta);
    if (storage_verify_file(file_id, &meta, &health) != 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare blocuri pe disc");
    }

    const char *n0 = (health.corrupt_mask & (1u << 0)) ? "CORRUPT" : "OK";
    const char *n1 = (health.corrupt_mask & (1u << 1)) ? "CORRUPT" : "OK";
    const char *n2 = (health.corrupt_mask & (1u << 2)) ? "CORRUPT" : "OK";
    const char *np = (health.corrupt_mask & (1u << 3)) ? "CORRUPT" : "OK";

    char info[960];
    snprintf(info, sizeof(info),
             "file_id=%" PRIu32 ", filename='%s', size=%" PRIu64 " B, "
             "owner='%s', block_size=%" PRIu32 " B, sha256=%s, "
             "redundancy=%u/4 (node_0=%s, node_1=%s, node_2=%s, node_parity=%s)",
             file.id, file.filename, file.orig_size, owner_name,
             file.block_size, file.sha256, (unsigned)health.valid_count,
             n0, n1, n2, np);
    return send_text_response(&ctx->conn, STATUS_OK, info);
}

static int handle_recover(ClientContext *ctx, const PcspHeader *hdr,
                          const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_RECOVER");
    }

    uint32_t user_id = 0;
    if (!validate_session(ctx, token, &user_id, NULL)) {
        return send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(&ctx->conn, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }

    DbFile file;
    int db_rc = db_get_file(file_id, &file);
    if (db_rc == DB_ERR_NOT_FOUND) {
        return send_text_response(&ctx->conn, ERR_NOT_FOUND,
                                  "Fisierul nu exista");
    }
    if (db_rc != DB_OK) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare baza de date");
    }

    int perm = db_get_permission(user_id, file_id);
    if (perm < 0) {
        return send_text_response(&ctx->conn, ERR_INTERNAL,
                                  "Eroare verificare permisiuni");
    }
    if (perm < DB_PERM_R) {
        return send_text_response(&ctx->conn, ERR_FORBIDDEN,
                                  "Acces interzis la acest fisier");
    }

    StorageBlockMeta meta;
    StorageHealth health;
    fill_meta_from_file(&file, &meta);
    memset(&health, 0, sizeof(health));
    health.recovered_node = -1;

    int rc = storage_recover_file(file_id, &meta, &health);
    char msg[256];
    if (rc == 0) {
        snprintf(msg, sizeof(msg),
                 "ACK [CMD_RECOVER]: file_id=%" PRIu32 " este deja intact (4/4 OK)",
                 file_id);
        return send_text_response(&ctx->conn, STATUS_OK, msg);
    }
    if (rc == 1) {
        const char *node = storage_node_name(health.recovered_node);
        snprintf(msg, sizeof(msg),
                 "ACK [CMD_RECOVER]: file_id=%" PRIu32 " recuperat — nodul '%s' a fost reconstruit (4/4 OK)",
                 file_id, (node != NULL) ? node : "unknown");
        return send_text_response(&ctx->conn, STATUS_OK, msg);
    }

    snprintf(msg, sizeof(msg),
             "Recuperare esuata pentru file_id=%" PRIu32 ": doar %u/4 blocuri valide (minim 3 necesare)",
             file_id, (unsigned)health.valid_count);
    return send_text_response(&ctx->conn, ERR_INTEGRITY_FAILED, msg);
}

void *client_thread_fn(void *arg)
{
    ClientContext *ctx = (ClientContext *)arg;
    if (ctx == NULL || ctx->server == NULL || ctx->server->ssl_ctx == NULL) {
        if (ctx != NULL) {
            if (ctx->conn.fd >= 0) {
                close(ctx->conn.fd);
            }
            free(ctx);
        }
        return NULL;
    }

    uint8_t *payload_buf = NULL;
    uint8_t *chunk_buf = NULL;

    SSL *ssl = SSL_new(ctx->server->ssl_ctx);
    if (ssl == NULL) {
        server_log("[client #%lu %s:%u] SSL_new() esuat",
                   ctx->client_id, ctx->ip, (unsigned)ctx->port);
        goto cleanup;
    }
    if (SSL_set_fd(ssl, ctx->conn.fd) != 1) {
        server_log("[client #%lu %s:%u] SSL_set_fd() esuat",
                   ctx->client_id, ctx->ip, (unsigned)ctx->port);
        SSL_free(ssl);
        goto cleanup;
    }

    ctx->conn.ssl = ssl;

    if (SSL_accept(ssl) <= 0) {
        unsigned long ssl_err = ERR_get_error();
        char err_buf[256];
        ERR_error_string_n(ssl_err, err_buf, sizeof(err_buf));
        server_log("[client #%lu %s:%u] TLS handshake esuat: %s",
                   ctx->client_id, ctx->ip, (unsigned)ctx->port, err_buf);
        goto cleanup;
    }

    server_log("[client #%lu %s:%u] Conectat (TLS: %s)",
               ctx->client_id, ctx->ip, (unsigned)ctx->port,
               SSL_get_version(ssl));

    payload_buf = malloc(PCSP_MAX_PAYLOAD);
    chunk_buf = malloc(PCSP_CHUNK_SIZE);
    if (payload_buf == NULL || chunk_buf == NULL) {
        server_log("[client #%lu %s:%u] Eroare alocare memorie",
                   ctx->client_id, ctx->ip, (unsigned)ctx->port);
        goto cleanup;
    }

    for (;;) {
        PcspHeader hdr;
        memset(&hdr, 0, sizeof(hdr));

        if (pcsp_recv_frame(&ctx->conn, &hdr, payload_buf, PCSP_MAX_PAYLOAD) != 0) {
            if (hdr.payload_len > PCSP_MAX_PAYLOAD) {
                (void)send_text_response(&ctx->conn, ERR_PAYLOAD_TOO_LARGE,
                                         "Payload depaseste limita maxima de 65536 bytes");
            }
            break;
        }

        server_log("[client #%lu %s:%u] Primit %s (0x%02X) v=0x%02X len=%" PRIu32,
                   ctx->client_id, ctx->ip, (unsigned)ctx->port,
                   pcsp_opcode_name(hdr.opcode), hdr.opcode,
                   hdr.version, hdr.payload_len);

        if (hdr.version != PCSP_VERSION) {
            if (send_text_response(&ctx->conn, ERR_INVALID_VERSION,
                                   "Versiune protocol invalida (asteptat 0x01)") != 0) {
                break;
            }
            continue;
        }

        if (!ctx->authenticated &&
            hdr.opcode != CMD_PING &&
            hdr.opcode != CMD_REGISTER &&
            hdr.opcode != CMD_LOGIN) {
            if (send_text_response(&ctx->conn, ERR_UNAUTHORIZED,
                                   "Autentificare necesara") != 0) {
                break;
            }
            continue;
        }

        int send_rc = 0;
        int should_disconnect = 0;

        switch (hdr.opcode) {
        case CMD_PING:
            send_rc = handle_ping(ctx, &hdr);
            break;
        case CMD_REGISTER:
            send_rc = handle_register(ctx, &hdr, payload_buf);
            break;
        case CMD_LOGIN:
            send_rc = handle_login(ctx, &hdr, payload_buf);
            break;
        case CMD_LOGOUT:
            send_rc = handle_logout(ctx, &hdr, payload_buf, &should_disconnect);
            break;
        case CMD_LIST:
            send_rc = handle_list(ctx, &hdr, payload_buf);
            break;
        case CMD_UPLOAD_INIT:
            send_rc = handle_upload_init(ctx, &hdr, payload_buf);
            break;
        case CMD_UPLOAD_CHUNK:
            send_rc = handle_upload_chunk(ctx, &hdr, payload_buf, chunk_buf);
            break;
        case CMD_UPLOAD_FINISH:
            send_rc = handle_upload_finish(ctx, &hdr, payload_buf);
            break;
        case CMD_DOWNLOAD_INIT:
            send_rc = handle_download_init(ctx, &hdr, payload_buf);
            break;
        case CMD_DOWNLOAD_CHUNK:
            send_rc = handle_download_chunk(ctx, &hdr, payload_buf);
            break;
        case CMD_DELETE:
            send_rc = handle_delete(ctx, &hdr, payload_buf);
            break;
        case CMD_SHARE:
            send_rc = handle_share(ctx, &hdr, payload_buf);
            break;
        case CMD_UNSHARE:
            send_rc = handle_unshare(ctx, &hdr, payload_buf);
            break;
        case CMD_FILE_INFO:
            send_rc = handle_file_info(ctx, &hdr, payload_buf);
            break;
        case CMD_RECOVER:
            send_rc = handle_recover(ctx, &hdr, payload_buf);
            break;
        default:
            send_rc = send_text_response(&ctx->conn, ERR_UNKNOWN_OPCODE,
                                         "Opcode necunoscut");
            break;
        }

        if (send_rc != 0 || should_disconnect) {
            break;
        }
    }

cleanup:
    abort_upload(ctx);
    free_download_state(ctx);
    if (ctx->authenticated && ctx->session_token[0] != '\0') {
        (void)session_remove(ctx->session_token);
    }
    OPENSSL_cleanse(ctx->session_token, sizeof(ctx->session_token));
    free(chunk_buf);
    free(payload_buf);
    server_log("[client #%lu %s:%u] Deconectat",
               ctx->client_id, ctx->ip, (unsigned)ctx->port);
    if (ctx->conn.ssl != NULL) {
        (void)SSL_shutdown(ctx->conn.ssl);
        SSL_free(ctx->conn.ssl);
        ctx->conn.ssl = NULL;
    }
    if (ctx->conn.fd >= 0) {
        close(ctx->conn.fd);
        ctx->conn.fd = -1;
    }
    free(ctx);
    return NULL;
}
