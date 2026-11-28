#include "server/client_handler.h"
#include "common/protocol.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PCSP_MAX_UPLOAD_SIZE (100ULL * 1024ULL * 1024ULL)

static pthread_mutex_t g_id_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_next_transfer_id = 1000;
static uint32_t g_next_file_id = 1;
static uint64_t g_token_seq = 0;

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

static uint32_t next_file_id(void)
{
    pthread_mutex_lock(&g_id_mutex);
    uint32_t id = g_next_file_id++;
    if (g_next_file_id == 0) {
        g_next_file_id = 1;
    }
    pthread_mutex_unlock(&g_id_mutex);
    return id;
}

static void generate_session_token(char out[65], unsigned long client_id)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[16];
    int filled = 0;

    int urand = open("/dev/urandom", O_RDONLY);
    if (urand >= 0) {
        size_t got = 0;
        while (got < sizeof(raw)) {
            ssize_t n = read(urand, raw + got, sizeof(raw) - got);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            got += (size_t)n;
        }
        if (got == sizeof(raw)) {
            filled = 1;
        }
        close(urand);
    }

    if (!filled) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        pthread_mutex_lock(&g_id_mutex);
        uint64_t seq = ++g_token_seq;
        pthread_mutex_unlock(&g_id_mutex);

        uint64_t s1 = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)client_id;
        uint64_t s2 = seq * 6364136223846793005ULL + 1442695040888963407ULL;
        memcpy(raw, &s1, 8);
        memcpy(raw + 8, &s2, 8);
    }

    for (size_t i = 0; i < sizeof(raw); i++) {
        out[i * 2]     = hex[(raw[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[raw[i] & 0x0F];
    }
    out[PCSP_TOKEN_LEN] = '\0';
}

static int send_text_response(int fd, uint16_t status, const char *msg)
{
    uint8_t out[1024];
    size_t off = 0;
    if (pcsp_buf_put_str(out, &off, sizeof(out), msg) != 0) {
        return -1;
    }
    return pcsp_send_frame(fd, RESP_GENERIC, status, out, (uint32_t)off);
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

static int check_token(const ClientContext *ctx, const char *token)
{
    return ctx->authenticated &&
           token[0] != '\0' &&
           strcmp(token, ctx->session_token) == 0;
}

static void reset_upload_state(ClientContext *ctx)
{
    ctx->active_upload = 0;
    ctx->current_transfer_id = 0;
    ctx->current_filename[0] = '\0';
    ctx->expected_size = 0;
}

static int handle_ping(ClientContext *ctx, const PcspHeader *hdr)
{
    if (hdr->payload_len != 0) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "CMD_PING nu accepta payload");
    }
    return send_text_response(ctx->fd, STATUS_OK, "PONG");
}

static int handle_register(ClientContext *ctx, const PcspHeader *hdr,
                           const uint8_t *payload)
{
    size_t off = 0;
    char username[64];
    char password[128];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         username, sizeof(username)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         password, sizeof(password)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_REGISTER");
    }

    if (!is_valid_username(username)) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "username invalid (3-32 caractere alfanumerice sau _)");
    }
    if (strlen(password) < 8) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "password invalid (minim 8 caractere)");
    }

    /* TODO(phase-2): hash password and persist user in SQLite */
    char ack[256];
    snprintf(ack, sizeof(ack), "ACK [CMD_REGISTER]: user='%s' validat", username);
    return send_text_response(ctx->fd, STATUS_OK, ack);
}

static int handle_login(ClientContext *ctx, const PcspHeader *hdr,
                        const uint8_t *payload)
{
    size_t off = 0;
    char username[64];
    char password[128];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         username, sizeof(username)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         password, sizeof(password)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_LOGIN");
    }

    if (username[0] == '\0') {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "username nu poate fi vid");
    }
    if (password[0] == '\0') {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "password nu poate fi vid");
    }

    /* TODO(phase-2): verify credentials against SQLite user store */
    generate_session_token(ctx->session_token, ctx->client_id);
    ctx->authenticated = 1;
    snprintf(ctx->username, sizeof(ctx->username), "%s", username);
    reset_upload_state(ctx);

    char ack[256];
    snprintf(ack, sizeof(ack), "ACK [CMD_LOGIN]: user='%s' autentificat", ctx->username);

    uint8_t out[512];
    size_t out_off = 0;
    if (pcsp_buf_put_str(out, &out_off, sizeof(out), ctx->session_token) != 0 ||
        pcsp_buf_put_str(out, &out_off, sizeof(out), ack) != 0) {
        return -1;
    }
    return pcsp_send_frame(ctx->fd, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
}

static int handle_logout(ClientContext *ctx, const PcspHeader *hdr,
                         const uint8_t *payload, int *should_disconnect)
{
    size_t off = 0;
    char token[65];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_LOGOUT");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }

    ctx->authenticated = 0;
    memset(ctx->username, 0, sizeof(ctx->username));
    memset(ctx->session_token, 0, sizeof(ctx->session_token));
    reset_upload_state(ctx);

    *should_disconnect = 1;
    return send_text_response(ctx->fd, STATUS_OK,
                              "ACK [CMD_LOGOUT]: sesiune inchisa");
}

static int handle_list(ClientContext *ctx, const PcspHeader *hdr,
                       const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    char dir_path[256];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         dir_path, sizeof(dir_path)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_LIST");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!is_valid_dir_path(dir_path)) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "dir_path invalid (trebuie sa inceapa cu '/' si fara '..')");
    }

    /* TODO(phase-2): query SQLite metadata for files in dir_path */
    char ack[512];
    snprintf(ack, sizeof(ack), "ACK [CMD_LIST]: dir='%s'", dir_path);
    return send_text_response(ctx->fd, STATUS_OK, ack);
}

static int handle_upload_init(ClientContext *ctx, const PcspHeader *hdr,
                              const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    char filename[256];
    uint64_t file_size = 0;
    char sha256[65];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         filename, sizeof(filename)) != 0 ||
        pcsp_buf_get_u64(payload, &off, hdr->payload_len, &file_size) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         sha256, sizeof(sha256)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UPLOAD_INIT");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!is_valid_filename(filename)) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "filename invalid (nevid, fara '/' si fara '..')");
    }
    if (file_size == 0 || file_size > PCSP_MAX_UPLOAD_SIZE) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "file_size invalid (interval permis: 1 byte .. 100 MB)");
    }
    if (!is_valid_sha256(sha256)) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "sha256 invalid (exact 64 caractere hexazecimale)");
    }

    /* TODO(phase-2): initialize encrypted chunk staging and parity state */
    uint32_t transfer_id = next_transfer_id();
    ctx->active_upload = 1;
    ctx->current_transfer_id = transfer_id;
    snprintf(ctx->current_filename, sizeof(ctx->current_filename), "%s", filename);
    ctx->expected_size = file_size;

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
    return pcsp_send_frame(ctx->fd, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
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
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UPLOAD_CHUNK");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!ctx->active_upload || transfer_id == 0 ||
        transfer_id != ctx->current_transfer_id) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "transfer_id invalid sau nu exista upload activ");
    }
    if (raw_len == 0) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "raw_data nu poate fi vid");
    }

    /* TODO(phase-2): encrypt chunk and write to storage + XOR parity */
    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UPLOAD_CHUNK]: transfer=%" PRIu32 ", chunk=%" PRIu32 ", bytes=%" PRIu32,
             transfer_id, chunk_idx, raw_len);
    return send_text_response(ctx->fd, STATUS_OK, ack);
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
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UPLOAD_FINISH");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (!ctx->active_upload || transfer_id == 0 ||
        transfer_id != ctx->current_transfer_id) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "transfer_id invalid sau nu exista upload activ");
    }

    /* TODO(phase-2): verify SHA-256 integrity and commit file metadata in SQLite */
    reset_upload_state(ctx);
    uint32_t mock_file_id = next_file_id();

    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UPLOAD_FINISH]: transfer=%" PRIu32 ", file_id=%" PRIu32,
             transfer_id, mock_file_id);

    uint8_t out[320];
    size_t out_off = 0;
    if (pcsp_buf_put_u32(out, &out_off, sizeof(out), mock_file_id) != 0 ||
        pcsp_buf_put_str(out, &out_off, sizeof(out), ack) != 0) {
        return -1;
    }
    return pcsp_send_frame(ctx->fd, RESP_GENERIC, STATUS_OK, out, (uint32_t)out_off);
}

static int handle_file_id_cmd(ClientContext *ctx, const PcspHeader *hdr,
                              const uint8_t *payload, const char *cmd_name)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        off != hdr->payload_len) {
        char err[128];
        snprintf(err, sizeof(err), "Payload invalid pentru %s", cmd_name);
        return send_text_response(ctx->fd, ERR_BAD_PARAMS, err);
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }

    /* TODO(phase-2): execute storage/database operation for file_id */
    char ack[256];
    snprintf(ack, sizeof(ack), "ACK [%s]: file_id=%" PRIu32, cmd_name, file_id);
    return send_text_response(ctx->fd, STATUS_OK, ack);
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
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_DOWNLOAD_CHUNK");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }

    /* TODO(phase-2): read and decrypt chunk_idx from disk */
    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_DOWNLOAD_CHUNK]: file_id=%" PRIu32 ", chunk=%" PRIu32,
             file_id, chunk_idx);
    return send_text_response(ctx->fd, STATUS_OK, ack);
}

static int handle_share(ClientContext *ctx, const PcspHeader *hdr,
                        const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;
    char target_user[64];
    uint8_t perm = 0;

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         target_user, sizeof(target_user)) != 0 ||
        pcsp_buf_get_u8(payload, &off, hdr->payload_len, &perm) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_SHARE");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }
    if (!is_valid_username(target_user)) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "target_user invalid (3-32 caractere alfanumerice sau _)");
    }
    if (perm != 1 && perm != 2) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "perm invalid (valori permise: 1=R, 2=RW)");
    }

    /* TODO(phase-2): insert/update share ACL in SQLite */
    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_SHARE]: file_id=%" PRIu32 ", target='%s', perm=%s",
             file_id, target_user, (perm == 1) ? "R" : "RW");
    return send_text_response(ctx->fd, STATUS_OK, ack);
}

static int handle_unshare(ClientContext *ctx, const PcspHeader *hdr,
                          const uint8_t *payload)
{
    size_t off = 0;
    char token[65];
    uint32_t file_id = 0;
    char target_user[64];

    if (pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         token, sizeof(token)) != 0 ||
        pcsp_buf_get_u32(payload, &off, hdr->payload_len, &file_id) != 0 ||
        pcsp_buf_get_str(payload, &off, hdr->payload_len,
                         target_user, sizeof(target_user)) != 0 ||
        off != hdr->payload_len) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "Payload invalid pentru CMD_UNSHARE");
    }
    if (!check_token(ctx, token)) {
        return send_text_response(ctx->fd, ERR_UNAUTHORIZED,
                                  "Token de sesiune invalid");
    }
    if (file_id == 0) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "file_id trebuie sa fie mai mare decat 0");
    }
    if (!is_valid_username(target_user)) {
        return send_text_response(ctx->fd, ERR_BAD_PARAMS,
                                  "target_user invalid (3-32 caractere alfanumerice sau _)");
    }

    /* TODO(phase-2): remove share ACL from SQLite */
    char ack[256];
    snprintf(ack, sizeof(ack),
             "ACK [CMD_UNSHARE]: file_id=%" PRIu32 ", target='%s'",
             file_id, target_user);
    return send_text_response(ctx->fd, STATUS_OK, ack);
}

void *client_thread_fn(void *arg)
{
    ClientContext *ctx = (ClientContext *)arg;
    if (ctx == NULL) {
        return NULL;
    }

    server_log("[client #%lu %s:%u] Conectat",
               ctx->client_id, ctx->ip, (unsigned)ctx->port);

    uint8_t *payload_buf = malloc(PCSP_MAX_PAYLOAD);
    uint8_t *chunk_buf = malloc(PCSP_CHUNK_SIZE);
    if (payload_buf == NULL || chunk_buf == NULL) {
        server_log("[client #%lu %s:%u] Eroare alocare memorie",
                   ctx->client_id, ctx->ip, (unsigned)ctx->port);
        goto cleanup;
    }

    for (;;) {
        PcspHeader hdr;
        memset(&hdr, 0, sizeof(hdr));

        if (pcsp_recv_frame(ctx->fd, &hdr, payload_buf, PCSP_MAX_PAYLOAD) != 0) {
            if (hdr.payload_len > PCSP_MAX_PAYLOAD) {
                (void)send_text_response(ctx->fd, ERR_PAYLOAD_TOO_LARGE,
                                         "Payload depaseste limita maxima de 65536 bytes");
            }
            break;
        }

        server_log("[client #%lu %s:%u] Primit %s (0x%02X) v=0x%02X len=%" PRIu32,
                   ctx->client_id, ctx->ip, (unsigned)ctx->port,
                   pcsp_opcode_name(hdr.opcode), hdr.opcode,
                   hdr.version, hdr.payload_len);

        if (hdr.version != PCSP_VERSION) {
            if (send_text_response(ctx->fd, ERR_INVALID_VERSION,
                                   "Versiune protocol invalida (asteptat 0x01)") != 0) {
                break;
            }
            continue;
        }

        if (!ctx->authenticated &&
            hdr.opcode != CMD_PING &&
            hdr.opcode != CMD_REGISTER &&
            hdr.opcode != CMD_LOGIN) {
            if (send_text_response(ctx->fd, ERR_UNAUTHORIZED,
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
            send_rc = handle_file_id_cmd(ctx, &hdr, payload_buf, "CMD_DOWNLOAD_INIT");
            break;
        case CMD_DOWNLOAD_CHUNK:
            send_rc = handle_download_chunk(ctx, &hdr, payload_buf);
            break;
        case CMD_DELETE:
            send_rc = handle_file_id_cmd(ctx, &hdr, payload_buf, "CMD_DELETE");
            break;
        case CMD_SHARE:
            send_rc = handle_share(ctx, &hdr, payload_buf);
            break;
        case CMD_UNSHARE:
            send_rc = handle_unshare(ctx, &hdr, payload_buf);
            break;
        case CMD_FILE_INFO:
            send_rc = handle_file_id_cmd(ctx, &hdr, payload_buf, "CMD_FILE_INFO");
            break;
        case CMD_RECOVER:
            send_rc = handle_file_id_cmd(ctx, &hdr, payload_buf, "CMD_RECOVER");
            break;
        default:
            send_rc = send_text_response(ctx->fd, ERR_UNKNOWN_OPCODE,
                                         "Opcode necunoscut");
            break;
        }

        if (send_rc != 0 || should_disconnect) {
            break;
        }
    }

cleanup:
    free(chunk_buf);
    free(payload_buf);
    server_log("[client #%lu %s:%u] Deconectat",
               ctx->client_id, ctx->ip, (unsigned)ctx->port);
    close(ctx->fd);
    free(ctx);
    return NULL;
}
