#include "common/protocol.h"

#include <arpa/inet.h>
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void test_names(void)
{
    assert(strcmp(pcsp_opcode_name(CMD_REGISTER), "CMD_REGISTER") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_LOGIN), "CMD_LOGIN") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_LOGOUT), "CMD_LOGOUT") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_LIST), "CMD_LIST") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_UPLOAD_INIT), "CMD_UPLOAD_INIT") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_UPLOAD_CHUNK), "CMD_UPLOAD_CHUNK") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_UPLOAD_FINISH), "CMD_UPLOAD_FINISH") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_DOWNLOAD_INIT), "CMD_DOWNLOAD_INIT") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_DOWNLOAD_CHUNK), "CMD_DOWNLOAD_CHUNK") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_DELETE), "CMD_DELETE") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_SHARE), "CMD_SHARE") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_UNSHARE), "CMD_UNSHARE") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_FILE_INFO), "CMD_FILE_INFO") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_RECOVER), "CMD_RECOVER") == 0);
    assert(strcmp(pcsp_opcode_name(CMD_PING), "CMD_PING") == 0);
    assert(strcmp(pcsp_opcode_name(RESP_GENERIC), "RESP_GENERIC") == 0);
    assert(strcmp(pcsp_opcode_name(0x7F), "UNKNOWN_OPCODE") == 0);

    assert(strcmp(pcsp_status_name(STATUS_OK), "STATUS_OK") == 0);
    assert(strcmp(pcsp_status_name(ERR_INVALID_VERSION), "ERR_INVALID_VERSION") == 0);
    assert(strcmp(pcsp_status_name(ERR_UNKNOWN_OPCODE), "ERR_UNKNOWN_OPCODE") == 0);
    assert(strcmp(pcsp_status_name(ERR_BAD_PARAMS), "ERR_BAD_PARAMS") == 0);
    assert(strcmp(pcsp_status_name(ERR_PAYLOAD_TOO_LARGE), "ERR_PAYLOAD_TOO_LARGE") == 0);
    assert(strcmp(pcsp_status_name(ERR_UNAUTHORIZED), "ERR_UNAUTHORIZED") == 0);
    assert(strcmp(pcsp_status_name(ERR_FORBIDDEN), "ERR_FORBIDDEN") == 0);
    assert(strcmp(pcsp_status_name(ERR_AUTH_FAILED), "ERR_AUTH_FAILED") == 0);
    assert(strcmp(pcsp_status_name(ERR_NOT_FOUND), "ERR_NOT_FOUND") == 0);
    assert(strcmp(pcsp_status_name(ERR_INTEGRITY_FAILED), "ERR_INTEGRITY_FAILED") == 0);
    assert(strcmp(pcsp_status_name(ERR_INTERNAL), "ERR_INTERNAL") == 0);
    assert(strcmp(pcsp_status_name(0x9999), "UNKNOWN_STATUS") == 0);
}

static void test_serialization_roundtrip(void)
{
    uint8_t buf[256];
    size_t put_off = 0;

    const uint8_t raw_in[] = {0x00, 0x01, 0x7F, 0x80, 0xFF, 0x42};
    const char *utf8_str = "fi\xc8\x99ier_test_\xf0\x9f\x93\x81.bin";

    assert(pcsp_buf_put_u8(buf, &put_off, sizeof(buf), 0xA5) == 0);
    assert(put_off == 1);

    assert(pcsp_buf_put_u32(buf, &put_off, sizeof(buf), 0x12345678u) == 0);
    assert(put_off == 5);
    assert(buf[1] == 0x12 && buf[2] == 0x34 && buf[3] == 0x56 && buf[4] == 0x78);

    assert(pcsp_buf_put_u64(buf, &put_off, sizeof(buf), 0x0102030405060708ULL) == 0);
    assert(put_off == 13);
    for (uint8_t i = 0; i < 8; i++) {
        assert(buf[5 + i] == (uint8_t)(i + 1));
    }

    assert(pcsp_buf_put_str(buf, &put_off, sizeof(buf), "") == 0);
    assert(pcsp_buf_put_str(buf, &put_off, sizeof(buf), utf8_str) == 0);
    assert(pcsp_buf_put_bytes(buf, &put_off, sizeof(buf), NULL, 0) == 0);
    assert(pcsp_buf_put_bytes(buf, &put_off, sizeof(buf), raw_in, sizeof(raw_in)) == 0);

    size_t get_off = 0;
    uint8_t u8_out = 0;
    uint32_t u32_out = 0;
    uint64_t u64_out = 0;
    char str_empty[8];
    char str_out[64];
    uint8_t bytes_empty[4];
    uint32_t bytes_empty_len = 999;
    uint8_t bytes_out[16];
    uint32_t bytes_out_len = 0;

    assert(pcsp_buf_get_u8(buf, &get_off, put_off, &u8_out) == 0);
    assert(u8_out == 0xA5);

    assert(pcsp_buf_get_u32(buf, &get_off, put_off, &u32_out) == 0);
    assert(u32_out == 0x12345678u);

    assert(pcsp_buf_get_u64(buf, &get_off, put_off, &u64_out) == 0);
    assert(u64_out == 0x0102030405060708ULL);

    assert(pcsp_buf_get_str(buf, &get_off, put_off, str_empty, sizeof(str_empty)) == 0);
    assert(strcmp(str_empty, "") == 0);

    assert(pcsp_buf_get_str(buf, &get_off, put_off, str_out, sizeof(str_out)) == 0);
    assert(strcmp(str_out, utf8_str) == 0);

    assert(pcsp_buf_get_bytes(buf, &get_off, put_off, bytes_empty, sizeof(bytes_empty), &bytes_empty_len) == 0);
    assert(bytes_empty_len == 0);

    assert(pcsp_buf_get_bytes(buf, &get_off, put_off, bytes_out, sizeof(bytes_out), &bytes_out_len) == 0);
    assert(bytes_out_len == sizeof(raw_in));
    assert(memcmp(bytes_out, raw_in, sizeof(raw_in)) == 0);
    assert(get_off == put_off);
}

static void test_serialization_bounds(void)
{
    uint8_t buf[16];
    size_t off = 0;

    /* Put overflow checks leave offset unchanged */
    off = 16;
    assert(pcsp_buf_put_u8(buf, &off, sizeof(buf), 1) == -1);
    assert(off == 16);

    off = 13;
    assert(pcsp_buf_put_u32(buf, &off, sizeof(buf), 1) == -1);
    assert(off == 13);

    off = 9;
    assert(pcsp_buf_put_u64(buf, &off, sizeof(buf), 1) == -1);
    assert(off == 9);

    off = 12;
    assert(pcsp_buf_put_str(buf, &off, sizeof(buf), "abc") == -1); /* needs 2+3=5 */
    assert(off == 12);

    off = 10;
    const uint8_t data[4] = {1, 2, 3, 4};
    assert(pcsp_buf_put_bytes(buf, &off, sizeof(buf), data, 4) == -1); /* needs 4+4=8 */
    assert(off == 10);

    /* NULL argument checks */
    off = 0;
    assert(pcsp_buf_put_u8(NULL, &off, 16, 1) == -1);
    assert(pcsp_buf_put_u8(buf, NULL, 16, 1) == -1);
    assert(pcsp_buf_put_str(buf, &off, 16, NULL) == -1);
    assert(pcsp_buf_put_bytes(buf, &off, 16, NULL, 1) == -1);
    assert(off == 0);

    /* Get truncation / overflow checks */
    uint8_t val8 = 0;
    uint32_t val32 = 0;
    uint64_t val64 = 0;
    char s[4];
    uint8_t bout[4];
    uint32_t blen = 0;

    off = 0;
    assert(pcsp_buf_get_u8(buf, &off, 0, &val8) == -1);
    assert(pcsp_buf_get_u32(buf, &off, 3, &val32) == -1);
    assert(pcsp_buf_get_u64(buf, &off, 7, &val64) == -1);
    assert(off == 0);

    /* String length exceeds input buffer */
    buf[0] = 0x00;
    buf[1] = 0x05;
    memcpy(buf + 2, "abc", 3);
    off = 0;
    assert(pcsp_buf_get_str(buf, &off, 5, s, sizeof(s)) == -1);
    assert(off == 0);

    /* String length exceeds out_cap (needs 5+1=6, out_cap=4) */
    memcpy(buf + 2, "abcde", 5);
    off = 0;
    assert(pcsp_buf_get_str(buf, &off, 7, s, sizeof(s)) == -1);
    assert(off == 0);

    /* Embedded NUL inside string */
    buf[0] = 0x00;
    buf[1] = 0x03;
    buf[2] = 'a';
    buf[3] = '\0';
    buf[4] = 'b';
    off = 0;
    char s_big[8];
    assert(pcsp_buf_get_str(buf, &off, 5, s_big, sizeof(s_big)) == -1);
    assert(off == 0);

    /* Bytes length exceeds input buffer or out_cap */
    uint32_t net_len = htonl(6);
    memcpy(buf, &net_len, 4);
    memset(buf + 4, 0xAA, 6);
    off = 0;
    assert(pcsp_buf_get_bytes(buf, &off, 8, bout, sizeof(bout), &blen) == -1);
    assert(off == 0);
    assert(pcsp_buf_get_bytes(buf, &off, 10, bout, sizeof(bout), &blen) == -1);
    assert(off == 0);
}

typedef struct {
    PcspConn conn;
    uint8_t opcode;
    uint16_t status;
    const uint8_t *payload;
    uint32_t payload_len;
    int rc;
} SendThreadArgs;

static void *send_frame_thread(void *arg)
{
    SendThreadArgs *a = (SendThreadArgs *)arg;
    a->rc = pcsp_send_frame(&a->conn, a->opcode, a->status, a->payload, a->payload_len);
    return NULL;
}

typedef struct {
    int fd;
    const uint8_t *raw;
    size_t len;
    size_t step;
    int rc;
} FragThreadArgs;

static void *send_fragmented_thread(void *arg)
{
    FragThreadArgs *a = (FragThreadArgs *)arg;
    size_t off = 0;
    a->rc = 0;
    while (off < a->len) {
        size_t chunk = a->len - off;
        if (chunk > a->step) {
            chunk = a->step;
        }
        if (pcsp_write_exact(a->fd, a->raw + off, chunk) != 0) {
            a->rc = -1;
            break;
        }
        off += chunk;
        struct timespec ts = {0, 200000}; /* 0.2 ms */
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static void test_framing_socketpair(void)
{
    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

    PcspConn c0 = { .fd = fds[0], .ssl = NULL };
    PcspConn c1 = { .fd = fds[1], .ssl = NULL };

    /* 1. Empty payload (CMD_PING) */
    assert(pcsp_send_frame(&c0, CMD_PING, STATUS_OK, NULL, 0) == 0);
    PcspHeader hdr;
    uint8_t recv_buf[256];
    assert(pcsp_recv_frame(&c1, &hdr, recv_buf, sizeof(recv_buf)) == 0);
    assert(hdr.version == PCSP_VERSION);
    assert(hdr.opcode == CMD_PING);
    assert(hdr.status == STATUS_OK);
    assert(hdr.payload_len == 0);

    /* 2. Structured payload round-trip */
    uint8_t send_buf[128];
    size_t off = 0;
    assert(pcsp_buf_put_str(send_buf, &off, sizeof(send_buf), "alice") == 0);
    assert(pcsp_buf_put_u32(send_buf, &off, sizeof(send_buf), 42u) == 0);
    assert(pcsp_buf_put_u64(send_buf, &off, sizeof(send_buf), 1048576ULL) == 0);

    assert(pcsp_send_frame(&c0, CMD_UPLOAD_INIT, STATUS_OK,
                           send_buf, (uint32_t)off) == 0);
    assert(pcsp_recv_frame(&c1, &hdr, recv_buf, sizeof(recv_buf)) == 0);
    assert(hdr.version == PCSP_VERSION);
    assert(hdr.opcode == CMD_UPLOAD_INIT);
    assert(hdr.status == STATUS_OK);
    assert(hdr.payload_len == (uint32_t)off);

    size_t roff = 0;
    char user[32];
    uint32_t tid = 0;
    uint64_t fsize = 0;
    assert(pcsp_buf_get_str(recv_buf, &roff, hdr.payload_len, user, sizeof(user)) == 0);
    assert(pcsp_buf_get_u32(recv_buf, &roff, hdr.payload_len, &tid) == 0);
    assert(pcsp_buf_get_u64(recv_buf, &roff, hdr.payload_len, &fsize) == 0);
    assert(roff == hdr.payload_len);
    assert(strcmp(user, "alice") == 0);
    assert(tid == 42u);
    assert(fsize == 1048576ULL);

    /* 3. Large payload (PCSP_MAX_PAYLOAD = 65536) via writer pthread */
    uint8_t *big_in = malloc(PCSP_MAX_PAYLOAD);
    uint8_t *big_out = malloc(PCSP_MAX_PAYLOAD);
    assert(big_in != NULL && big_out != NULL);
    for (size_t i = 0; i < PCSP_MAX_PAYLOAD; i++) {
        big_in[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
    }

    SendThreadArgs sargs = {
        .conn = c0,
        .opcode = CMD_UPLOAD_CHUNK,
        .status = STATUS_OK,
        .payload = big_in,
        .payload_len = PCSP_MAX_PAYLOAD,
        .rc = -1
    };
    pthread_t th;
    assert(pthread_create(&th, NULL, send_frame_thread, &sargs) == 0);
    assert(pcsp_recv_frame(&c1, &hdr, big_out, PCSP_MAX_PAYLOAD) == 0);
    assert(pthread_join(th, NULL) == 0);
    assert(sargs.rc == 0);
    assert(hdr.opcode == CMD_UPLOAD_CHUNK);
    assert(hdr.payload_len == PCSP_MAX_PAYLOAD);
    assert(memcmp(big_in, big_out, PCSP_MAX_PAYLOAD) == 0);
    free(big_in);
    free(big_out);

    /* 4. Fragmented / partial writes reassembled by pcsp_recv_frame */
    uint8_t frag_frame[PCSP_HEADER_SIZE + 5];
    frag_frame[0] = PCSP_VERSION;
    frag_frame[1] = RESP_GENERIC;
    uint16_t net_st = htons(ERR_BAD_PARAMS);
    memcpy(frag_frame + 2, &net_st, 2);
    uint32_t net_l = htonl(5);
    memcpy(frag_frame + 4, &net_l, 4);
    memcpy(frag_frame + PCSP_HEADER_SIZE, "hello", 5);

    FragThreadArgs fargs = {
        .fd = fds[0],
        .raw = frag_frame,
        .len = sizeof(frag_frame),
        .step = 3,
        .rc = -1
    };
    assert(pthread_create(&th, NULL, send_fragmented_thread, &fargs) == 0);
    assert(pcsp_recv_frame(&c1, &hdr, recv_buf, sizeof(recv_buf)) == 0);
    assert(pthread_join(th, NULL) == 0);
    assert(fargs.rc == 0);
    assert(hdr.version == PCSP_VERSION);
    assert(hdr.opcode == RESP_GENERIC);
    assert(hdr.status == ERR_BAD_PARAMS);
    assert(hdr.payload_len == 5);
    assert(memcmp(recv_buf, "hello", 5) == 0);

    /* 5. Oversized payload rejection on send and recv */
    uint8_t dummy = 0;
    assert(pcsp_send_frame(&c0, CMD_PING, STATUS_OK, &dummy, PCSP_MAX_PAYLOAD + 1) == -1);

    /* payload_len > max_buf_len */
    assert(pcsp_send_frame(&c0, CMD_LIST, STATUS_OK, (const uint8_t *)"123456", 6) == 0);
    assert(pcsp_recv_frame(&c1, &hdr, recv_buf, 4) == -1);

    /* Drain remaining 6 bytes from fds[1] before next test */
    uint8_t drain[6];
    assert(pcsp_read_exact(fds[1], drain, 6) == 0);

    /* Raw header with payload_len = PCSP_MAX_PAYLOAD + 1 */
    uint8_t bad_hdr[PCSP_HEADER_SIZE];
    bad_hdr[0] = PCSP_VERSION;
    bad_hdr[1] = CMD_PING;
    memset(bad_hdr + 2, 0, 2);
    uint32_t over_len = htonl(PCSP_MAX_PAYLOAD + 1);
    memcpy(bad_hdr + 4, &over_len, 4);
    assert(pcsp_write_exact(fds[0], bad_hdr, PCSP_HEADER_SIZE) == 0);
    assert(pcsp_recv_frame(&c1, &hdr, recv_buf, sizeof(recv_buf)) == -1);

    /* 6. Non-v1 raw header decoded cleanly (version = 0x99, payload_len = 0) */
    uint8_t v99_hdr[PCSP_HEADER_SIZE] = {0x99, CMD_PING, 0, 0, 0, 0, 0, 0};
    assert(pcsp_write_exact(fds[0], v99_hdr, PCSP_HEADER_SIZE) == 0);
    assert(pcsp_recv_frame(&c1, &hdr, recv_buf, sizeof(recv_buf)) == 0);
    assert(hdr.version == 0x99);
    assert(hdr.opcode == CMD_PING);
    assert(hdr.payload_len == 0);

    close(fds[0]);
    close(fds[1]);
}

static void test_premature_eof(void)
{
    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    PcspConn c1 = { .fd = fds[1], .ssl = NULL };

    /* Mid-header EOF */
    uint8_t partial_hdr[3] = {PCSP_VERSION, CMD_PING, 0};
    assert(pcsp_write_exact(fds[0], partial_hdr, sizeof(partial_hdr)) == 0);
    close(fds[0]);

    PcspHeader hdr;
    uint8_t buf[32];
    assert(pcsp_recv_frame(&c1, &hdr, buf, sizeof(buf)) == -1);
    close(fds[1]);

    /* Mid-payload EOF */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    c1.fd = fds[1];
    uint8_t hdr_and_part[PCSP_HEADER_SIZE + 2];
    hdr_and_part[0] = PCSP_VERSION;
    hdr_and_part[1] = CMD_LIST;
    memset(hdr_and_part + 2, 0, 2);
    uint32_t net_len = htonl(10);
    memcpy(hdr_and_part + 4, &net_len, 4);
    hdr_and_part[PCSP_HEADER_SIZE] = '/';
    hdr_and_part[PCSP_HEADER_SIZE + 1] = 'a';
    assert(pcsp_write_exact(fds[0], hdr_and_part, sizeof(hdr_and_part)) == 0);
    close(fds[0]);

    assert(pcsp_recv_frame(&c1, &hdr, buf, sizeof(buf)) == -1);
    close(fds[1]);
}

typedef struct {
    SSL_CTX *ctx;
    int fd;
    int ok;
} TlsServerArgs;

static void *tls_server_thread(void *arg)
{
    TlsServerArgs *a = (TlsServerArgs *)arg;
    a->ok = 0;

    SSL *ssl = SSL_new(a->ctx);
    if (ssl == NULL) {
        return NULL;
    }
    SSL_set_fd(ssl, a->fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        return NULL;
    }

    PcspConn conn = { .fd = a->fd, .ssl = ssl };
    PcspHeader hdr;
    uint8_t buf[128];
    if (pcsp_recv_frame(&conn, &hdr, buf, sizeof(buf)) == 0 &&
        hdr.opcode == CMD_PING && hdr.payload_len == 4 &&
        memcmp(buf, "tls!", 4) == 0) {
        if (pcsp_send_frame(&conn, RESP_GENERIC, STATUS_OK,
                            (const uint8_t *)"pong", 4) == 0) {
            a->ok = 1;
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    return NULL;
}

static void test_framing_tls_socketpair(void)
{
    if (access("certs/server.crt", R_OK) != 0 || access("certs/server.key", R_OK) != 0) {
        return;
    }

    SSL_CTX *srv_ctx = tls_create_server_ctx("certs/server.crt", "certs/server.key");
    SSL_CTX *cli_ctx = tls_create_client_ctx("certs/server.crt");
    assert(srv_ctx != NULL && cli_ctx != NULL);

    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

    TlsServerArgs sargs = { .ctx = srv_ctx, .fd = fds[0], .ok = 0 };
    pthread_t th;
    assert(pthread_create(&th, NULL, tls_server_thread, &sargs) == 0);

    SSL *cli_ssl = SSL_new(cli_ctx);
    assert(cli_ssl != NULL);
    SSL_set_fd(cli_ssl, fds[1]);
    assert(SSL_connect(cli_ssl) == 1);

    PcspConn cli_conn = { .fd = fds[1], .ssl = cli_ssl };
    assert(pcsp_send_frame(&cli_conn, CMD_PING, STATUS_OK,
                           (const uint8_t *)"tls!", 4) == 0);

    PcspHeader hdr;
    uint8_t buf[128];
    assert(pcsp_recv_frame(&cli_conn, &hdr, buf, sizeof(buf)) == 0);
    assert(hdr.opcode == RESP_GENERIC);
    assert(hdr.status == STATUS_OK);
    assert(hdr.payload_len == 4);
    assert(memcmp(buf, "pong", 4) == 0);

    SSL_shutdown(cli_ssl);
    SSL_free(cli_ssl);

    assert(pthread_join(th, NULL) == 0);
    assert(sargs.ok == 1);

    close(fds[0]);
    close(fds[1]);
    SSL_CTX_free(cli_ctx);
    SSL_CTX_free(srv_ctx);
}

int main(void)
{
    test_names();
    test_serialization_roundtrip();
    test_serialization_bounds();
    test_framing_socketpair();
    test_premature_eof();
    test_framing_tls_socketpair();

    printf("test_protocol: all PCSP v1 protocol unit tests passed.\n");
    return 0;
}
