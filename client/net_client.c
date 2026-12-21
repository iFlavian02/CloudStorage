#include "client/net_client.h"
#include "common/crypto.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define PCS_CLIENT_CA_CERT   "certs/server.crt"
#define PCS_MAX_UPLOAD_SIZE  (100ULL * 1024ULL * 1024ULL)

static void init_resp(PcsResponse *resp, uint8_t opcode)
{
    if (resp == NULL) {
        return;
    }
    memset(resp, 0, sizeof(*resp));
    resp->req_opcode = opcode;
}

static void set_resp_error(PcsResponse *resp, uint8_t opcode,
                           uint16_t status, const char *msg)
{
    if (resp == NULL) {
        return;
    }
    init_resp(resp, opcode);
    resp->status = status;
    if (msg != NULL) {
        snprintf(resp->message, sizeof(resp->message), "%s", msg);
    }
}

static void normalize_hex_lower(char *s)
{
    for (size_t i = 0; s[i] != '\0'; i++) {
        s[i] = (char)tolower((unsigned char)s[i]);
    }
}

static void disconnect_locked(PcsClient *client)
{
    if (client->conn.ssl != NULL) {
        (void)SSL_shutdown(client->conn.ssl);
        SSL_free(client->conn.ssl);
        client->conn.ssl = NULL;
    }
    if (client->conn.fd >= 0) {
        close(client->conn.fd);
        client->conn.fd = -1;
    }
    client->connected = 0;
    client->authenticated = 0;
    memset(client->username, 0, sizeof(client->username));
    OPENSSL_cleanse(client->token, sizeof(client->token));
}

static int send_and_recv_locked(PcsClient *client, uint8_t opcode,
                                const uint8_t *req_payload, uint32_t req_len,
                                PcspHeader *out_hdr, uint8_t *resp_buf,
                                uint32_t resp_cap, PcsResponse *resp)
{
    init_resp(resp, opcode);

    if (!client->connected || client->conn.fd < 0 || client->conn.ssl == NULL) {
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Clientul nu este conectat la server");
        return -1;
    }

    if (pcsp_send_frame(&client->conn, opcode, STATUS_OK,
                        req_payload, req_len) != 0) {
        disconnect_locked(client);
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Conexiune TLS pierduta cu serverul");
        return -1;
    }

    if (pcsp_recv_frame(&client->conn, out_hdr, resp_buf, resp_cap) != 0) {
        disconnect_locked(client);
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Conexiune TLS pierduta cu serverul");
        return -1;
    }

    if (out_hdr->version != PCSP_VERSION) {
        set_resp_error(resp, opcode, ERR_INVALID_VERSION,
                       "Versiune raspuns invalida");
        return -1;
    }

    resp->status = out_hdr->status;
    return 0;
}

static int parse_text_payload(const uint8_t *buf, uint32_t len,
                              PcsResponse *resp)
{
    size_t off = 0;
    if (pcsp_buf_get_str(buf, &off, len,
                         resp->message, sizeof(resp->message)) != 0 ||
        off != len) {
        resp->status = ERR_INTERNAL;
        snprintf(resp->message, sizeof(resp->message),
                 "Raspuns invalid de la server");
        return -1;
    }
    return 0;
}

static int exchange_text_cmd_locked(PcsClient *client, uint8_t opcode,
                                    const uint8_t *req_payload,
                                    uint32_t req_len, PcsResponse *resp)
{
    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    if (resp_buf == NULL) {
        set_resp_error(resp, opcode, ERR_INTERNAL, "Eroare alocare memorie");
        return -1;
    }

    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, opcode, req_payload, req_len,
                                  &hdr, resp_buf, PCSP_MAX_PAYLOAD, resp);
    if (rc == 0) {
        rc = parse_text_payload(resp_buf, hdr.payload_len, resp);
    }

    free(resp_buf);
    return rc;
}

int pcs_client_init(PcsClient *client)
{
    if (client == NULL) {
        return -1;
    }

    memset(client, 0, sizeof(*client));
    client->conn.fd = -1;
    client->conn.ssl = NULL;
    client->ssl_ctx = NULL;

    if (pthread_mutex_init(&client->lock, NULL) != 0) {
        return -1;
    }

    /* Prevent SIGPIPE from killing the client when server closes socket */
    (void)signal(SIGPIPE, SIG_IGN);
    return 0;
}

void pcs_client_destroy(PcsClient *client)
{
    if (client == NULL) {
        return;
    }
    pthread_mutex_lock(&client->lock);
    disconnect_locked(client);
    if (client->ssl_ctx != NULL) {
        SSL_CTX_free(client->ssl_ctx);
        client->ssl_ctx = NULL;
    }
    pthread_mutex_unlock(&client->lock);
    pthread_mutex_destroy(&client->lock);
}

int pcs_client_connect(PcsClient *client, const char *host, uint16_t port)
{
    if (client == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    client->last_error[0] = '\0';

    if (host == NULL || host[0] == '\0' || port == 0) {
        snprintf(client->last_error, sizeof(client->last_error),
                 "Parametri invalizi (host/port)");
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    disconnect_locked(client);

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai_rc = getaddrinfo(host, port_str, &hints, &res);
    if (gai_rc != 0 || res == NULL) {
        snprintf(client->last_error, sizeof(client->last_error),
                 "DNS esuat pentru '%.180s': %s", host, gai_strerror(gai_rc));
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    if (client->ssl_ctx == NULL) {
        ERR_clear_error();
        client->ssl_ctx = tls_create_client_ctx(PCS_CLIENT_CA_CERT);
        if (client->ssl_ctx == NULL) {
            if (access(PCS_CLIENT_CA_CERT, R_OK) != 0) {
                snprintf(client->last_error, sizeof(client->last_error),
                         "Certificat CA inaccesibil ('%s'): %s (ruleaza din directorul proiectului sau 'make certs')",
                         PCS_CLIENT_CA_CERT, strerror(errno));
            } else {
                unsigned long e = ERR_get_error();
                char err_buf[256];
                ERR_error_string_n(e, err_buf, sizeof(err_buf));
                snprintf(client->last_error, sizeof(client->last_error),
                         "Eroare SSL_CTX ('%s'): %s",
                         PCS_CLIENT_CA_CERT, err_buf);
            }
            pthread_mutex_unlock(&client->lock);
            freeaddrinfo(res);
            return -1;
        }
    }

    int fd = -1;
    int last_errno = 0;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }
        last_errno = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        snprintf(client->last_error, sizeof(client->last_error),
                 "TCP connect esuat spre %.180s:%u: %s",
                 host, (unsigned)port,
                 (last_errno != 0) ? strerror(last_errno) : "eroare necunoscuta");
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    ERR_clear_error();
    SSL *ssl = SSL_new(client->ssl_ctx);
    if (ssl == NULL) {
        snprintf(client->last_error, sizeof(client->last_error),
                 "SSL_new() a esuat");
        close(fd);
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    if (SSL_set_fd(ssl, fd) != 1) {
        snprintf(client->last_error, sizeof(client->last_error),
                 "SSL_set_fd() a esuat");
        SSL_free(ssl);
        close(fd);
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    int ssl_rc = SSL_connect(ssl);
    if (ssl_rc != 1) {
        int ssl_err = SSL_get_error(ssl, ssl_rc);
        unsigned long err_code = ERR_get_error();
        long verify_res = SSL_get_verify_result(ssl);

        if (verify_res != X509_V_OK) {
            snprintf(client->last_error, sizeof(client->last_error),
                     "TLS verificare certificat esuata: %s",
                     X509_verify_cert_error_string(verify_res));
        } else if (err_code != 0) {
            char err_buf[256];
            ERR_error_string_n(err_code, err_buf, sizeof(err_buf));
            snprintf(client->last_error, sizeof(client->last_error),
                     "TLS handshake esuat: %s", err_buf);
        } else if (ssl_err == SSL_ERROR_SYSCALL) {
            snprintf(client->last_error, sizeof(client->last_error),
                     "TLS handshake esuat (syscall): %s",
                     (errno != 0) ? strerror(errno)
                                  : "conexiune inchisa de server (posibil fara TLS)");
        } else {
            snprintf(client->last_error, sizeof(client->last_error),
                     "TLS handshake esuat (SSL_error=%d)", ssl_err);
        }

        SSL_free(ssl);
        close(fd);
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    client->conn.fd = fd;
    client->conn.ssl = ssl;
    client->connected = 1;
    client->last_error[0] = '\0';
    pthread_mutex_unlock(&client->lock);
    return 0;
}

void pcs_client_disconnect(PcsClient *client)
{
    if (client == NULL) {
        return;
    }
    pthread_mutex_lock(&client->lock);
    disconnect_locked(client);
    pthread_mutex_unlock(&client->lock);
}

int pcs_cmd_ping(PcsClient *client, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    int rc = exchange_text_cmd_locked(client, CMD_PING, NULL, 0, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_register(PcsClient *client, const char *username,
                     const char *password, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (username == NULL || password == NULL) {
        set_resp_error(resp, CMD_REGISTER, ERR_BAD_PARAMS,
                       "Parametri invalizi pentru CMD_REGISTER");
        return -1;
    }

    uint8_t req[512];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), username) != 0 ||
        pcsp_buf_put_str(req, &off, sizeof(req), password) != 0) {
        OPENSSL_cleanse(req, sizeof(req));
        set_resp_error(resp, CMD_REGISTER, ERR_BAD_PARAMS,
                       "Credentiale prea lungi pentru CMD_REGISTER");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    int rc = exchange_text_cmd_locked(client, CMD_REGISTER, req,
                                      (uint32_t)off, resp);
    pthread_mutex_unlock(&client->lock);
    OPENSSL_cleanse(req, sizeof(req));
    return rc;
}

int pcs_cmd_login(PcsClient *client, const char *username,
                  const char *password, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (username == NULL || password == NULL) {
        set_resp_error(resp, CMD_LOGIN, ERR_BAD_PARAMS,
                       "Parametri invalizi pentru CMD_LOGIN");
        return -1;
    }

    uint8_t req[512];
    size_t req_off = 0;
    if (pcsp_buf_put_str(req, &req_off, sizeof(req), username) != 0 ||
        pcsp_buf_put_str(req, &req_off, sizeof(req), password) != 0) {
        OPENSSL_cleanse(req, sizeof(req));
        set_resp_error(resp, CMD_LOGIN, ERR_BAD_PARAMS,
                       "Credentiale prea lungi pentru CMD_LOGIN");
        return -1;
    }

    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    if (resp_buf == NULL) {
        OPENSSL_cleanse(req, sizeof(req));
        set_resp_error(resp, CMD_LOGIN, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, CMD_LOGIN, req, (uint32_t)req_off,
                                  &hdr, resp_buf, PCSP_MAX_PAYLOAD, resp);
    OPENSSL_cleanse(req, sizeof(req));

    if (rc == 0) {
        if (hdr.status == STATUS_OK) {
            char token_buf[65];
            size_t off = 0;
            if (pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                                 token_buf, sizeof(token_buf)) != 0 ||
                pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                                 resp->message, sizeof(resp->message)) != 0 ||
                off != hdr.payload_len) {
                resp->status = ERR_INTERNAL;
                snprintf(resp->message, sizeof(resp->message),
                         "Raspuns LOGIN invalid de la server");
                rc = -1;
            } else {
                memcpy(client->token, token_buf, sizeof(client->token));
                snprintf(client->username, sizeof(client->username),
                         "%s", username);
                client->authenticated = 1;
            }
            OPENSSL_cleanse(token_buf, sizeof(token_buf));
        } else {
            rc = parse_text_payload(resp_buf, hdr.payload_len, resp);
        }
    }
    pthread_mutex_unlock(&client->lock);

    free(resp_buf);
    return rc;
}

int pcs_cmd_logout(PcsClient *client, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    uint8_t req[128];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), client->token) != 0) {
        pthread_mutex_unlock(&client->lock);
        set_resp_error(resp, CMD_LOGOUT, ERR_INTERNAL,
                       "Eroare serializare CMD_LOGOUT");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, CMD_LOGOUT, req,
                                      (uint32_t)off, resp);
    OPENSSL_cleanse(req, sizeof(req));
    if (rc == 0 && resp->status == STATUS_OK) {
        /* Server closes the TLS connection right after sending logout ACK */
        disconnect_locked(client);
    }
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_list(PcsClient *client, const char *dir_path,
                 PcsFileEntry **out_entries, size_t *out_count,
                 PcsResponse *resp)
{
    if (out_entries != NULL) {
        *out_entries = NULL;
    }
    if (out_count != NULL) {
        *out_count = 0;
    }
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (dir_path == NULL) {
        set_resp_error(resp, CMD_LIST, ERR_BAD_PARAMS,
                       "dir_path nu poate fi NULL");
        return -1;
    }

    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    if (resp_buf == NULL) {
        set_resp_error(resp, CMD_LIST, ERR_INTERNAL, "Eroare alocare memorie");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    uint8_t req[512];
    size_t req_off = 0;
    if (pcsp_buf_put_str(req, &req_off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_str(req, &req_off, sizeof(req), dir_path) != 0) {
        pthread_mutex_unlock(&client->lock);
        free(resp_buf);
        set_resp_error(resp, CMD_LIST, ERR_BAD_PARAMS,
                       "dir_path prea lung pentru CMD_LIST");
        return -1;
    }

    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, CMD_LIST, req, (uint32_t)req_off,
                                  &hdr, resp_buf, PCSP_MAX_PAYLOAD, resp);
    OPENSSL_cleanse(req, sizeof(req));
    pthread_mutex_unlock(&client->lock);

    if (rc != 0) {
        free(resp_buf);
        return -1;
    }

    if (hdr.status != STATUS_OK) {
        rc = parse_text_payload(resp_buf, hdr.payload_len, resp);
        free(resp_buf);
        return rc;
    }

    size_t off = 0;
    uint32_t count = 0;
    if (pcsp_buf_get_u32(resp_buf, &off, hdr.payload_len, &count) != 0) {
        free(resp_buf);
        set_resp_error(resp, CMD_LIST, ERR_INTERNAL,
                       "Raspuns CMD_LIST invalid de la server");
        return -1;
    }

    PcsFileEntry *entries = NULL;
    if (count > 0) {
        entries = calloc(count, sizeof(*entries));
        if (entries == NULL) {
            free(resp_buf);
            set_resp_error(resp, CMD_LIST, ERR_INTERNAL,
                           "Eroare alocare lista fisiere");
            return -1;
        }
    }

    for (uint32_t i = 0; i < count; i++) {
        if (pcsp_buf_get_u32(resp_buf, &off, hdr.payload_len,
                             &entries[i].file_id) != 0 ||
            pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                             entries[i].filename, sizeof(entries[i].filename)) != 0 ||
            pcsp_buf_get_u64(resp_buf, &off, hdr.payload_len,
                             &entries[i].size) != 0 ||
            pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                             entries[i].owner, sizeof(entries[i].owner)) != 0 ||
            pcsp_buf_get_u8(resp_buf, &off, hdr.payload_len,
                            &entries[i].perm) != 0 ||
            pcsp_buf_get_u8(resp_buf, &off, hdr.payload_len,
                            &entries[i].healthy_blocks) != 0) {
            free(entries);
            free(resp_buf);
            set_resp_error(resp, CMD_LIST, ERR_INTERNAL,
                           "Intrare CMD_LIST trunchiata sau invalida");
            return -1;
        }
    }

    if (off != hdr.payload_len) {
        free(entries);
        free(resp_buf);
        set_resp_error(resp, CMD_LIST, ERR_INTERNAL,
                       "Bytes suplimentari in raspunsul CMD_LIST");
        return -1;
    }

    free(resp_buf);

    resp->extra_u32 = count;
    snprintf(resp->message, sizeof(resp->message),
             "Listare completa: %" PRIu32 " fisiere in '%.255s'",
             count, dir_path);

    if (out_entries != NULL && out_count != NULL) {
        *out_entries = entries;
        *out_count = (size_t)count;
    } else {
        free(entries);
    }
    return 0;
}

static int upload_init_locked(PcsClient *client, const char *filename,
                              uint64_t file_size, const char *sha256,
                              PcsResponse *resp, uint32_t *out_chunk_size)
{
    uint8_t req[512];
    size_t req_off = 0;
    if (pcsp_buf_put_str(req, &req_off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_str(req, &req_off, sizeof(req), filename) != 0 ||
        pcsp_buf_put_u64(req, &req_off, sizeof(req), file_size) != 0 ||
        pcsp_buf_put_str(req, &req_off, sizeof(req), sha256) != 0) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Parametri prea lungi pentru CMD_UPLOAD_INIT");
        return -1;
    }

    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    if (resp_buf == NULL) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, CMD_UPLOAD_INIT, req,
                                  (uint32_t)req_off, &hdr, resp_buf,
                                  PCSP_MAX_PAYLOAD, resp);
    OPENSSL_cleanse(req, sizeof(req));

    if (rc == 0) {
        if (hdr.status == STATUS_OK) {
            uint32_t transfer_id = 0;
            uint32_t chunk_size = 0;
            size_t off = 0;
            if (pcsp_buf_get_u32(resp_buf, &off, hdr.payload_len,
                                 &transfer_id) != 0 ||
                pcsp_buf_get_u32(resp_buf, &off, hdr.payload_len,
                                 &chunk_size) != 0 ||
                pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                                 resp->message, sizeof(resp->message)) != 0 ||
                off != hdr.payload_len) {
                resp->status = ERR_INTERNAL;
                snprintf(resp->message, sizeof(resp->message),
                         "Raspuns UPLOAD_INIT invalid de la server");
                rc = -1;
            } else {
                resp->extra_u32 = transfer_id;
                if (out_chunk_size != NULL) {
                    *out_chunk_size = chunk_size;
                }
            }
        } else {
            rc = parse_text_payload(resp_buf, hdr.payload_len, resp);
        }
    }

    free(resp_buf);
    return rc;
}

static int upload_chunk_locked(PcsClient *client, uint32_t transfer_id,
                               uint32_t chunk_idx, const uint8_t *data,
                               uint32_t data_len, PcsResponse *resp)
{
    if ((data_len > 0 && data == NULL) || data_len > PCSP_CHUNK_SIZE) {
        set_resp_error(resp, CMD_UPLOAD_CHUNK, ERR_BAD_PARAMS,
                       "Dimensiune chunk invalida");
        return -1;
    }

    uint8_t *req_buf = malloc(PCSP_MAX_PAYLOAD);
    if (req_buf == NULL) {
        set_resp_error(resp, CMD_UPLOAD_CHUNK, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    size_t req_off = 0;
    if (pcsp_buf_put_str(req_buf, &req_off, PCSP_MAX_PAYLOAD,
                         client->token) != 0 ||
        pcsp_buf_put_u32(req_buf, &req_off, PCSP_MAX_PAYLOAD,
                         transfer_id) != 0 ||
        pcsp_buf_put_u32(req_buf, &req_off, PCSP_MAX_PAYLOAD,
                         chunk_idx) != 0 ||
        pcsp_buf_put_bytes(req_buf, &req_off, PCSP_MAX_PAYLOAD,
                           data, data_len) != 0) {
        free(req_buf);
        set_resp_error(resp, CMD_UPLOAD_CHUNK, ERR_BAD_PARAMS,
                       "Eroare serializare CMD_UPLOAD_CHUNK");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, CMD_UPLOAD_CHUNK, req_buf,
                                      (uint32_t)req_off, resp);
    free(req_buf);
    return rc;
}

static int upload_finish_locked(PcsClient *client, uint32_t transfer_id,
                                PcsResponse *resp)
{
    uint8_t req[128];
    size_t req_off = 0;
    if (pcsp_buf_put_str(req, &req_off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_u32(req, &req_off, sizeof(req), transfer_id) != 0) {
        set_resp_error(resp, CMD_UPLOAD_FINISH, ERR_INTERNAL,
                       "Eroare serializare CMD_UPLOAD_FINISH");
        return -1;
    }

    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    if (resp_buf == NULL) {
        set_resp_error(resp, CMD_UPLOAD_FINISH, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, CMD_UPLOAD_FINISH, req,
                                  (uint32_t)req_off, &hdr, resp_buf,
                                  PCSP_MAX_PAYLOAD, resp);
    OPENSSL_cleanse(req, sizeof(req));

    if (rc == 0) {
        if (hdr.status == STATUS_OK) {
            uint32_t file_id = 0;
            size_t off = 0;
            if (pcsp_buf_get_u32(resp_buf, &off, hdr.payload_len,
                                 &file_id) != 0 ||
                pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                                 resp->message, sizeof(resp->message)) != 0 ||
                off != hdr.payload_len) {
                resp->status = ERR_INTERNAL;
                snprintf(resp->message, sizeof(resp->message),
                         "Raspuns UPLOAD_FINISH invalid de la server");
                rc = -1;
            } else {
                resp->extra_u32 = file_id;
            }
        } else {
            rc = parse_text_payload(resp_buf, hdr.payload_len, resp);
        }
    }

    free(resp_buf);
    return rc;
}

int pcs_upload_file(PcsClient *client, const char *local_path,
                    PcsProgressCb progress_cb, void *user_data,
                    PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (local_path == NULL || local_path[0] == '\0') {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Cale fisier invalida");
        return -1;
    }

    struct stat st;
    if (stat(local_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Fisier invalid sau inaccesibil");
        return -1;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > PCS_MAX_UPLOAD_SIZE) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Dimensiune fisier invalida (permis: 1 byte .. 100 MB)");
        return -1;
    }

    uint64_t total_size = (uint64_t)st.st_size;
    const char *slash = strrchr(local_path, '/');
    const char *filename = (slash != NULL) ? (slash + 1) : local_path;
    if (filename[0] == '\0') {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Nume fisier invalid");
        return -1;
    }

    char sha256_hex[CRYPTO_SHA256_HEX];
    if (crypto_sha256_file(local_path, sha256_hex) != 0) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_INTERNAL,
                       "Eroare calcul SHA-256 pentru fisierul local");
        return -1;
    }

    FILE *fp = fopen(local_path, "rb");
    if (fp == NULL) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Nu se poate deschide fisierul local");
        return -1;
    }

    uint8_t *chunk_buf = malloc(PCSP_CHUNK_SIZE);
    if (chunk_buf == NULL) {
        fclose(fp);
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    pthread_mutex_lock(&client->lock);

    uint32_t chunk_size = PCSP_CHUNK_SIZE;
    PcsResponse init_resp;
    int rc = upload_init_locked(client, filename, total_size, sha256_hex,
                                &init_resp, &chunk_size);
    if (rc != 0 || init_resp.status != STATUS_OK) {
        *resp = init_resp;
        pthread_mutex_unlock(&client->lock);
        free(chunk_buf);
        fclose(fp);
        return -1;
    }

    uint32_t transfer_id = init_resp.extra_u32;
    if (chunk_size == 0 || chunk_size > PCSP_CHUNK_SIZE) {
        chunk_size = PCSP_CHUNK_SIZE;
    }

    if (progress_cb != NULL) {
        progress_cb(0, total_size, user_data);
    }

    uint64_t sent = 0;
    uint32_t chunk_idx = 0;
    while (sent < total_size) {
        size_t to_read = (size_t)chunk_size;
        if (total_size - sent < (uint64_t)to_read) {
            to_read = (size_t)(total_size - sent);
        }

        size_t n = fread(chunk_buf, 1, to_read, fp);
        if (n == 0) {
            set_resp_error(resp, CMD_UPLOAD_CHUNK, ERR_INTERNAL,
                           "Eroare citire fisier local in timpul upload-ului");
            pthread_mutex_unlock(&client->lock);
            free(chunk_buf);
            fclose(fp);
            return -1;
        }

        PcsResponse chunk_resp;
        rc = upload_chunk_locked(client, transfer_id, chunk_idx,
                                 chunk_buf, (uint32_t)n, &chunk_resp);
        if (rc != 0 || chunk_resp.status != STATUS_OK) {
            *resp = chunk_resp;
            pthread_mutex_unlock(&client->lock);
            free(chunk_buf);
            fclose(fp);
            return -1;
        }

        sent += (uint64_t)n;
        chunk_idx++;
        if (progress_cb != NULL) {
            progress_cb(sent, total_size, user_data);
        }
    }

    fclose(fp);
    free(chunk_buf);

    rc = upload_finish_locked(client, transfer_id, resp);
    pthread_mutex_unlock(&client->lock);
    return (rc == 0 && resp->status == STATUS_OK) ? 0 : -1;
}

int pcs_download_file(PcsClient *client, uint32_t file_id,
                      const char *save_path,
                      PcsProgressCb progress_cb, void *user_data,
                      PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (file_id == 0) {
        set_resp_error(resp, CMD_DOWNLOAD_INIT, ERR_BAD_PARAMS,
                       "file_id trebuie sa fie mai mare decat 0");
        return -1;
    }
    if (save_path == NULL || save_path[0] == '\0') {
        set_resp_error(resp, CMD_DOWNLOAD_INIT, ERR_BAD_PARAMS,
                       "Cale salvare invalida");
        return -1;
    }

    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    uint8_t *chunk_data = malloc(PCSP_CHUNK_SIZE);
    if (resp_buf == NULL || chunk_data == NULL) {
        free(resp_buf);
        free(chunk_data);
        set_resp_error(resp, CMD_DOWNLOAD_INIT, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    pthread_mutex_lock(&client->lock);

    /* 1. CMD_DOWNLOAD_INIT */
    uint8_t init_req[128];
    size_t req_off = 0;
    if (pcsp_buf_put_str(init_req, &req_off, sizeof(init_req), client->token) != 0 ||
        pcsp_buf_put_u32(init_req, &req_off, sizeof(init_req), file_id) != 0) {
        pthread_mutex_unlock(&client->lock);
        free(resp_buf);
        free(chunk_data);
        set_resp_error(resp, CMD_DOWNLOAD_INIT, ERR_INTERNAL,
                       "Eroare serializare CMD_DOWNLOAD_INIT");
        return -1;
    }

    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, CMD_DOWNLOAD_INIT, init_req,
                                  (uint32_t)req_off, &hdr, resp_buf,
                                  PCSP_MAX_PAYLOAD, resp);
    OPENSSL_cleanse(init_req, sizeof(init_req));
    if (rc != 0) {
        pthread_mutex_unlock(&client->lock);
        free(resp_buf);
        free(chunk_data);
        return -1;
    }
    if (hdr.status != STATUS_OK) {
        (void)parse_text_payload(resp_buf, hdr.payload_len, resp);
        pthread_mutex_unlock(&client->lock);
        free(resp_buf);
        free(chunk_data);
        return -1;
    }

    char remote_name[256];
    uint64_t orig_size = 0;
    uint32_t total_chunks = 0;
    char expected_sha256[CRYPTO_SHA256_HEX];
    size_t off = 0;

    if (pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                         remote_name, sizeof(remote_name)) != 0 ||
        pcsp_buf_get_u64(resp_buf, &off, hdr.payload_len, &orig_size) != 0 ||
        pcsp_buf_get_u32(resp_buf, &off, hdr.payload_len, &total_chunks) != 0 ||
        pcsp_buf_get_str(resp_buf, &off, hdr.payload_len,
                         expected_sha256, sizeof(expected_sha256)) != 0 ||
        off != hdr.payload_len || total_chunks == 0) {
        pthread_mutex_unlock(&client->lock);
        free(resp_buf);
        free(chunk_data);
        set_resp_error(resp, CMD_DOWNLOAD_INIT, ERR_INTERNAL,
                       "Raspuns CMD_DOWNLOAD_INIT invalid de la server");
        return -1;
    }
    normalize_hex_lower(expected_sha256);

    /* 2. Open save_path and fetch all chunks */
    FILE *fp = fopen(save_path, "wb");
    if (fp == NULL) {
        pthread_mutex_unlock(&client->lock);
        free(resp_buf);
        free(chunk_data);
        set_resp_error(resp, CMD_DOWNLOAD_INIT, ERR_INTERNAL,
                       "Nu se poate deschide fisierul destinatie pentru scriere");
        return -1;
    }

    if (progress_cb != NULL) {
        progress_cb(0, orig_size, user_data);
    }

    uint64_t received = 0;
    for (uint32_t idx = 0; idx < total_chunks; idx++) {
        uint8_t chunk_req[128];
        size_t coff = 0;
        if (pcsp_buf_put_str(chunk_req, &coff, sizeof(chunk_req), client->token) != 0 ||
            pcsp_buf_put_u32(chunk_req, &coff, sizeof(chunk_req), file_id) != 0 ||
            pcsp_buf_put_u32(chunk_req, &coff, sizeof(chunk_req), idx) != 0) {
            fclose(fp);
            unlink(save_path);
            pthread_mutex_unlock(&client->lock);
            free(resp_buf);
            free(chunk_data);
            set_resp_error(resp, CMD_DOWNLOAD_CHUNK, ERR_INTERNAL,
                           "Eroare serializare CMD_DOWNLOAD_CHUNK");
            return -1;
        }

        memset(&hdr, 0, sizeof(hdr));
        rc = send_and_recv_locked(client, CMD_DOWNLOAD_CHUNK, chunk_req,
                                  (uint32_t)coff, &hdr, resp_buf,
                                  PCSP_MAX_PAYLOAD, resp);
        OPENSSL_cleanse(chunk_req, sizeof(chunk_req));
        if (rc != 0) {
            fclose(fp);
            unlink(save_path);
            pthread_mutex_unlock(&client->lock);
            free(resp_buf);
            free(chunk_data);
            return -1;
        }
        if (hdr.status != STATUS_OK) {
            (void)parse_text_payload(resp_buf, hdr.payload_len, resp);
            fclose(fp);
            unlink(save_path);
            pthread_mutex_unlock(&client->lock);
            free(resp_buf);
            free(chunk_data);
            return -1;
        }

        uint32_t got_idx = 0;
        uint32_t data_len = 0;
        size_t roff = 0;
        if (pcsp_buf_get_u32(resp_buf, &roff, hdr.payload_len, &got_idx) != 0 ||
            pcsp_buf_get_bytes(resp_buf, &roff, hdr.payload_len,
                               chunk_data, PCSP_CHUNK_SIZE, &data_len) != 0 ||
            roff != hdr.payload_len || got_idx != idx) {
            fclose(fp);
            unlink(save_path);
            pthread_mutex_unlock(&client->lock);
            free(resp_buf);
            free(chunk_data);
            set_resp_error(resp, CMD_DOWNLOAD_CHUNK, ERR_INTERNAL,
                           "Raspuns CMD_DOWNLOAD_CHUNK invalid de la server");
            return -1;
        }

        if (data_len > 0 && fwrite(chunk_data, 1, data_len, fp) != data_len) {
            fclose(fp);
            unlink(save_path);
            pthread_mutex_unlock(&client->lock);
            free(resp_buf);
            free(chunk_data);
            set_resp_error(resp, CMD_DOWNLOAD_CHUNK, ERR_INTERNAL,
                           "Eroare scriere fisier descarcat pe disc");
            return -1;
        }

        received += (uint64_t)data_len;
        if (progress_cb != NULL) {
            progress_cb(received, orig_size, user_data);
        }
    }

    pthread_mutex_unlock(&client->lock);
    free(resp_buf);
    free(chunk_data);

    if (fclose(fp) != 0) {
        unlink(save_path);
        set_resp_error(resp, CMD_DOWNLOAD_CHUNK, ERR_INTERNAL,
                       "Eroare inchidere fisier descarcat");
        return -1;
    }

    /* 3. Verify downloaded size & SHA-256 */
    char actual_sha256[CRYPTO_SHA256_HEX];
    if (received != orig_size ||
        crypto_sha256_file(save_path, actual_sha256) != 0 ||
        strcmp(actual_sha256, expected_sha256) != 0) {
        unlink(save_path);
        set_resp_error(resp, CMD_DOWNLOAD_CHUNK, ERR_INTEGRITY_FAILED,
                       "Integritate esuata: SHA-256 fisier descarcat nu corespunde");
        return -1;
    }

    init_resp(resp, CMD_DOWNLOAD_CHUNK);
    resp->status = STATUS_OK;
    resp->extra_u32 = file_id;
    snprintf(resp->message, sizeof(resp->message),
             "Descarcare completa: '%.200s' (%" PRIu64 " B) -> '%.400s' (SHA-256 OK)",
             remote_name, orig_size, save_path);
    return 0;
}

static int file_id_cmd_locked(PcsClient *client, uint8_t opcode,
                              uint32_t file_id, PcsResponse *resp)
{
    uint8_t req[128];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_u32(req, &off, sizeof(req), file_id) != 0) {
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Eroare serializare comanda file_id");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, opcode, req, (uint32_t)off, resp);
    OPENSSL_cleanse(req, sizeof(req));
    return rc;
}

int pcs_cmd_delete(PcsClient *client, uint32_t file_id, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    pthread_mutex_lock(&client->lock);
    int rc = file_id_cmd_locked(client, CMD_DELETE, file_id, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_share(PcsClient *client, uint32_t file_id, const char *target_user,
                  uint8_t perm, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (target_user == NULL) {
        set_resp_error(resp, CMD_SHARE, ERR_BAD_PARAMS,
                       "target_user nu poate fi NULL");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    uint8_t req[256];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_u32(req, &off, sizeof(req), file_id) != 0 ||
        pcsp_buf_put_str(req, &off, sizeof(req), target_user) != 0 ||
        pcsp_buf_put_u8(req, &off, sizeof(req), perm) != 0) {
        pthread_mutex_unlock(&client->lock);
        set_resp_error(resp, CMD_SHARE, ERR_BAD_PARAMS,
                       "Parametri prea lungi pentru CMD_SHARE");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, CMD_SHARE, req,
                                      (uint32_t)off, resp);
    OPENSSL_cleanse(req, sizeof(req));
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_unshare(PcsClient *client, uint32_t file_id,
                    const char *target_user, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (target_user == NULL) {
        set_resp_error(resp, CMD_UNSHARE, ERR_BAD_PARAMS,
                       "target_user nu poate fi NULL");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    uint8_t req[256];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_u32(req, &off, sizeof(req), file_id) != 0 ||
        pcsp_buf_put_str(req, &off, sizeof(req), target_user) != 0) {
        pthread_mutex_unlock(&client->lock);
        set_resp_error(resp, CMD_UNSHARE, ERR_BAD_PARAMS,
                       "Parametri prea lungi pentru CMD_UNSHARE");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, CMD_UNSHARE, req,
                                      (uint32_t)off, resp);
    OPENSSL_cleanse(req, sizeof(req));
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_file_info(PcsClient *client, uint32_t file_id, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    pthread_mutex_lock(&client->lock);
    int rc = file_id_cmd_locked(client, CMD_FILE_INFO, file_id, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_recover(PcsClient *client, uint32_t file_id, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    pthread_mutex_lock(&client->lock);
    int rc = file_id_cmd_locked(client, CMD_RECOVER, file_id, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
}
