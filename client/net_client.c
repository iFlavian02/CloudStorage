#include "client/net_client.h"

#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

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

static void disconnect_locked(PcsClient *client)
{
    if (client->sockfd >= 0) {
        close(client->sockfd);
        client->sockfd = -1;
    }
    client->connected = 0;
    client->authenticated = 0;
    memset(client->username, 0, sizeof(client->username));
    memset(client->token, 0, sizeof(client->token));
}

static int send_and_recv_locked(PcsClient *client, uint8_t opcode,
                                const uint8_t *req_payload, uint32_t req_len,
                                PcspHeader *out_hdr, uint8_t *resp_buf,
                                uint32_t resp_cap, PcsResponse *resp)
{
    init_resp(resp, opcode);

    if (!client->connected || client->sockfd < 0) {
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Clientul nu este conectat la server");
        return -1;
    }

    if (pcsp_send_frame(client->sockfd, opcode, STATUS_OK,
                        req_payload, req_len) != 0) {
        disconnect_locked(client);
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Conexiune pierduta cu serverul");
        return -1;
    }

    if (pcsp_recv_frame(client->sockfd, out_hdr, resp_buf, resp_cap) != 0) {
        disconnect_locked(client);
        set_resp_error(resp, opcode, ERR_INTERNAL,
                       "Conexiune pierduta cu serverul");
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
    client->sockfd = -1;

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
    pcs_client_disconnect(client);
    pthread_mutex_destroy(&client->lock);
}

int pcs_client_connect(PcsClient *client, const char *host, uint16_t port)
{
    if (client == NULL || host == NULL || host[0] == '\0' || port == 0) {
        return -1;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    disconnect_locked(client);

    int fd = -1;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        pthread_mutex_unlock(&client->lock);
        return -1;
    }

    client->sockfd = fd;
    client->connected = 1;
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
        set_resp_error(resp, CMD_REGISTER, ERR_BAD_PARAMS,
                       "Credentiale prea lungi pentru CMD_REGISTER");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    int rc = exchange_text_cmd_locked(client, CMD_REGISTER, req,
                                      (uint32_t)off, resp);
    pthread_mutex_unlock(&client->lock);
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
        set_resp_error(resp, CMD_LOGIN, ERR_BAD_PARAMS,
                       "Credentiale prea lungi pentru CMD_LOGIN");
        return -1;
    }

    uint8_t *resp_buf = malloc(PCSP_MAX_PAYLOAD);
    if (resp_buf == NULL) {
        set_resp_error(resp, CMD_LOGIN, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    PcspHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rc = send_and_recv_locked(client, CMD_LOGIN, req, (uint32_t)req_off,
                                  &hdr, resp_buf, PCSP_MAX_PAYLOAD, resp);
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
    if (rc == 0 && resp->status == STATUS_OK) {
        /* Server closes the TCP connection right after sending logout ACK */
        disconnect_locked(client);
    }
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_list(PcsClient *client, const char *dir_path, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (dir_path == NULL) {
        set_resp_error(resp, CMD_LIST, ERR_BAD_PARAMS,
                       "dir_path nu poate fi NULL");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    uint8_t req[512];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_str(req, &off, sizeof(req), dir_path) != 0) {
        pthread_mutex_unlock(&client->lock);
        set_resp_error(resp, CMD_LIST, ERR_BAD_PARAMS,
                       "dir_path prea lung pentru CMD_LIST");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, CMD_LIST, req,
                                      (uint32_t)off, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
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

int pcs_cmd_upload_init(PcsClient *client, const char *filename,
                        uint64_t file_size, const char *sha256,
                        PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    if (filename == NULL || sha256 == NULL) {
        set_resp_error(resp, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Parametri invalizi pentru CMD_UPLOAD_INIT");
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    int rc = upload_init_locked(client, filename, file_size, sha256,
                                resp, NULL);
    pthread_mutex_unlock(&client->lock);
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

int pcs_cmd_upload_chunk(PcsClient *client, uint32_t transfer_id,
                         uint32_t chunk_idx, const uint8_t *data,
                         uint32_t data_len, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    int rc = upload_chunk_locked(client, transfer_id, chunk_idx,
                                 data, data_len, resp);
    pthread_mutex_unlock(&client->lock);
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

int pcs_cmd_upload_finish(PcsClient *client, uint32_t transfer_id,
                          PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    int rc = upload_finish_locked(client, transfer_id, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_upload_demo(PcsClient *client, const char *filepath,
                        PcsResponse *resp_init, PcsResponse *resp_chunk,
                        PcsResponse *resp_finish)
{
    if (resp_init != NULL) {
        memset(resp_init, 0, sizeof(*resp_init));
    }
    if (resp_chunk != NULL) {
        memset(resp_chunk, 0, sizeof(*resp_chunk));
    }
    if (resp_finish != NULL) {
        memset(resp_finish, 0, sizeof(*resp_finish));
    }

    if (client == NULL || filepath == NULL || filepath[0] == '\0') {
        set_resp_error(resp_init, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Cale fisier invalida");
        return -1;
    }

    struct stat st;
    if (stat(filepath, &st) != 0 || !S_ISREG(st.st_mode)) {
        set_resp_error(resp_init, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Fisier invalid sau inaccesibil");
        return -1;
    }

    const char *slash = strrchr(filepath, '/');
    const char *filename = (slash != NULL) ? (slash + 1) : filepath;

    uint8_t *chunk_buf = malloc(PCSP_CHUNK_SIZE);
    if (chunk_buf == NULL) {
        set_resp_error(resp_init, CMD_UPLOAD_INIT, ERR_INTERNAL,
                       "Eroare alocare memorie");
        return -1;
    }

    FILE *fp = fopen(filepath, "rb");
    if (fp == NULL) {
        free(chunk_buf);
        set_resp_error(resp_init, CMD_UPLOAD_INIT, ERR_BAD_PARAMS,
                       "Nu se poate deschide fisierul");
        return -1;
    }

    size_t bytes_read = fread(chunk_buf, 1, PCSP_CHUNK_SIZE, fp);
    int read_err = ferror(fp);
    fclose(fp);
    if (read_err) {
        free(chunk_buf);
        set_resp_error(resp_init, CMD_UPLOAD_INIT, ERR_INTERNAL,
                       "Eroare la citirea fisierului");
        return -1;
    }

    /* TODO(phase-2): compute real SHA-256 of file */
    static const char placeholder_sha256[65] =
        "0000000000000000000000000000000000000000000000000000000000000000";

    PcsResponse local_init;
    PcsResponse local_chunk;
    PcsResponse local_finish;
    uint32_t chunk_size = PCSP_CHUNK_SIZE;

    pthread_mutex_lock(&client->lock);

    int rc = upload_init_locked(client, filename, (uint64_t)st.st_size,
                                placeholder_sha256, &local_init, &chunk_size);
    if (resp_init != NULL) {
        *resp_init = local_init;
    }
    if (rc != 0 || local_init.status != STATUS_OK) {
        pthread_mutex_unlock(&client->lock);
        free(chunk_buf);
        return -1;
    }

    uint32_t send_len = (uint32_t)bytes_read;
    if (chunk_size > 0 && send_len > chunk_size) {
        send_len = chunk_size;
    }

    rc = upload_chunk_locked(client, local_init.extra_u32, 0,
                             chunk_buf, send_len, &local_chunk);
    if (resp_chunk != NULL) {
        *resp_chunk = local_chunk;
    }
    if (rc != 0 || local_chunk.status != STATUS_OK) {
        pthread_mutex_unlock(&client->lock);
        free(chunk_buf);
        return -1;
    }

    rc = upload_finish_locked(client, local_init.extra_u32, &local_finish);
    if (resp_finish != NULL) {
        *resp_finish = local_finish;
    }

    pthread_mutex_unlock(&client->lock);
    free(chunk_buf);
    return (rc == 0 && local_finish.status == STATUS_OK) ? 0 : -1;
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

    return exchange_text_cmd_locked(client, opcode, req, (uint32_t)off, resp);
}

int pcs_cmd_download_init(PcsClient *client, uint32_t file_id,
                          PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }
    pthread_mutex_lock(&client->lock);
    int rc = file_id_cmd_locked(client, CMD_DOWNLOAD_INIT, file_id, resp);
    pthread_mutex_unlock(&client->lock);
    return rc;
}

int pcs_cmd_download_chunk(PcsClient *client, uint32_t file_id,
                           uint32_t chunk_idx, PcsResponse *resp)
{
    if (client == NULL || resp == NULL) {
        return -1;
    }

    pthread_mutex_lock(&client->lock);
    uint8_t req[128];
    size_t off = 0;
    if (pcsp_buf_put_str(req, &off, sizeof(req), client->token) != 0 ||
        pcsp_buf_put_u32(req, &off, sizeof(req), file_id) != 0 ||
        pcsp_buf_put_u32(req, &off, sizeof(req), chunk_idx) != 0) {
        pthread_mutex_unlock(&client->lock);
        set_resp_error(resp, CMD_DOWNLOAD_CHUNK, ERR_INTERNAL,
                       "Eroare serializare CMD_DOWNLOAD_CHUNK");
        return -1;
    }

    int rc = exchange_text_cmd_locked(client, CMD_DOWNLOAD_CHUNK, req,
                                      (uint32_t)off, resp);
    pthread_mutex_unlock(&client->lock);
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
