#ifndef PCS_NET_CLIENT_H
#define PCS_NET_CLIENT_H

#include "common/protocol.h"
#include "common/transport.h"

#include <openssl/ssl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define PCS_PERM_READ  1
#define PCS_PERM_RW    2
#define PCS_PERM_OWNER 3

typedef struct {
    PcspConn        conn;
    SSL_CTX        *ssl_ctx;
    int             connected;
    int             authenticated;
    char            username[64];
    char            token[65];
    char            last_error[512];
    pthread_mutex_t lock;
} PcsClient;

typedef struct {
    uint32_t file_id;
    char     filename[256];
    uint64_t size;
    char     owner[64];
    uint8_t  perm;
    uint8_t  healthy_blocks;
} PcsFileEntry;

typedef struct {
    uint16_t status;
    uint8_t  req_opcode;
    char     message[1024];
    uint32_t extra_u32;
} PcsResponse;

typedef void (*PcsProgressCb)(uint64_t done_bytes, uint64_t total_bytes,
                              void *user_data);

/* Lifecycle and TLS connection management */
int pcs_client_init(PcsClient *client);
void pcs_client_destroy(PcsClient *client);
int pcs_client_connect(PcsClient *client, const char *host, uint16_t port);
void pcs_client_disconnect(PcsClient *client);

/* PCSP v1 commands (all thread-safe via client->lock) */
int pcs_cmd_ping(PcsClient *client, PcsResponse *resp);
int pcs_cmd_register(PcsClient *client, const char *username,
                     const char *password, PcsResponse *resp);
int pcs_cmd_login(PcsClient *client, const char *username,
                  const char *password, PcsResponse *resp);
int pcs_cmd_logout(PcsClient *client, PcsResponse *resp);
int pcs_cmd_list(PcsClient *client, const char *dir_path,
                 PcsFileEntry **out_entries, size_t *out_count,
                 PcsResponse *resp);

/* Full multi-chunk file upload & download over TLS with SHA-256 verification */
int pcs_upload_file(PcsClient *client, const char *local_path,
                    PcsProgressCb progress_cb, void *user_data,
                    PcsResponse *resp);
int pcs_download_file(PcsClient *client, uint32_t file_id,
                      const char *save_path,
                      PcsProgressCb progress_cb, void *user_data,
                      PcsResponse *resp);

int pcs_cmd_delete(PcsClient *client, uint32_t file_id, PcsResponse *resp);
int pcs_cmd_share(PcsClient *client, uint32_t file_id, const char *target_user,
                  uint8_t perm, PcsResponse *resp);
int pcs_cmd_unshare(PcsClient *client, uint32_t file_id,
                    const char *target_user, PcsResponse *resp);
int pcs_cmd_file_info(PcsClient *client, uint32_t file_id, PcsResponse *resp);
int pcs_cmd_recover(PcsClient *client, uint32_t file_id, PcsResponse *resp);

#endif
