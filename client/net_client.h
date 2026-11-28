#ifndef PCS_NET_CLIENT_H
#define PCS_NET_CLIENT_H

#include "common/protocol.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define PCS_PERM_READ 1
#define PCS_PERM_RW   2

typedef struct {
    int sockfd;
    int connected;
    int authenticated;
    char username[64];
    char token[65];
    pthread_mutex_t lock;
} PcsClient;

typedef struct {
    uint16_t status;
    uint8_t req_opcode;
    char message[1024];
    uint32_t extra_u32;
} PcsResponse;

/* Lifecycle and connection management */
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
int pcs_cmd_list(PcsClient *client, const char *dir_path, PcsResponse *resp);

int pcs_cmd_upload_init(PcsClient *client, const char *filename,
                        uint64_t file_size, const char *sha256,
                        PcsResponse *resp);
int pcs_cmd_upload_chunk(PcsClient *client, uint32_t transfer_id,
                         uint32_t chunk_idx, const uint8_t *data,
                         uint32_t data_len, PcsResponse *resp);
int pcs_cmd_upload_finish(PcsClient *client, uint32_t transfer_id,
                          PcsResponse *resp);
int pcs_cmd_upload_demo(PcsClient *client, const char *filepath,
                        PcsResponse *resp_init, PcsResponse *resp_chunk,
                        PcsResponse *resp_finish);

int pcs_cmd_download_init(PcsClient *client, uint32_t file_id,
                          PcsResponse *resp);
int pcs_cmd_download_chunk(PcsClient *client, uint32_t file_id,
                           uint32_t chunk_idx, PcsResponse *resp);
int pcs_cmd_delete(PcsClient *client, uint32_t file_id, PcsResponse *resp);
int pcs_cmd_share(PcsClient *client, uint32_t file_id, const char *target_user,
                  uint8_t perm, PcsResponse *resp);
int pcs_cmd_unshare(PcsClient *client, uint32_t file_id,
                    const char *target_user, PcsResponse *resp);
int pcs_cmd_file_info(PcsClient *client, uint32_t file_id, PcsResponse *resp);
int pcs_cmd_recover(PcsClient *client, uint32_t file_id, PcsResponse *resp);

#endif
