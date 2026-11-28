#ifndef PCS_SESSION_H
#define PCS_SESSION_H

#include <netinet/in.h>
#include <stdint.h>

typedef struct {
    int           fd;
    char          ip[INET_ADDRSTRLEN];
    uint16_t      port;
    unsigned long client_id;

    /* Session state */
    int  authenticated;
    char username[64];
    char session_token[65];

    /* Simulated upload transfer state */
    int      active_upload;
    uint32_t current_transfer_id;
    char     current_filename[256];
    uint64_t expected_size;
} ClientContext;

#endif
