#ifndef PCSP_PROTOCOL_H
#define PCSP_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#include "common/transport.h"

#define PCSP_VERSION       0x01
#define PCSP_HEADER_SIZE   8
#define PCSP_MAX_PAYLOAD   65536
#define PCSP_CHUNK_SIZE    32768
#define PCSP_TOKEN_LEN     32

typedef enum {
    CMD_REGISTER       = 0x01,
    CMD_LOGIN          = 0x02,
    CMD_LOGOUT         = 0x03,
    CMD_LIST           = 0x04,
    CMD_UPLOAD_INIT    = 0x05,
    CMD_UPLOAD_CHUNK   = 0x06,
    CMD_UPLOAD_FINISH  = 0x07,
    CMD_DOWNLOAD_INIT  = 0x08,
    CMD_DOWNLOAD_CHUNK = 0x09,
    CMD_DELETE         = 0x0A,
    CMD_SHARE          = 0x0B,
    CMD_UNSHARE        = 0x0C,
    CMD_FILE_INFO      = 0x0D,
    CMD_RECOVER        = 0x0E,
    CMD_PING           = 0x0F,
    RESP_GENERIC       = 0x80
} PcspOpcode;

typedef enum {
    STATUS_OK             = 0x0000,
    ERR_INVALID_VERSION   = 0x0100,
    ERR_UNKNOWN_OPCODE    = 0x0101,
    ERR_BAD_PARAMS        = 0x0102,
    ERR_PAYLOAD_TOO_LARGE = 0x0103,
    ERR_UNAUTHORIZED      = 0x0200,
    ERR_FORBIDDEN         = 0x0201,
    ERR_AUTH_FAILED       = 0x0202,
    ERR_NOT_FOUND         = 0x0300,
    ERR_INTEGRITY_FAILED  = 0x0301,
    ERR_INTERNAL          = 0x0500
} PcspStatus;

typedef struct {
    uint8_t  version;
    uint8_t  opcode;
    uint16_t status;
    uint32_t payload_len;
} PcspHeader;

/* Helper-e pentru logging */
const char *pcsp_opcode_name(uint8_t op);
const char *pcsp_status_name(uint16_t st);

/* Transport framing (trateaza citiri/scrieri partiale, EINTR si TLS) */
int pcsp_read_exact(int fd, void *buf, size_t len);
int pcsp_write_exact(int fd, const void *buf, size_t len);
int pcsp_send_frame(PcspConn *conn, uint8_t opcode, uint16_t status,
                    const uint8_t *payload, uint32_t payload_len);
int pcsp_recv_frame(PcspConn *conn, PcspHeader *hdr, uint8_t *payload_buf,
                    uint32_t max_buf_len);

/* Serializare / deserializare campuri length-prefixed */
int pcsp_buf_put_str(uint8_t *buf, size_t *offset, size_t cap, const char *str);
int pcsp_buf_get_str(const uint8_t *buf, size_t *offset, size_t len,
                     char *out, size_t out_cap);
int pcsp_buf_put_u8(uint8_t *buf, size_t *offset, size_t cap, uint8_t val);
int pcsp_buf_get_u8(const uint8_t *buf, size_t *offset, size_t len, uint8_t *val);
int pcsp_buf_put_u32(uint8_t *buf, size_t *offset, size_t cap, uint32_t val);
int pcsp_buf_get_u32(const uint8_t *buf, size_t *offset, size_t len, uint32_t *val);
int pcsp_buf_put_u64(uint8_t *buf, size_t *offset, size_t cap, uint64_t val);
int pcsp_buf_get_u64(const uint8_t *buf, size_t *offset, size_t len, uint64_t *val);
int pcsp_buf_put_bytes(uint8_t *buf, size_t *offset, size_t cap,
                       const uint8_t *data, uint32_t data_len);
int pcsp_buf_get_bytes(const uint8_t *buf, size_t *offset, size_t len,
                       uint8_t *out, size_t out_cap, uint32_t *out_len);

#endif
