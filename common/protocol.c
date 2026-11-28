#include "common/protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

const char *pcsp_opcode_name(uint8_t op)
{
    switch (op) {
    case CMD_REGISTER:       return "CMD_REGISTER";
    case CMD_LOGIN:          return "CMD_LOGIN";
    case CMD_LOGOUT:         return "CMD_LOGOUT";
    case CMD_LIST:           return "CMD_LIST";
    case CMD_UPLOAD_INIT:    return "CMD_UPLOAD_INIT";
    case CMD_UPLOAD_CHUNK:   return "CMD_UPLOAD_CHUNK";
    case CMD_UPLOAD_FINISH:  return "CMD_UPLOAD_FINISH";
    case CMD_DOWNLOAD_INIT:  return "CMD_DOWNLOAD_INIT";
    case CMD_DOWNLOAD_CHUNK: return "CMD_DOWNLOAD_CHUNK";
    case CMD_DELETE:         return "CMD_DELETE";
    case CMD_SHARE:          return "CMD_SHARE";
    case CMD_UNSHARE:        return "CMD_UNSHARE";
    case CMD_FILE_INFO:      return "CMD_FILE_INFO";
    case CMD_RECOVER:        return "CMD_RECOVER";
    case CMD_PING:           return "CMD_PING";
    case RESP_GENERIC:       return "RESP_GENERIC";
    default:                 return "UNKNOWN_OPCODE";
    }
}

const char *pcsp_status_name(uint16_t st)
{
    switch (st) {
    case STATUS_OK:             return "STATUS_OK";
    case ERR_INVALID_VERSION:   return "ERR_INVALID_VERSION";
    case ERR_UNKNOWN_OPCODE:    return "ERR_UNKNOWN_OPCODE";
    case ERR_BAD_PARAMS:        return "ERR_BAD_PARAMS";
    case ERR_PAYLOAD_TOO_LARGE: return "ERR_PAYLOAD_TOO_LARGE";
    case ERR_UNAUTHORIZED:      return "ERR_UNAUTHORIZED";
    case ERR_FORBIDDEN:         return "ERR_FORBIDDEN";
    case ERR_AUTH_FAILED:       return "ERR_AUTH_FAILED";
    case ERR_NOT_FOUND:         return "ERR_NOT_FOUND";
    case ERR_INTEGRITY_FAILED:  return "ERR_INTEGRITY_FAILED";
    case ERR_INTERNAL:          return "ERR_INTERNAL";
    default:                    return "UNKNOWN_STATUS";
    }
}

int pcsp_read_exact(int fd, void *buf, size_t len)
{
    if (len == 0) {
        return 0;
    }
    if (fd < 0 || buf == NULL) {
        return -1;
    }

    uint8_t *p = (uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, p + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        total += (size_t)n;
    }
    return 0;
}

int pcsp_write_exact(int fd, const void *buf, size_t len)
{
    if (len == 0) {
        return 0;
    }
    if (fd < 0 || buf == NULL) {
        return -1;
    }

    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, p + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        total += (size_t)n;
    }
    return 0;
}

int pcsp_send_frame(int fd, uint8_t opcode, uint16_t status,
                    const uint8_t *payload, uint32_t payload_len)
{
    if (fd < 0 || payload_len > PCSP_MAX_PAYLOAD ||
        (payload_len > 0 && payload == NULL)) {
        return -1;
    }

    uint8_t header_buf[PCSP_HEADER_SIZE];
    header_buf[0] = (uint8_t)PCSP_VERSION;
    header_buf[1] = opcode;

    uint16_t net_status = htons(status);
    memcpy(header_buf + 2, &net_status, 2);

    uint32_t net_len = htonl(payload_len);
    memcpy(header_buf + 4, &net_len, 4);

    if (pcsp_write_exact(fd, header_buf, PCSP_HEADER_SIZE) != 0) {
        return -1;
    }
    if (payload_len > 0 && pcsp_write_exact(fd, payload, payload_len) != 0) {
        return -1;
    }
    return 0;
}

int pcsp_recv_frame(int fd, PcspHeader *hdr, uint8_t *payload_buf,
                    uint32_t max_buf_len)
{
    if (fd < 0 || hdr == NULL) {
        return -1;
    }

    uint8_t header_buf[PCSP_HEADER_SIZE];
    if (pcsp_read_exact(fd, header_buf, PCSP_HEADER_SIZE) != 0) {
        return -1;
    }

    hdr->version = header_buf[0];
    hdr->opcode = header_buf[1];

    uint16_t net_status;
    memcpy(&net_status, header_buf + 2, 2);
    hdr->status = ntohs(net_status);

    uint32_t net_len;
    memcpy(&net_len, header_buf + 4, 4);
    hdr->payload_len = ntohl(net_len);

    if (hdr->payload_len > PCSP_MAX_PAYLOAD || hdr->payload_len > max_buf_len) {
        return -1;
    }
    if (hdr->payload_len > 0) {
        if (payload_buf == NULL) {
            return -1;
        }
        if (pcsp_read_exact(fd, payload_buf, hdr->payload_len) != 0) {
            return -1;
        }
    }
    return 0;
}

int pcsp_buf_put_str(uint8_t *buf, size_t *offset, size_t cap, const char *str)
{
    if (buf == NULL || offset == NULL || str == NULL || *offset > cap) {
        return -1;
    }

    size_t slen = strlen(str);
    if (slen > UINT16_MAX) {
        return -1;
    }
    if (cap - *offset < 2 || cap - *offset - 2 < slen) {
        return -1;
    }

    uint16_t net_len = htons((uint16_t)slen);
    memcpy(buf + *offset, &net_len, 2);
    if (slen > 0) {
        memcpy(buf + *offset + 2, str, slen);
    }
    *offset += 2 + slen;
    return 0;
}

int pcsp_buf_get_str(const uint8_t *buf, size_t *offset, size_t len,
                     char *out, size_t out_cap)
{
    if (buf == NULL || offset == NULL || out == NULL || out_cap == 0 ||
        *offset > len) {
        return -1;
    }
    if (len - *offset < 2) {
        return -1;
    }

    uint16_t net_len;
    memcpy(&net_len, buf + *offset, 2);
    uint16_t slen = ntohs(net_len);

    if (len - *offset - 2 < (size_t)slen) {
        return -1;
    }
    if ((size_t)slen + 1 > out_cap) {
        return -1;
    }
    if (slen > 0 && memchr(buf + *offset + 2, '\0', slen) != NULL) {
        return -1;
    }
    if (slen > 0) {
        memcpy(out, buf + *offset + 2, slen);
    }
    out[slen] = '\0';
    *offset += 2 + (size_t)slen;
    return 0;
}

int pcsp_buf_put_u8(uint8_t *buf, size_t *offset, size_t cap, uint8_t val)
{
    if (buf == NULL || offset == NULL || *offset > cap || cap - *offset < 1) {
        return -1;
    }
    buf[*offset] = val;
    *offset += 1;
    return 0;
}

int pcsp_buf_get_u8(const uint8_t *buf, size_t *offset, size_t len, uint8_t *val)
{
    if (buf == NULL || offset == NULL || val == NULL || *offset > len ||
        len - *offset < 1) {
        return -1;
    }
    *val = buf[*offset];
    *offset += 1;
    return 0;
}

int pcsp_buf_put_u32(uint8_t *buf, size_t *offset, size_t cap, uint32_t val)
{
    if (buf == NULL || offset == NULL || *offset > cap || cap - *offset < 4) {
        return -1;
    }
    uint32_t net = htonl(val);
    memcpy(buf + *offset, &net, 4);
    *offset += 4;
    return 0;
}

int pcsp_buf_get_u32(const uint8_t *buf, size_t *offset, size_t len, uint32_t *val)
{
    if (buf == NULL || offset == NULL || val == NULL || *offset > len ||
        len - *offset < 4) {
        return -1;
    }
    uint32_t net;
    memcpy(&net, buf + *offset, 4);
    *val = ntohl(net);
    *offset += 4;
    return 0;
}

int pcsp_buf_put_u64(uint8_t *buf, size_t *offset, size_t cap, uint64_t val)
{
    if (buf == NULL || offset == NULL || *offset > cap || cap - *offset < 8) {
        return -1;
    }
    for (size_t i = 0; i < 8; i++) {
        buf[*offset + i] = (uint8_t)((val >> ((7 - i) * 8)) & 0xFFu);
    }
    *offset += 8;
    return 0;
}

int pcsp_buf_get_u64(const uint8_t *buf, size_t *offset, size_t len, uint64_t *val)
{
    if (buf == NULL || offset == NULL || val == NULL || *offset > len ||
        len - *offset < 8) {
        return -1;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < 8; i++) {
        v = (v << 8) | (uint64_t)buf[*offset + i];
    }
    *val = v;
    *offset += 8;
    return 0;
}

int pcsp_buf_put_bytes(uint8_t *buf, size_t *offset, size_t cap,
                       const uint8_t *data, uint32_t data_len)
{
    if (buf == NULL || offset == NULL || *offset > cap) {
        return -1;
    }
    if (data_len > 0 && data == NULL) {
        return -1;
    }
    if (cap - *offset < 4 || cap - *offset - 4 < (size_t)data_len) {
        return -1;
    }

    uint32_t net_len = htonl(data_len);
    memcpy(buf + *offset, &net_len, 4);
    if (data_len > 0) {
        memcpy(buf + *offset + 4, data, data_len);
    }
    *offset += 4 + (size_t)data_len;
    return 0;
}

int pcsp_buf_get_bytes(const uint8_t *buf, size_t *offset, size_t len,
                       uint8_t *out, size_t out_cap, uint32_t *out_len)
{
    if (buf == NULL || offset == NULL || out_len == NULL || *offset > len) {
        return -1;
    }
    if (len - *offset < 4) {
        return -1;
    }

    uint32_t net_len;
    memcpy(&net_len, buf + *offset, 4);
    uint32_t n = ntohl(net_len);

    if (len - *offset - 4 < (size_t)n) {
        return -1;
    }
    if ((size_t)n > out_cap) {
        return -1;
    }
    if (n > 0 && out == NULL) {
        return -1;
    }
    if (n > 0) {
        memcpy(out, buf + *offset + 4, n);
    }
    *out_len = n;
    *offset += 4 + (size_t)n;
    return 0;
}
