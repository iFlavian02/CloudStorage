#include "common/transport.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <unistd.h>

int pcsp_conn_read_exact(PcspConn *conn, void *buf, size_t len)
{
    if (len == 0) {
        return 0;
    }
    if (conn == NULL || buf == NULL) {
        return -1;
    }

    uint8_t *p = (uint8_t *)buf;
    size_t total = 0;

    if (conn->ssl != NULL) {
        while (total < len) {
            size_t rem = len - total;
            int chunk = (rem > (size_t)INT_MAX) ? INT_MAX : (int)rem;
            int n = SSL_read(conn->ssl, p + total, chunk);
            if (n > 0) {
                total += (size_t)n;
                continue;
            }
            int err = SSL_get_error(conn->ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                continue;
            }
            if (err == SSL_ERROR_SYSCALL && errno == EINTR) {
                continue;
            }
            return -1;
        }
        return 0;
    }

    if (conn->fd < 0) {
        return -1;
    }
    while (total < len) {
        ssize_t n = read(conn->fd, p + total, len - total);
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

int pcsp_conn_write_exact(PcspConn *conn, const void *buf, size_t len)
{
    if (len == 0) {
        return 0;
    }
    if (conn == NULL || buf == NULL) {
        return -1;
    }

    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;

    if (conn->ssl != NULL) {
        while (total < len) {
            size_t rem = len - total;
            int chunk = (rem > (size_t)INT_MAX) ? INT_MAX : (int)rem;
            int n = SSL_write(conn->ssl, p + total, chunk);
            if (n > 0) {
                total += (size_t)n;
                continue;
            }
            int err = SSL_get_error(conn->ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                continue;
            }
            if (err == SSL_ERROR_SYSCALL && errno == EINTR) {
                continue;
            }
            return -1;
        }
        return 0;
    }

    if (conn->fd < 0) {
        return -1;
    }
    while (total < len) {
        ssize_t n = write(conn->fd, p + total, len - total);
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

SSL_CTX *tls_create_server_ctx(const char *cert_path, const char *key_path)
{
    if (cert_path == NULL || key_path == NULL) {
        return NULL;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        return NULL;
    }

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    return ctx;
}

SSL_CTX *tls_create_client_ctx(const char *ca_cert_path)
{
    if (ca_cert_path == NULL) {
        return NULL;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        return NULL;
    }

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    if (SSL_CTX_load_verify_locations(ctx, ca_cert_path, NULL) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}
