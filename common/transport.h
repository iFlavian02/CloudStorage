#ifndef PCSP_TRANSPORT_H
#define PCSP_TRANSPORT_H

#include <stddef.h>
#include <openssl/ssl.h>

typedef struct {
    int  fd;
    SSL *ssl;
} PcspConn;

/* Read/write exact byte counts over TLS (when conn->ssl != NULL) or raw fd.
 * Returns 0 on success, -1 on error or premature EOF. */
int pcsp_conn_read_exact(PcspConn *conn, void *buf, size_t len);
int pcsp_conn_write_exact(PcspConn *conn, const void *buf, size_t len);

/* Create a TLS server SSL_CTX enforcing >= TLS 1.2 with cert_path and key_path. */
SSL_CTX *tls_create_server_ctx(const char *cert_path, const char *key_path);

/* Create a TLS client SSL_CTX enforcing >= TLS 1.2 trusting ca_cert_path. */
SSL_CTX *tls_create_client_ctx(const char *ca_cert_path);

#endif
