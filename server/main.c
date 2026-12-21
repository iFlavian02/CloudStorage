#include "common/crypto.h"
#include "common/transport.h"
#include "server/client_handler.h"
#include "server/db.h"
#include "server/session.h"
#include "server/storage.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define PCS_CERT_PATH       "certs/server.crt"
#define PCS_KEY_PATH        "certs/server.key"
#define PCS_STORAGE_DIR     "storage"
#define PCS_MASTER_KEY_PATH "storage/master.key"
#define PCS_DB_PATH         "storage/pcs.db"

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_running = 1;

static void handle_shutdown_signal(int sig)
{
    (void)sig;
    g_running = 0;
}

void server_log(const char *fmt, ...)
{
    time_t now = time(NULL);
    struct tm tm_now;
    char ts[16];

    if (localtime_r(&now, &tm_now) != NULL) {
        strftime(ts, sizeof(ts), "%H:%M:%S", &tm_now);
    } else {
        snprintf(ts, sizeof(ts), "00:00:00");
    }

    pthread_mutex_lock(&g_log_mutex);
    printf("[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
    pthread_mutex_unlock(&g_log_mutex);
}

static int parse_port(const char *arg, uint16_t *out_port)
{
    if (arg == NULL || *arg == '\0') {
        return -1;
    }

    char *endptr = NULL;
    errno = 0;
    long val = strtol(arg, &endptr, 10);
    if (errno != 0 || endptr == arg || *endptr != '\0' || val < 1 || val > 65535) {
        return -1;
    }

    *out_port = (uint16_t)val;
    return 0;
}

static int install_signal_handlers(void)
{
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("signal(SIGPIPE)");
        return -1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_shutdown_signal;
    sigemptyset(&sa.sa_mask);
    /* No SA_RESTART so blocking accept() returns EINTR on shutdown signal */
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) != 0) {
        perror("sigaction(SIGINT)");
        return -1;
    }
    if (sigaction(SIGTERM, &sa, NULL) != 0) {
        perror("sigaction(SIGTERM)");
        return -1;
    }
    return 0;
}

int main(int argc, char *argv[])
{
    uint16_t port = 8080;

    if (argc > 2) {
        fprintf(stderr, "Utilizare: %s [port]\n", argv[0]);
        return 1;
    }
    if (argc == 2 && parse_port(argv[1], &port) != 0) {
        fprintf(stderr, "Port invalid: '%s' (interval valid: 1..65535)\n", argv[1]);
        return 1;
    }

    if (install_signal_handlers() != 0) {
        return 1;
    }

    ServerState server;
    memset(&server, 0, sizeof(server));
    snprintf(server.storage_dir, sizeof(server.storage_dir), "%s", PCS_STORAGE_DIR);
    snprintf(server.db_path, sizeof(server.db_path), "%s", PCS_DB_PATH);

    server.ssl_ctx = tls_create_server_ctx(PCS_CERT_PATH, PCS_KEY_PATH);
    if (server.ssl_ctx == NULL) {
        fprintf(stderr,
                "Eroare incarcare TLS (%s, %s). Rulati 'make certs' mai intai.\n",
                PCS_CERT_PATH, PCS_KEY_PATH);
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (storage_init(server.storage_dir) != 0) {
        fprintf(stderr, "Eroare initializare storage in '%s'\n", server.storage_dir);
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    if (crypto_load_or_create_key(PCS_MASTER_KEY_PATH, server.master_key) != 0) {
        fprintf(stderr, "Eroare incarcare/generare master key '%s'\n", PCS_MASTER_KEY_PATH);
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    if (db_init(server.db_path) != 0) {
        fprintf(stderr, "Eroare initializare baza de date '%s'\n", server.db_path);
        OPENSSL_cleanse(server.master_key, sizeof(server.master_key));
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        db_close();
        OPENSSL_cleanse(server.master_key, sizeof(server.master_key));
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    int opt = 1;
    if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
        perror("setsockopt(SO_REUSEADDR)");
        close(listen_fd);
        db_close();
        OPENSSL_cleanse(server.master_key, sizeof(server.master_key));
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(listen_fd);
        db_close();
        OPENSSL_cleanse(server.master_key, sizeof(server.master_key));
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    if (listen(listen_fd, 64) != 0) {
        perror("listen");
        close(listen_fd);
        db_close();
        OPENSSL_cleanse(server.master_key, sizeof(server.master_key));
        SSL_CTX_free(server.ssl_ctx);
        return 1;
    }

    server_log("PCSP v1 server (TLS) asculta pe portul %u (db=%s, storage=%s)",
               (unsigned)port, server.db_path, server.storage_dir);

    unsigned long next_client_id = 0;

    while (g_running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(listen_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) {
                if (!g_running) {
                    break;
                }
                continue;
            }
            if (errno == ECONNABORTED || errno == EAGAIN || errno == EWOULDBLOCK) {
                server_log("accept() eroare tranzitorie: %s", strerror(errno));
                continue;
            }
            server_log("accept() esuat: %s", strerror(errno));
            break;
        }

        ClientContext *ctx = calloc(1, sizeof(*ctx));
        if (ctx == NULL) {
            server_log("calloc() esuat pentru ClientContext");
            close(client_fd);
            continue;
        }

        ctx->conn.fd = client_fd;
        ctx->conn.ssl = NULL;
        ctx->server = &server;
        if (inet_ntop(AF_INET, &client_addr.sin_addr, ctx->ip, sizeof(ctx->ip)) == NULL) {
            snprintf(ctx->ip, sizeof(ctx->ip), "unknown");
        }
        ctx->port = ntohs(client_addr.sin_port);
        ctx->client_id = ++next_client_id;

        pthread_t tid;
        int rc = pthread_create(&tid, NULL, client_thread_fn, ctx);
        if (rc != 0) {
            server_log("pthread_create() esuat pentru client #%lu: %s",
                       ctx->client_id, strerror(rc));
            close(ctx->conn.fd);
            free(ctx);
            continue;
        }

        rc = pthread_detach(tid);
        if (rc != 0) {
            server_log("pthread_detach() avertisment pentru client #%lu: %s",
                       ctx->client_id, strerror(rc));
        }
    }

    close(listen_fd);
    session_clear_all();
    db_close();
    SSL_CTX_free(server.ssl_ctx);
    OPENSSL_cleanse(server.master_key, sizeof(server.master_key));
    server_log("PCSP v1 server oprit curat.");
    return 0;
}
