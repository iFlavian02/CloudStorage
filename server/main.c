#include "server/client_handler.h"
#include "server/session.h"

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

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
        perror("setsockopt(SO_REUSEADDR)");
        close(listen_fd);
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
        return 1;
    }

    if (listen(listen_fd, 64) != 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    server_log("PCSP v1 server asculta pe portul %u", (unsigned)port);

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

        ctx->fd = client_fd;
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
            close(ctx->fd);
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
    server_log("PCSP v1 server oprit curat.");
    return 0;
}
