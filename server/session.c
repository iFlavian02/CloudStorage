#include "server/session.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>

typedef struct SessionEntry {
    char                 token[PCSP_TOKEN_LEN + 1];
    uint32_t             user_id;
    char                 username[DB_USERNAME_MAX];
    struct SessionEntry *next;
} SessionEntry;

static pthread_mutex_t g_session_mutex = PTHREAD_MUTEX_INITIALIZER;
static SessionEntry   *g_sessions      = NULL;

static int token_exists_locked(const char *token)
{
    for (SessionEntry *it = g_sessions; it != NULL; it = it->next) {
        if (CRYPTO_memcmp(it->token, token, PCSP_TOKEN_LEN) == 0) {
            return 1;
        }
    }
    return 0;
}

int session_create(uint32_t user_id, const char *username,
                   char out_token[PCSP_TOKEN_LEN + 1])
{
    if (user_id == 0 || username == NULL || username[0] == '\0' ||
        strlen(username) >= DB_USERNAME_MAX || out_token == NULL) {
        return -1;
    }

    SessionEntry *entry = calloc(1, sizeof(*entry));
    if (entry == NULL) {
        return -1;
    }

    pthread_mutex_lock(&g_session_mutex);

    int generated = 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        if (crypto_random_hex(entry->token, PCSP_TOKEN_LEN / 2) != 0) {
            break;
        }
        if (!token_exists_locked(entry->token)) {
            generated = 1;
            break;
        }
    }

    if (!generated) {
        pthread_mutex_unlock(&g_session_mutex);
        OPENSSL_cleanse(entry, sizeof(*entry));
        free(entry);
        return -1;
    }

    entry->user_id = user_id;
    snprintf(entry->username, sizeof(entry->username), "%s", username);
    entry->next = g_sessions;
    g_sessions = entry;

    memcpy(out_token, entry->token, PCSP_TOKEN_LEN + 1);
    pthread_mutex_unlock(&g_session_mutex);
    return 0;
}

int session_lookup(const char *token, uint32_t *out_user_id,
                   char out_username[DB_USERNAME_MAX])
{
    if (token == NULL || strlen(token) != PCSP_TOKEN_LEN) {
        return -1;
    }

    pthread_mutex_lock(&g_session_mutex);
    for (SessionEntry *it = g_sessions; it != NULL; it = it->next) {
        if (CRYPTO_memcmp(it->token, token, PCSP_TOKEN_LEN) == 0) {
            if (out_user_id != NULL) {
                *out_user_id = it->user_id;
            }
            if (out_username != NULL) {
                memcpy(out_username, it->username, DB_USERNAME_MAX);
            }
            pthread_mutex_unlock(&g_session_mutex);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_session_mutex);
    return -1;
}

int session_remove(const char *token)
{
    if (token == NULL || strlen(token) != PCSP_TOKEN_LEN) {
        return -1;
    }

    pthread_mutex_lock(&g_session_mutex);
    SessionEntry **pp = &g_sessions;
    while (*pp != NULL) {
        SessionEntry *cur = *pp;
        if (CRYPTO_memcmp(cur->token, token, PCSP_TOKEN_LEN) == 0) {
            *pp = cur->next;
            pthread_mutex_unlock(&g_session_mutex);
            OPENSSL_cleanse(cur, sizeof(*cur));
            free(cur);
            return 0;
        }
        pp = &cur->next;
    }
    pthread_mutex_unlock(&g_session_mutex);
    return -1;
}

void session_clear_all(void)
{
    pthread_mutex_lock(&g_session_mutex);
    SessionEntry *cur = g_sessions;
    g_sessions = NULL;
    pthread_mutex_unlock(&g_session_mutex);

    while (cur != NULL) {
        SessionEntry *next = cur->next;
        OPENSSL_cleanse(cur, sizeof(*cur));
        free(cur);
        cur = next;
    }
}
