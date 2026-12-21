#include "server/storage.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STORAGE_BASE_DIR_MAX 512
#define STORAGE_PATH_MAX     768

static const char *const NODE_DIRS[STORAGE_NUM_NODES] = {
    "node_0",
    "node_1",
    "node_2",
    "node_parity"
};

static char            g_base_dir[STORAGE_BASE_DIR_MAX];
static int             g_initialized = 0;
static pthread_mutex_t g_seq_mutex   = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        g_tmp_seq     = 0;

const char *storage_node_name(int node_idx)
{
    if (node_idx < 0 || node_idx >= STORAGE_NUM_NODES) {
        return NULL;
    }
    return NODE_DIRS[node_idx];
}

static int ensure_dir_0700(const char *path)
{
    if (mkdir(path, 0700) == 0) {
        return 0;
    }
    if (errno == EEXIST) {
        struct stat st;
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
            return 0;
        }
    }
    return -1;
}

static int build_subdir_path(const char *base, const char *sub,
                             char *out, size_t out_cap)
{
    int n;
    if (strcmp(base, "/") == 0) {
        n = snprintf(out, out_cap, "/%s", sub);
    } else {
        n = snprintf(out, out_cap, "%s/%s", base, sub);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return -1;
    }
    return 0;
}

static int build_block_path(uint32_t file_id, int node_idx,
                            char *out, size_t out_cap)
{
    if (node_idx < 0 || node_idx >= STORAGE_NUM_NODES) {
        return -1;
    }
    int n;
    if (strcmp(g_base_dir, "/") == 0) {
        n = snprintf(out, out_cap, "/%s/%" PRIu32 ".blk",
                     NODE_DIRS[node_idx], file_id);
    } else {
        n = snprintf(out, out_cap, "%s/%s/%" PRIu32 ".blk",
                     g_base_dir, NODE_DIRS[node_idx], file_id);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return -1;
    }
    return 0;
}

static uint64_t next_tmp_seq(void)
{
    pthread_mutex_lock(&g_seq_mutex);
    uint64_t seq = ++g_tmp_seq;
    pthread_mutex_unlock(&g_seq_mutex);
    return seq;
}

static int write_block_atomic(uint32_t file_id, int node_idx,
                              const uint8_t *data, size_t len)
{
    char final_path[STORAGE_PATH_MAX];
    char tmp_path[STORAGE_PATH_MAX];

    if (build_block_path(file_id, node_idx, final_path, sizeof(final_path)) != 0) {
        return -1;
    }

    uint64_t seq = next_tmp_seq();
    int n;
    if (strcmp(g_base_dir, "/") == 0) {
        n = snprintf(tmp_path, sizeof(tmp_path),
                     "/tmp/blk_%" PRIu32 "_%d_%ld_%" PRIu64 ".tmp",
                     file_id, node_idx, (long)getpid(), seq);
    } else {
        n = snprintf(tmp_path, sizeof(tmp_path),
                     "%s/tmp/blk_%" PRIu32 "_%d_%ld_%" PRIu64 ".tmp",
                     g_base_dir, file_id, node_idx, (long)getpid(), seq);
    }
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        return -1;
    }

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return -1;
    }

    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, data + written, len - written);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(tmp_path);
            return -1;
        }
        written += (size_t)w;
    }

    if (close(fd) != 0) {
        unlink(tmp_path);
        return -1;
    }

    if (rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        return -1;
    }

    return 0;
}

static int read_block_exact(const char *path, uint8_t *buf, size_t expected_len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)st.st_size != (uint64_t)expected_len) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < expected_len) {
        ssize_t r = read(fd, buf + total, expected_len - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (r == 0) {
            close(fd);
            return -1;
        }
        total += (size_t)r;
    }

    uint8_t extra = 0;
    ssize_t trailing = read(fd, &extra, 1);
    close(fd);

    if (trailing != 0) {
        return -1;
    }
    return 0;
}

int storage_init(const char *base_dir)
{
    if (base_dir == NULL || base_dir[0] == '\0') {
        return -1;
    }

    size_t len = strlen(base_dir);
    while (len > 1 && base_dir[len - 1] == '/') {
        len--;
    }
    if (len >= sizeof(g_base_dir)) {
        return -1;
    }

    char clean_base[STORAGE_BASE_DIR_MAX];
    memcpy(clean_base, base_dir, len);
    clean_base[len] = '\0';

    if (ensure_dir_0700(clean_base) != 0) {
        return -1;
    }

    char sub_path[STORAGE_PATH_MAX];
    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        if (build_subdir_path(clean_base, NODE_DIRS[i],
                              sub_path, sizeof(sub_path)) != 0 ||
            ensure_dir_0700(sub_path) != 0) {
            return -1;
        }
    }

    if (build_subdir_path(clean_base, "tmp", sub_path, sizeof(sub_path)) != 0 ||
        ensure_dir_0700(sub_path) != 0) {
        return -1;
    }

    memcpy(g_base_dir, clean_base, len + 1);
    g_initialized = 1;
    return 0;
}

int storage_save_file(uint32_t file_id, const uint8_t *enc_data, size_t enc_len,
                      StorageBlockMeta *meta_out)
{
    if (!g_initialized || meta_out == NULL) {
        return -1;
    }
    if (enc_len > 0 && enc_data == NULL) {
        return -1;
    }
    if (enc_len > SIZE_MAX - 2u) {
        return -1;
    }

    size_t block_size = (enc_len == 0) ? 1u : (enc_len + 2u) / 3u;
    if (block_size > (size_t)UINT32_MAX || block_size > SIZE_MAX / STORAGE_NUM_NODES) {
        return -1;
    }

    uint8_t *slab = calloc(STORAGE_NUM_NODES, block_size);
    if (slab == NULL) {
        return -1;
    }

    uint8_t *blocks[STORAGE_NUM_NODES];
    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        blocks[i] = slab + (size_t)i * block_size;
    }

    for (int i = 0; i < STORAGE_DATA_NODES; i++) {
        size_t off = (size_t)i * block_size;
        if (off < enc_len) {
            size_t to_copy = enc_len - off;
            if (to_copy > block_size) {
                to_copy = block_size;
            }
            memcpy(blocks[i], enc_data + off, to_copy);
        }
    }

    for (size_t j = 0; j < block_size; j++) {
        blocks[STORAGE_PARITY_NODE][j] =
            (uint8_t)(blocks[0][j] ^ blocks[1][j] ^ blocks[2][j]);
    }

    StorageBlockMeta tmp_meta;
    memset(&tmp_meta, 0, sizeof(tmp_meta));
    tmp_meta.block_size = (uint32_t)block_size;

    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        if (crypto_sha256_buf(blocks[i], block_size, tmp_meta.hash[i]) != 0) {
            free(slab);
            return -1;
        }
    }

    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        if (write_block_atomic(file_id, i, blocks[i], block_size) != 0) {
            storage_delete_file(file_id);
            free(slab);
            return -1;
        }
    }

    free(slab);
    *meta_out = tmp_meta;
    return 0;
}

int storage_verify_file(uint32_t file_id, const StorageBlockMeta *meta,
                        StorageHealth *out_health)
{
    if (!g_initialized || meta == NULL || meta->block_size == 0 || out_health == NULL) {
        return -1;
    }

    StorageHealth health;
    health.valid_count    = 0;
    health.corrupt_mask   = 0;
    health.recovered_node = -1;

    char path[STORAGE_PATH_MAX];
    char actual_hash[CRYPTO_SHA256_HEX];

    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        int ok = 0;
        if (build_block_path(file_id, i, path, sizeof(path)) == 0) {
            struct stat st;
            if (stat(path, &st) == 0 &&
                S_ISREG(st.st_mode) &&
                st.st_size >= 0 &&
                (uint64_t)st.st_size == (uint64_t)meta->block_size &&
                crypto_sha256_file(path, actual_hash) == 0 &&
                strcmp(actual_hash, meta->hash[i]) == 0) {
                ok = 1;
            }
        }

        if (ok) {
            health.valid_count++;
        } else {
            health.corrupt_mask |= (uint8_t)(1u << i);
        }
    }

    *out_health = health;
    return 0;
}

int storage_recover_file(uint32_t file_id, const StorageBlockMeta *meta,
                         StorageHealth *out_health)
{
    if (!g_initialized || meta == NULL || meta->block_size == 0) {
        return -1;
    }

    StorageHealth health;
    if (storage_verify_file(file_id, meta, &health) != 0) {
        return -1;
    }

    if (health.corrupt_mask == 0) {
        if (out_health != NULL) {
            *out_health = health;
        }
        return 0;
    }

    int corrupt_count = STORAGE_NUM_NODES - (int)health.valid_count;
    if (corrupt_count >= 2) {
        if (out_health != NULL) {
            *out_health = health;
        }
        return -1;
    }

    int target_node = -1;
    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        if ((health.corrupt_mask & (uint8_t)(1u << i)) != 0) {
            target_node = i;
            break;
        }
    }
    if (target_node < 0) {
        if (out_health != NULL) {
            *out_health = health;
        }
        return -1;
    }

    size_t block_size = (size_t)meta->block_size;
    uint8_t *reconstructed = calloc(1, block_size);
    uint8_t *tmp_blk       = malloc(block_size);
    if (reconstructed == NULL || tmp_blk == NULL) {
        free(reconstructed);
        free(tmp_blk);
        if (out_health != NULL) {
            *out_health = health;
        }
        return -1;
    }

    char path[STORAGE_PATH_MAX];
    char actual_hash[CRYPTO_SHA256_HEX];
    int ok = 1;

    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        if (i == target_node) {
            continue;
        }
        if (build_block_path(file_id, i, path, sizeof(path)) != 0 ||
            read_block_exact(path, tmp_blk, block_size) != 0 ||
            crypto_sha256_buf(tmp_blk, block_size, actual_hash) != 0 ||
            strcmp(actual_hash, meta->hash[i]) != 0) {
            ok = 0;
            break;
        }
        for (size_t j = 0; j < block_size; j++) {
            reconstructed[j] ^= tmp_blk[j];
        }
    }

    if (ok) {
        if (crypto_sha256_buf(reconstructed, block_size, actual_hash) != 0 ||
            strcmp(actual_hash, meta->hash[target_node]) != 0 ||
            write_block_atomic(file_id, target_node, reconstructed, block_size) != 0) {
            ok = 0;
        }
    }

    free(tmp_blk);
    free(reconstructed);

    if (!ok) {
        if (out_health != NULL) {
            *out_health = health;
        }
        return -1;
    }

    health.valid_count    = STORAGE_NUM_NODES;
    health.corrupt_mask   = 0;
    health.recovered_node = target_node;
    if (out_health != NULL) {
        *out_health = health;
    }
    return 1;
}

int storage_load_file(uint32_t file_id, const StorageBlockMeta *meta,
                      size_t enc_len, uint8_t **out_buf)
{
    if (!g_initialized || meta == NULL || meta->block_size == 0 || out_buf == NULL) {
        return -1;
    }
    *out_buf = NULL;

    size_t block_size = (size_t)meta->block_size;
    if (block_size > SIZE_MAX / STORAGE_DATA_NODES ||
        enc_len > block_size * STORAGE_DATA_NODES) {
        return -1;
    }

    StorageHealth health;
    if (storage_verify_file(file_id, meta, &health) != 0) {
        return -1;
    }

    if (health.corrupt_mask != 0) {
        if (storage_recover_file(file_id, meta, &health) < 0) {
            return -1;
        }
    }

    uint8_t *buf = malloc(enc_len > 0 ? enc_len : 1u);
    if (buf == NULL) {
        return -1;
    }
    if (enc_len == 0) {
        buf[0] = 0;
        *out_buf = buf;
        return 0;
    }

    uint8_t *tmp_blk = malloc(block_size);
    if (tmp_blk == NULL) {
        free(buf);
        return -1;
    }

    char path[STORAGE_PATH_MAX];
    char actual_hash[CRYPTO_SHA256_HEX];
    int ok = 1;

    for (int i = 0; i < STORAGE_DATA_NODES; i++) {
        if (build_block_path(file_id, i, path, sizeof(path)) != 0 ||
            read_block_exact(path, tmp_blk, block_size) != 0 ||
            crypto_sha256_buf(tmp_blk, block_size, actual_hash) != 0 ||
            strcmp(actual_hash, meta->hash[i]) != 0) {
            ok = 0;
            break;
        }
        size_t off = (size_t)i * block_size;
        if (off < enc_len) {
            size_t to_copy = enc_len - off;
            if (to_copy > block_size) {
                to_copy = block_size;
            }
            memcpy(buf + off, tmp_blk, to_copy);
        }
    }

    free(tmp_blk);

    if (!ok) {
        free(buf);
        return -1;
    }

    *out_buf = buf;
    return 0;
}

int storage_delete_file(uint32_t file_id)
{
    if (!g_initialized) {
        return -1;
    }

    char path[STORAGE_PATH_MAX];
    int rc = 0;

    for (int i = 0; i < STORAGE_NUM_NODES; i++) {
        if (build_block_path(file_id, i, path, sizeof(path)) != 0) {
            rc = -1;
            continue;
        }
        if (unlink(path) != 0 && errno != ENOENT) {
            rc = -1;
        }
    }

    return rc;
}
