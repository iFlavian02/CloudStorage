#include "server/storage.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TEST_STORAGE_DIR "/tmp/test_pcs_storage"

static void remove_dir_contents(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (d == NULL) {
        return;
    }
    struct dirent *ent;
    char child[512];
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        snprintf(child, sizeof(child), "%s/%s", dir_path, ent->d_name);
        unlink(child);
    }
    closedir(d);
}

static void cleanup_storage_dir(void)
{
    static const char *const subdirs[] = {
        "node_0", "node_1", "node_2", "node_parity", "tmp"
    };
    char path[512];
    for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", TEST_STORAGE_DIR, subdirs[i]);
        remove_dir_contents(path);
        rmdir(path);
    }
    rmdir(TEST_STORAGE_DIR);
}

static void block_path(uint32_t file_id, int node_idx, char *out, size_t cap)
{
    const char *name = storage_node_name(node_idx);
    assert(name != NULL);
    snprintf(out, cap, "%s/%s/%" PRIu32 ".blk", TEST_STORAGE_DIR, name, file_id);
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)((seed + i * 31u + (i >> 5)) & 0xFFu);
    }
}

static void corrupt_byte_in_file(const char *path, size_t offset)
{
    FILE *fp = fopen(path, "r+b");
    assert(fp != NULL);
    assert(fseek(fp, (long)offset, SEEK_SET) == 0);
    int c = fgetc(fp);
    assert(c != EOF);
    assert(fseek(fp, (long)offset, SEEK_SET) == 0);
    assert(fputc((c ^ 0xA5) & 0xFF, fp) != EOF);
    assert(fclose(fp) == 0);
}

static void truncate_file(const char *path, off_t new_size)
{
    assert(truncate(path, new_size) == 0);
}

static void test_init_and_dirs(void)
{
    assert(storage_init(NULL) == -1);
    assert(storage_init("") == -1);
    assert(storage_init(TEST_STORAGE_DIR) == 0);

    /* Re-running init on existing directory must succeed */
    assert(storage_init(TEST_STORAGE_DIR) == 0);

    static const char *const subdirs[] = {
        "node_0", "node_1", "node_2", "node_parity", "tmp"
    };
    char path[512];
    for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", TEST_STORAGE_DIR, subdirs[i]);
        struct stat st;
        assert(stat(path, &st) == 0);
        assert(S_ISDIR(st.st_mode));
        assert((st.st_mode & 0777) == 0700);
    }
}

static void test_main_xor_flow(void)
{
    const uint32_t file_id = 42;
    const size_t data_len = 100000; /* non-multiple of 3 -> block_size = 33334 */
    uint8_t *orig = malloc(data_len);
    assert(orig != NULL);
    fill_pattern(orig, data_len, 0x37);

    StorageBlockMeta meta;
    assert(storage_save_file(file_id, orig, data_len, &meta) == 0);
    assert(meta.block_size == (uint32_t)((data_len + 2) / 3));

    /* Verify 4/4 healthy */
    StorageHealth health;
    assert(storage_verify_file(file_id, &meta, &health) == 0);
    assert(health.valid_count == 4);
    assert(health.corrupt_mask == 0);

    /* Recover on healthy file returns 0 (nothing to repair) */
    assert(storage_recover_file(file_id, &meta, &health) == 0);
    assert(health.valid_count == 4);
    assert(health.corrupt_mask == 0);
    assert(health.recovered_node == -1);

    /* Corrupt node_1 and verify detection */
    char p_node1[512];
    block_path(file_id, STORAGE_NODE_1, p_node1, sizeof(p_node1));
    corrupt_byte_in_file(p_node1, 1234);

    assert(storage_verify_file(file_id, &meta, &health) == 0);
    assert(health.valid_count == 3);
    assert(health.corrupt_mask == (uint8_t)(1u << STORAGE_NODE_1));

    /* Recover node_1 via XOR parity */
    assert(storage_recover_file(file_id, &meta, &health) == 1);
    assert(health.valid_count == 4);
    assert(health.corrupt_mask == 0);
    assert(health.recovered_node == STORAGE_NODE_1);

    /* Re-verify 4/4 and load identical original data */
    assert(storage_verify_file(file_id, &meta, &health) == 0);
    assert(health.valid_count == 4);
    assert(health.corrupt_mask == 0);

    uint8_t *loaded = NULL;
    assert(storage_load_file(file_id, &meta, data_len, &loaded) == 0);
    assert(loaded != NULL);
    assert(memcmp(loaded, orig, data_len) == 0);
    free(loaded);

    /* Delete node_0 and node_2 -> unrecoverable integrity error */
    char p_node0[512], p_node2[512];
    block_path(file_id, STORAGE_NODE_0, p_node0, sizeof(p_node0));
    block_path(file_id, STORAGE_NODE_2, p_node2, sizeof(p_node2));
    assert(unlink(p_node0) == 0);
    assert(unlink(p_node2) == 0);

    assert(storage_verify_file(file_id, &meta, &health) == 0);
    assert(health.valid_count == 2);
    assert(health.corrupt_mask ==
           (uint8_t)((1u << STORAGE_NODE_0) | (1u << STORAGE_NODE_2)));

    assert(storage_recover_file(file_id, &meta, &health) == -1);
    assert(health.valid_count == 2);
    assert(health.corrupt_mask ==
           (uint8_t)((1u << STORAGE_NODE_0) | (1u << STORAGE_NODE_2)));

    loaded = (uint8_t *)0x1; /* verify out_buf is cleared to NULL on error */
    assert(storage_load_file(file_id, &meta, data_len, &loaded) == -1);
    assert(loaded == NULL);

    /* Delete remaining blocks (must ignore ENOENT on node_0 and node_2) */
    assert(storage_delete_file(file_id) == 0);
    assert(storage_delete_file(file_id) == 0);

    free(orig);
}

static void test_all_nodes_recovery_and_autoload(void)
{
    const uint32_t file_id = 77;
    const size_t data_len = 4097;
    uint8_t orig[4097];
    fill_pattern(orig, data_len, 0x91);

    StorageBlockMeta meta;
    assert(storage_save_file(file_id, orig, data_len, &meta) == 0);

    /* Test recovering each of the 4 nodes (missing, corrupted, truncated, missing parity) */
    for (int node = 0; node < STORAGE_NUM_NODES; node++) {
        char path[512];
        block_path(file_id, node, path, sizeof(path));

        if (node == 0 || node == 3) {
            assert(unlink(path) == 0);
        } else if (node == 1) {
            truncate_file(path, (off_t)(meta.block_size - 10));
        } else {
            corrupt_byte_in_file(path, 0);
        }

        StorageHealth health;
        assert(storage_verify_file(file_id, &meta, &health) == 0);
        assert(health.valid_count == 3);
        assert(health.corrupt_mask == (uint8_t)(1u << node));

        /* storage_load_file must auto-recover and return exact data */
        uint8_t *loaded = NULL;
        assert(storage_load_file(file_id, &meta, data_len, &loaded) == 0);
        assert(loaded != NULL);
        assert(memcmp(loaded, orig, data_len) == 0);
        free(loaded);

        /* Auto-recovery must have restored the block on disk */
        assert(storage_verify_file(file_id, &meta, &health) == 0);
        assert(health.valid_count == 4);
        assert(health.corrupt_mask == 0);
    }

    assert(storage_delete_file(file_id) == 0);
}

static void test_edge_sizes(void)
{
    static const size_t sizes[] = { 0, 1, 2, 3, 4, 5, 6, 7, 1024, 65537 };

    for (size_t idx = 0; idx < sizeof(sizes) / sizeof(sizes[0]); idx++) {
        uint32_t file_id = (uint32_t)(100 + idx);
        size_t len = sizes[idx];
        uint8_t *orig = NULL;
        if (len > 0) {
            orig = malloc(len);
            assert(orig != NULL);
            fill_pattern(orig, len, (uint8_t)(idx + 5));
        }

        StorageBlockMeta meta;
        assert(storage_save_file(file_id, orig, len, &meta) == 0);
        uint32_t expected_bs = (len == 0) ? 1u : (uint32_t)((len + 2u) / 3u);
        assert(meta.block_size == expected_bs);

        StorageHealth health;
        assert(storage_verify_file(file_id, &meta, &health) == 0);
        assert(health.valid_count == 4);
        assert(health.corrupt_mask == 0);

        /* Delete node_2 and test auto-recovery even for tiny/empty payloads */
        char p_node2[512];
        block_path(file_id, STORAGE_NODE_2, p_node2, sizeof(p_node2));
        assert(unlink(p_node2) == 0);

        uint8_t *loaded = NULL;
        assert(storage_load_file(file_id, &meta, len, &loaded) == 0);
        assert(loaded != NULL);
        if (len > 0) {
            assert(memcmp(loaded, orig, len) == 0);
        }
        free(loaded);

        assert(storage_verify_file(file_id, &meta, &health) == 0);
        assert(health.valid_count == 4);

        assert(storage_delete_file(file_id) == 0);
        free(orig);
    }

    /* Invalid parameters */
    StorageBlockMeta bad_meta;
    memset(&bad_meta, 0, sizeof(bad_meta));
    StorageHealth health;
    uint8_t *out = NULL;
    assert(storage_verify_file(1, &bad_meta, &health) == -1);
    assert(storage_recover_file(1, &bad_meta, &health) == -1);
    assert(storage_load_file(1, &bad_meta, 10, &out) == -1);
    assert(storage_save_file(1, NULL, 10, &bad_meta) == -1);
}

int main(void)
{
    cleanup_storage_dir();

    test_init_and_dirs();
    test_main_xor_flow();
    test_all_nodes_recovery_and_autoload();
    test_edge_sizes();

    cleanup_storage_dir();

    printf("test_storage: all XOR storage engine unit tests passed.\n");
    return 0;
}
