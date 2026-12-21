#ifndef PCS_STORAGE_H
#define PCS_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#include "common/crypto.h"

#define STORAGE_NUM_NODES   4
#define STORAGE_DATA_NODES  3
#define STORAGE_PARITY_NODE 3

#define STORAGE_NODE_0      0
#define STORAGE_NODE_1      1
#define STORAGE_NODE_2      2
#define STORAGE_NODE_PARITY 3

typedef struct {
    uint32_t block_size;
    char     hash[STORAGE_NUM_NODES][CRYPTO_SHA256_HEX];
} StorageBlockMeta;

typedef struct {
    uint8_t valid_count;    /* 0..4 healthy blocks */
    uint8_t corrupt_mask;   /* bit i (0..3) set if node i is missing or corrupt */
    int     recovered_node; /* 0..3 if a block was reconstructed, -1 otherwise */
} StorageHealth;

/* Return canonical node directory name ("node_0".."node_2", "node_parity") or NULL. */
const char *storage_node_name(int node_idx);

/* Create base_dir and subdirectories node_0, node_1, node_2, node_parity, tmp (mode 0700).
 * Returns 0 on success, -1 on error. */
int storage_init(const char *base_dir);

/* Split enc_data into 3 equal blocks (zero-padded) + 1 XOR parity block, write atomically
 * to the 4 node directories, and populate meta_out with block_size and SHA-256 hashes.
 * Returns 0 on success, -1 on error. */
int storage_save_file(uint32_t file_id, const uint8_t *enc_data, size_t enc_len,
                      StorageBlockMeta *meta_out);

/* Verify existence, exact size (meta->block_size), and SHA-256 of all 4 blocks.
 * Populates out_health->valid_count (0..4) and out_health->corrupt_mask.
 * Returns 0 on completion, -1 on invalid arguments or uninitialized storage. */
int storage_verify_file(uint32_t file_id, const StorageBlockMeta *meta,
                        StorageHealth *out_health);

/* Verify and recover a single missing/corrupt block via XOR of the other 3 blocks.
 * Returns:
 *   0  if all 4 blocks are already healthy (nothing to repair),
 *   1  if exactly 1 block was corrupt/missing and successfully reconstructed,
 *  -1  if >= 2 blocks are corrupt/missing (unrecoverable) or on error. */
int storage_recover_file(uint32_t file_id, const StorageBlockMeta *meta,
                         StorageHealth *out_health);

/* Verify blocks (auto-recovering if exactly 1 is corrupt/missing), reassemble B0||B1||B2,
 * and truncate to enc_len. Allocates *out_buf (caller must free(*out_buf)).
 * Returns 0 on success, -1 on integrity failure or error. */
int storage_load_file(uint32_t file_id, const StorageBlockMeta *meta,
                      size_t enc_len, uint8_t **out_buf);

/* Remove all 4 block files for file_id (ignoring ENOENT).
 * Returns 0 on success, -1 if an unexpected unlink error occurs. */
int storage_delete_file(uint32_t file_id);

#endif
