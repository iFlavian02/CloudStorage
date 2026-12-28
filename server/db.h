#ifndef PCS_DB_H
#define PCS_DB_H

#include <stddef.h>
#include <stdint.h>

#include "common/crypto.h"

#define DB_USERNAME_MAX 64
#define DB_FILENAME_MAX 256
#define DB_DIR_PATH_MAX 256

#define DB_PERM_NONE  0
#define DB_PERM_R     1
#define DB_PERM_RW    2
#define DB_PERM_OWNER 3

typedef enum {
    DB_OK            =  0,
    DB_ERR           = -1,
    DB_ERR_NOT_FOUND = -2,
    DB_ERR_EXISTS    = -3,
    DB_ERR_INVALID   = -4
} DbResult;

typedef struct {
    uint32_t id;
    char     username[DB_USERNAME_MAX];
    uint8_t  pass_hash[CRYPTO_HASH_LEN];
    uint8_t  salt[CRYPTO_SALT_LEN];
    int64_t  created_at;
} DbUser;

typedef struct {
    uint32_t id;
    uint32_t owner_id;
    char     filename[DB_FILENAME_MAX];
    char     dir_path[DB_DIR_PATH_MAX];
    uint64_t orig_size;
    uint64_t enc_size;
    uint32_t block_size;
    char     sha256[CRYPTO_SHA256_HEX];
    uint8_t  enc_iv[CRYPTO_AES_IV_LEN];
    uint8_t  enc_tag[CRYPTO_AES_TAG_LEN];
    char     hash_b0[CRYPTO_SHA256_HEX];
    char     hash_b1[CRYPTO_SHA256_HEX];
    char     hash_b2[CRYPTO_SHA256_HEX];
    char     hash_bp[CRYPTO_SHA256_HEX];
    int64_t  created_at;
} DbFile;

typedef struct {
    uint32_t file_id;
    uint32_t owner_id;
    char     owner_username[DB_USERNAME_MAX];
    char     filename[DB_FILENAME_MAX];
    char     dir_path[DB_DIR_PATH_MAX];
    uint64_t orig_size;
    uint32_t block_size;
    char     hash_b0[CRYPTO_SHA256_HEX];
    char     hash_b1[CRYPTO_SHA256_HEX];
    char     hash_b2[CRYPTO_SHA256_HEX];
    char     hash_bp[CRYPTO_SHA256_HEX];
    uint8_t  perm;
    int64_t  created_at;
} DbFileListEntry;

/* Open SQLite database, enable foreign_keys & WAL, and create tables if needed. */
int db_init(const char *db_path);

/* Close the SQLite database connection. */
void db_close(void);

/* Insert a new user. Returns DB_OK, DB_ERR_EXISTS on duplicate username, or error. */
int db_create_user(const char *username,
                   const uint8_t pass_hash[CRYPTO_HASH_LEN],
                   const uint8_t salt[CRYPTO_SALT_LEN],
                   uint32_t *out_user_id);

/* Lookup user by username or ID. Returns DB_OK, DB_ERR_NOT_FOUND, or error. */
int db_get_user_by_name(const char *username, DbUser *out_user);
int db_get_user_by_id(uint32_t user_id, DbUser *out_user);

/* Insert file metadata. Returns DB_OK and writes new file_id if out_file_id != NULL. */
int db_insert_file(const DbFile *file, uint32_t *out_file_id);

/* Update block_size and SHA-256 hashes of the 4 storage blocks for file_id.
 * Returns DB_OK, DB_ERR_NOT_FOUND, or error. */
int db_update_file_blocks(uint32_t file_id, uint32_t block_size,
                          const char hash_b0[CRYPTO_SHA256_HEX],
                          const char hash_b1[CRYPTO_SHA256_HEX],
                          const char hash_b2[CRYPTO_SHA256_HEX],
                          const char hash_bp[CRYPTO_SHA256_HEX]);

/* Fetch file metadata by ID. Returns DB_OK, DB_ERR_NOT_FOUND, or error. */
int db_get_file(uint32_t file_id, DbFile *out_file);

/* List all files visible to user_id (owner=3, explicit share perm, or default read=1).
 * If dir_path is non-NULL and non-empty, filters by dir_path.
 * Allocates *out_arr (caller must free(*out_arr)). */
int db_list_files_for_user(uint32_t user_id, const char *dir_path,
                           DbFileListEntry **out_arr, size_t *out_count);

/* Delete a file by ID (cascades to shares). Returns DB_OK, DB_ERR_NOT_FOUND, or error. */
int db_delete_file(uint32_t file_id);

/* Grant or update share permission (DB_PERM_R or DB_PERM_RW). */
int db_upsert_share(uint32_t file_id, uint32_t target_user_id, uint8_t perm);

/* Revoke a share. Returns DB_OK, DB_ERR_NOT_FOUND, or error. */
int db_delete_share(uint32_t file_id, uint32_t target_user_id);

/* Get effective permission for user_id on file_id:
 * DB_PERM_NONE (0), DB_PERM_R (1), DB_PERM_RW (2), DB_PERM_OWNER (3), or DB_ERR (-1). */
int db_get_permission(uint32_t user_id, uint32_t file_id);

#endif
