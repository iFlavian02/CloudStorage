#include "server/db.h"

#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TEST_DB_PATH "/tmp/test_pcs.db"

static void cleanup_db_files(void)
{
    unlink(TEST_DB_PATH);
    unlink(TEST_DB_PATH "-wal");
    unlink(TEST_DB_PATH "-shm");
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)((seed + i * 17u) & 0xFFu);
    }
}

static void fill_hex(char out[CRYPTO_SHA256_HEX], char ch)
{
    memset(out, ch, CRYPTO_SHA256_HEX - 1);
    out[CRYPTO_SHA256_HEX - 1] = '\0';
}

static DbFile make_sample_file(uint32_t owner_id, const char *filename,
                               const char *dir_path, uint8_t seed)
{
    DbFile f;
    memset(&f, 0, sizeof(f));
    f.owner_id = owner_id;
    snprintf(f.filename, sizeof(f.filename), "%s", filename);
    if (dir_path) {
        snprintf(f.dir_path, sizeof(f.dir_path), "%s", dir_path);
    }
    f.orig_size  = 123456ULL + seed;
    f.enc_size   = 123456ULL + seed;
    f.block_size = 41152u + seed;
    fill_hex(f.sha256, (char)('a' + (seed % 6)));
    fill_pattern(f.enc_iv, sizeof(f.enc_iv), (uint8_t)(seed + 1));
    fill_pattern(f.enc_tag, sizeof(f.enc_tag), (uint8_t)(seed + 2));
    fill_hex(f.hash_b0, '0');
    fill_hex(f.hash_b1, '1');
    fill_hex(f.hash_b2, '2');
    fill_hex(f.hash_bp, '3');
    return f;
}

static int count_all_shares_raw(void)
{
    sqlite3 *raw = NULL;
    assert(sqlite3_open_v2(TEST_DB_PATH, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    sqlite3_stmt *stmt = NULL;
    assert(sqlite3_prepare_v2(raw, "SELECT COUNT(*) FROM shares;", -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_step(stmt) == SQLITE_ROW);
    int cnt = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    sqlite3_close(raw);
    return cnt;
}

static void test_users(uint32_t *alice_id, uint32_t *bob_id, uint32_t *charlie_id)
{
    uint8_t hash_a[CRYPTO_HASH_LEN], salt_a[CRYPTO_SALT_LEN];
    uint8_t hash_b[CRYPTO_HASH_LEN], salt_b[CRYPTO_SALT_LEN];
    uint8_t hash_c[CRYPTO_HASH_LEN], salt_c[CRYPTO_SALT_LEN];
    fill_pattern(hash_a, sizeof(hash_a), 10);
    fill_pattern(salt_a, sizeof(salt_a), 20);
    fill_pattern(hash_b, sizeof(hash_b), 30);
    fill_pattern(salt_b, sizeof(salt_b), 40);
    fill_pattern(hash_c, sizeof(hash_c), 50);
    fill_pattern(salt_c, sizeof(salt_c), 60);

    /* Invalid inputs */
    assert(db_create_user(NULL, hash_a, salt_a, alice_id) == DB_ERR_INVALID);
    assert(db_create_user("", hash_a, salt_a, alice_id) == DB_ERR_INVALID);
    assert(db_create_user("alice", NULL, salt_a, alice_id) == DB_ERR_INVALID);

    /* Create users */
    assert(db_create_user("alice", hash_a, salt_a, alice_id) == DB_OK);
    assert(*alice_id > 0);
    assert(db_create_user("bob", hash_b, salt_b, bob_id) == DB_OK);
    assert(*bob_id > *alice_id);
    assert(db_create_user("charlie", hash_c, salt_c, charlie_id) == DB_OK);

    /* Duplicate username must return DB_ERR_EXISTS */
    uint32_t dup_id = 0;
    assert(db_create_user("alice", hash_b, salt_b, &dup_id) == DB_ERR_EXISTS);

    /* Lookup by name */
    DbUser u;
    assert(db_get_user_by_name("alice", &u) == DB_OK);
    assert(u.id == *alice_id);
    assert(strcmp(u.username, "alice") == 0);
    assert(memcmp(u.pass_hash, hash_a, CRYPTO_HASH_LEN) == 0);
    assert(memcmp(u.salt, salt_a, CRYPTO_SALT_LEN) == 0);
    assert(u.created_at > 0);

    /* Lookup by ID */
    DbUser u2;
    assert(db_get_user_by_id(*bob_id, &u2) == DB_OK);
    assert(u2.id == *bob_id);
    assert(strcmp(u2.username, "bob") == 0);
    assert(memcmp(u2.pass_hash, hash_b, CRYPTO_HASH_LEN) == 0);
    assert(memcmp(u2.salt, salt_b, CRYPTO_SALT_LEN) == 0);

    /* Non-existent users */
    assert(db_get_user_by_name("nobody", &u) == DB_ERR_NOT_FOUND);
    assert(db_get_user_by_id(999999u, &u) == DB_ERR_NOT_FOUND);
}

static void test_files_shares_and_cascade(uint32_t alice_id, uint32_t bob_id,
                                          uint32_t charlie_id)
{
    /* Insert files */
    DbFile fa1 = make_sample_file(alice_id, "report.pdf", "", 1); /* defaults to "/" */
    DbFile fa2 = make_sample_file(alice_id, "notes.txt", "/docs", 2);
    DbFile fb1 = make_sample_file(bob_id, "photo.png", "/", 3);

    uint32_t fa1_id = 0, fa2_id = 0, fb1_id = 0;
    assert(db_insert_file(&fa1, &fa1_id) == DB_OK);
    assert(db_insert_file(&fa2, &fa2_id) == DB_OK);
    assert(db_insert_file(&fb1, &fb1_id) == DB_OK);

    /* Foreign key violation on non-existent owner */
    DbFile bad_owner = make_sample_file(999999u, "orphan.bin", "/", 9);
    assert(db_insert_file(&bad_owner, NULL) == DB_ERR_NOT_FOUND);

    /* Fetch file and verify fields */
    DbFile fetched;
    assert(db_get_file(fa1_id, &fetched) == DB_OK);
    assert(fetched.id == fa1_id);
    assert(fetched.owner_id == alice_id);
    assert(strcmp(fetched.filename, "report.pdf") == 0);
    assert(strcmp(fetched.dir_path, "/") == 0);
    assert(fetched.orig_size == fa1.orig_size);
    assert(fetched.enc_size == fa1.enc_size);
    assert(fetched.block_size == fa1.block_size);
    assert(strcmp(fetched.sha256, fa1.sha256) == 0);
    assert(memcmp(fetched.enc_iv, fa1.enc_iv, CRYPTO_AES_IV_LEN) == 0);
    assert(memcmp(fetched.enc_tag, fa1.enc_tag, CRYPTO_AES_TAG_LEN) == 0);
    assert(strcmp(fetched.hash_b0, fa1.hash_b0) == 0);
    assert(strcmp(fetched.hash_bp, fa1.hash_bp) == 0);
    assert(db_get_file(999999u, &fetched) == DB_ERR_NOT_FOUND);

    /* Permissions before sharing (default read access for authenticated users) */
    assert(db_get_permission(alice_id, fa1_id) == DB_PERM_OWNER);
    assert(db_get_permission(bob_id, fa1_id) == DB_PERM_R);
    assert(db_get_permission(charlie_id, fa1_id) == DB_PERM_R);
    assert(db_get_permission(alice_id, 999999u) == DB_PERM_NONE);

    /* Invalid share permissions and foreign keys */
    assert(db_upsert_share(fa1_id, bob_id, 0) == DB_ERR_INVALID);
    assert(db_upsert_share(fa1_id, bob_id, 3) == DB_ERR_INVALID);
    assert(db_upsert_share(999999u, bob_id, DB_PERM_R) == DB_ERR_NOT_FOUND);
    assert(db_upsert_share(fa1_id, 999999u, DB_PERM_R) == DB_ERR_NOT_FOUND);

    /* Share fa1 with bob (R), then upgrade to RW (upsert) */
    assert(db_upsert_share(fa1_id, bob_id, DB_PERM_R) == DB_OK);
    assert(db_get_permission(bob_id, fa1_id) == DB_PERM_R);

    assert(db_upsert_share(fa1_id, bob_id, DB_PERM_RW) == DB_OK);
    assert(db_get_permission(bob_id, fa1_id) == DB_PERM_RW);

    /* Share fa1 with charlie (R) */
    assert(db_upsert_share(fa1_id, charlie_id, DB_PERM_R) == DB_OK);
    assert(db_get_permission(charlie_id, fa1_id) == DB_PERM_R);
    assert(count_all_shares_raw() == 2);

    /* List files for bob in "/" -> should see his own fb1 (OWNER) + alice's fa1 (RW) */
    DbFileListEntry *entries = NULL;
    size_t count = 0;
    assert(db_list_files_for_user(bob_id, "/", &entries, &count) == DB_OK);
    assert(count == 2);
    assert(entries[0].file_id == fa1_id);
    assert(strcmp(entries[0].filename, "report.pdf") == 0);
    assert(strcmp(entries[0].owner_username, "alice") == 0);
    assert(entries[0].perm == DB_PERM_RW);
    assert(entries[1].file_id == fb1_id);
    assert(strcmp(entries[1].filename, "photo.png") == 0);
    assert(strcmp(entries[1].owner_username, "bob") == 0);
    assert(entries[1].perm == DB_PERM_OWNER);
    free(entries);

    /* List files for alice in "/docs" -> only fa2 */
    assert(db_list_files_for_user(alice_id, "/docs", &entries, &count) == DB_OK);
    assert(count == 1);
    assert(entries[0].file_id == fa2_id);
    assert(entries[0].perm == DB_PERM_OWNER);
    free(entries);

    /* List all files for alice (NULL dir_path) -> fa1, fa2, and bob's fb1 */
    assert(db_list_files_for_user(alice_id, NULL, &entries, &count) == DB_OK);
    assert(count == 3);
    free(entries);

    /* List files for charlie in "/" -> fa1 (R) and bob's fb1 (R) */
    assert(db_list_files_for_user(charlie_id, "/", &entries, &count) == DB_OK);
    assert(count == 2);
    assert(entries[0].file_id == fa1_id);
    assert(strcmp(entries[0].owner_username, "alice") == 0);
    assert(entries[0].perm == DB_PERM_R);
    assert(entries[1].file_id == fb1_id);
    assert(strcmp(entries[1].owner_username, "bob") == 0);
    assert(entries[1].perm == DB_PERM_R);
    free(entries);

    /* Delete share for charlie -> reverts to default read permission */
    assert(db_delete_share(fa1_id, charlie_id) == DB_OK);
    assert(db_get_permission(charlie_id, fa1_id) == DB_PERM_R);
    assert(db_delete_share(fa1_id, charlie_id) == DB_ERR_NOT_FOUND);
    assert(count_all_shares_raw() == 1);

    /* Re-share with charlie so we have 2 shares on fa1 before testing ON DELETE CASCADE */
    assert(db_upsert_share(fa1_id, charlie_id, DB_PERM_R) == DB_OK);
    assert(count_all_shares_raw() == 2);

    /* Delete fa1 -> must cascade and delete both shares in `shares` table */
    assert(db_delete_file(fa1_id) == DB_OK);
    assert(db_delete_file(fa1_id) == DB_ERR_NOT_FOUND);
    assert(db_get_file(fa1_id, &fetched) == DB_ERR_NOT_FOUND);
    assert(db_get_permission(alice_id, fa1_id) == DB_PERM_NONE);
    assert(db_get_permission(bob_id, fa1_id) == DB_PERM_NONE);
    assert(db_get_permission(charlie_id, fa1_id) == DB_PERM_NONE);
    assert(db_delete_share(fa1_id, bob_id) == DB_ERR_NOT_FOUND);
    assert(count_all_shares_raw() == 0);

    /* Charlie's list in "/" still contains bob's fb1 */
    assert(db_list_files_for_user(charlie_id, "/", &entries, &count) == DB_OK);
    assert(count == 1);
    assert(entries[0].file_id == fb1_id);
    assert(entries[0].perm == DB_PERM_R);
    free(entries);
}

int main(void)
{
    cleanup_db_files();

    assert(db_init(TEST_DB_PATH) == DB_OK);

    uint32_t alice_id = 0, bob_id = 0, charlie_id = 0;
    test_users(&alice_id, &bob_id, &charlie_id);
    test_files_shares_and_cascade(alice_id, bob_id, charlie_id);

    db_close();
    cleanup_db_files();

    printf("test_db: all database unit tests passed.\n");
    return 0;
}
