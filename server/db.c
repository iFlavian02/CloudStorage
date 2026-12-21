#include "server/db.h"

#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static sqlite3        *g_db = NULL;
static pthread_mutex_t g_db_mutex = PTHREAD_MUTEX_INITIALIZER;

static void copy_col_text(sqlite3_stmt *stmt, int col, char *dst, size_t dst_cap)
{
    const unsigned char *txt = sqlite3_column_text(stmt, col);
    if (!txt || dst_cap == 0) {
        if (dst_cap > 0) {
            dst[0] = '\0';
        }
        return;
    }
    size_t len = (size_t)sqlite3_column_bytes(stmt, col);
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, txt, len);
    dst[len] = '\0';
}

static int copy_col_blob(sqlite3_stmt *stmt, int col, uint8_t *dst, size_t expected_len)
{
    const void *blob = sqlite3_column_blob(stmt, col);
    int nbytes = sqlite3_column_bytes(stmt, col);
    if (!blob || nbytes != (int)expected_len) {
        return -1;
    }
    memcpy(dst, blob, expected_len);
    return 0;
}

static int exec_sql_locked(const char *sql)
{
    char *errmsg = NULL;
    int rc = sqlite3_exec(g_db, sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        if (errmsg) {
            fprintf(stderr, "[db] SQL error: %s\n", errmsg);
            sqlite3_free(errmsg);
        }
        return DB_ERR;
    }
    return DB_OK;
}

int db_init(const char *db_path)
{
    if (!db_path || db_path[0] == '\0') {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);

    if (g_db != NULL) {
        sqlite3_close(g_db);
        g_db = NULL;
    }

    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    int rc = sqlite3_open_v2(db_path, &g_db, flags, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[db] sqlite3_open_v2 failed: %s\n",
                g_db ? sqlite3_errmsg(g_db) : "out of memory");
        if (g_db) {
            sqlite3_close(g_db);
            g_db = NULL;
        }
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_busy_timeout(g_db, 5000);

    static const char *const kInitSql =
        "PRAGMA foreign_keys = ON;"
        "PRAGMA journal_mode = WAL;"
        "CREATE TABLE IF NOT EXISTS users ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    username TEXT UNIQUE NOT NULL,"
        "    pass_hash BLOB NOT NULL,"
        "    salt BLOB NOT NULL,"
        "    created_at INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS files ("
        "    id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "    owner_id INTEGER NOT NULL REFERENCES users(id),"
        "    filename TEXT NOT NULL,"
        "    dir_path TEXT NOT NULL DEFAULT '/',"
        "    orig_size INTEGER NOT NULL,"
        "    enc_size INTEGER NOT NULL,"
        "    block_size INTEGER NOT NULL,"
        "    sha256 TEXT NOT NULL,"
        "    enc_iv BLOB NOT NULL,"
        "    enc_tag BLOB NOT NULL,"
        "    hash_b0 TEXT NOT NULL,"
        "    hash_b1 TEXT NOT NULL,"
        "    hash_b2 TEXT NOT NULL,"
        "    hash_bp TEXT NOT NULL,"
        "    created_at INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS shares ("
        "    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,"
        "    target_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
        "    permission INTEGER NOT NULL CHECK(permission IN (1, 2)),"
        "    PRIMARY KEY (file_id, target_user_id)"
        ");";

    if (exec_sql_locked(kInitSql) != DB_OK) {
        sqlite3_close(g_db);
        g_db = NULL;
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    pthread_mutex_unlock(&g_db_mutex);
    return DB_OK;
}

void db_close(void)
{
    pthread_mutex_lock(&g_db_mutex);
    if (g_db != NULL) {
        sqlite3_close(g_db);
        g_db = NULL;
    }
    pthread_mutex_unlock(&g_db_mutex);
}

int db_create_user(const char *username,
                   const uint8_t pass_hash[CRYPTO_HASH_LEN],
                   const uint8_t salt[CRYPTO_SALT_LEN],
                   uint32_t *out_user_id)
{
    if (!username || username[0] == '\0' || strlen(username) >= DB_USERNAME_MAX ||
        !pass_hash || !salt) {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "INSERT INTO users (username, pass_hash, salt, created_at) "
        "VALUES (?1, ?2, ?3, ?4);";

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 2, pass_hash, CRYPTO_HASH_LEN, SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 3, salt, CRYPTO_SALT_LEN, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)time(NULL));

    rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_DONE) {
        if (out_user_id) {
            *out_user_id = (uint32_t)sqlite3_last_insert_rowid(g_db);
        }
        result = DB_OK;
    } else if (rc == SQLITE_CONSTRAINT) {
        int ext = sqlite3_extended_errcode(g_db);
        if (ext == SQLITE_CONSTRAINT_UNIQUE || ext == SQLITE_CONSTRAINT_PRIMARYKEY) {
            result = DB_ERR_EXISTS;
        }
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

static int read_user_row(sqlite3_stmt *stmt, DbUser *out_user)
{
    memset(out_user, 0, sizeof(*out_user));
    out_user->id = (uint32_t)sqlite3_column_int64(stmt, 0);
    copy_col_text(stmt, 1, out_user->username, sizeof(out_user->username));
    if (copy_col_blob(stmt, 2, out_user->pass_hash, CRYPTO_HASH_LEN) != 0 ||
        copy_col_blob(stmt, 3, out_user->salt, CRYPTO_SALT_LEN) != 0) {
        return DB_ERR;
    }
    out_user->created_at = (int64_t)sqlite3_column_int64(stmt, 4);
    return DB_OK;
}

int db_get_user_by_name(const char *username, DbUser *out_user)
{
    if (!username || username[0] == '\0' || !out_user) {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "SELECT id, username, pass_hash, salt, created_at "
        "FROM users WHERE username = ?1;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_ROW) {
        result = read_user_row(stmt, out_user);
    } else if (rc == SQLITE_DONE) {
        result = DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_get_user_by_id(uint32_t user_id, DbUser *out_user)
{
    if (!out_user) {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "SELECT id, username, pass_hash, salt, created_at "
        "FROM users WHERE id = ?1;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)user_id);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_ROW) {
        result = read_user_row(stmt, out_user);
    } else if (rc == SQLITE_DONE) {
        result = DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_insert_file(const DbFile *file, uint32_t *out_file_id)
{
    if (!file || file->filename[0] == '\0') {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "INSERT INTO files ("
        "    owner_id, filename, dir_path, orig_size, enc_size, block_size,"
        "    sha256, enc_iv, enc_tag, hash_b0, hash_b1, hash_b2, hash_bp, created_at"
        ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    const char *dir = (file->dir_path[0] != '\0') ? file->dir_path : "/";
    int64_t ts = (file->created_at != 0) ? file->created_at : (int64_t)time(NULL);

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)file->owner_id);
    sqlite3_bind_text(stmt, 2, file->filename, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, dir, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)file->orig_size);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)file->enc_size);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)file->block_size);
    sqlite3_bind_text(stmt, 7, file->sha256, -1, SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 8, file->enc_iv, CRYPTO_AES_IV_LEN, SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 9, file->enc_tag, CRYPTO_AES_TAG_LEN, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 10, file->hash_b0, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 11, file->hash_b1, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 12, file->hash_b2, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 13, file->hash_bp, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 14, (sqlite3_int64)ts);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_DONE) {
        if (out_file_id) {
            *out_file_id = (uint32_t)sqlite3_last_insert_rowid(g_db);
        }
        result = DB_OK;
    } else if (rc == SQLITE_CONSTRAINT &&
               sqlite3_extended_errcode(g_db) == SQLITE_CONSTRAINT_FOREIGNKEY) {
        result = DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_update_file_blocks(uint32_t file_id, uint32_t block_size,
                          const char hash_b0[CRYPTO_SHA256_HEX],
                          const char hash_b1[CRYPTO_SHA256_HEX],
                          const char hash_b2[CRYPTO_SHA256_HEX],
                          const char hash_bp[CRYPTO_SHA256_HEX])
{
    if (file_id == 0 || block_size == 0 ||
        !hash_b0 || !hash_b1 || !hash_b2 || !hash_bp) {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "UPDATE files "
        "SET block_size = ?1, hash_b0 = ?2, hash_b1 = ?3, hash_b2 = ?4, hash_bp = ?5 "
        "WHERE id = ?6;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)block_size);
    sqlite3_bind_text(stmt, 2, hash_b0, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, hash_b1, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 4, hash_b2, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 5, hash_bp, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)file_id);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_DONE) {
        result = (sqlite3_changes(g_db) > 0) ? DB_OK : DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_get_file(uint32_t file_id, DbFile *out_file)
{
    if (!out_file) {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "SELECT id, owner_id, filename, dir_path, orig_size, enc_size, block_size,"
        "       sha256, enc_iv, enc_tag, hash_b0, hash_b1, hash_b2, hash_bp, created_at "
        "FROM files WHERE id = ?1;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)file_id);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_ROW) {
        memset(out_file, 0, sizeof(*out_file));
        out_file->id         = (uint32_t)sqlite3_column_int64(stmt, 0);
        out_file->owner_id   = (uint32_t)sqlite3_column_int64(stmt, 1);
        copy_col_text(stmt, 2, out_file->filename, sizeof(out_file->filename));
        copy_col_text(stmt, 3, out_file->dir_path, sizeof(out_file->dir_path));
        out_file->orig_size  = (uint64_t)sqlite3_column_int64(stmt, 4);
        out_file->enc_size   = (uint64_t)sqlite3_column_int64(stmt, 5);
        out_file->block_size = (uint32_t)sqlite3_column_int64(stmt, 6);
        copy_col_text(stmt, 7, out_file->sha256, sizeof(out_file->sha256));
        if (copy_col_blob(stmt, 8, out_file->enc_iv, CRYPTO_AES_IV_LEN) != 0 ||
            copy_col_blob(stmt, 9, out_file->enc_tag, CRYPTO_AES_TAG_LEN) != 0) {
            result = DB_ERR;
        } else {
            copy_col_text(stmt, 10, out_file->hash_b0, sizeof(out_file->hash_b0));
            copy_col_text(stmt, 11, out_file->hash_b1, sizeof(out_file->hash_b1));
            copy_col_text(stmt, 12, out_file->hash_b2, sizeof(out_file->hash_b2));
            copy_col_text(stmt, 13, out_file->hash_bp, sizeof(out_file->hash_bp));
            out_file->created_at = (int64_t)sqlite3_column_int64(stmt, 14);
            result = DB_OK;
        }
    } else if (rc == SQLITE_DONE) {
        result = DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_list_files_for_user(uint32_t user_id, const char *dir_path,
                           DbFileListEntry **out_arr, size_t *out_count)
{
    if (!out_arr || !out_count) {
        return DB_ERR_INVALID;
    }
    *out_arr = NULL;
    *out_count = 0;

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "SELECT f.id, f.owner_id, u.username, f.filename, f.dir_path,"
        "       f.orig_size, f.block_size, f.hash_b0, f.hash_b1, f.hash_b2, f.hash_bp,"
        "       3 AS perm, f.created_at "
        "FROM files f "
        "JOIN users u ON u.id = f.owner_id "
        "WHERE f.owner_id = ?1 AND (?2 = '' OR f.dir_path = ?2) "
        "UNION ALL "
        "SELECT f.id, f.owner_id, u.username, f.filename, f.dir_path,"
        "       f.orig_size, f.block_size, f.hash_b0, f.hash_b1, f.hash_b2, f.hash_bp,"
        "       s.permission AS perm, f.created_at "
        "FROM shares s "
        "JOIN files f ON f.id = s.file_id "
        "JOIN users u ON u.id = f.owner_id "
        "WHERE s.target_user_id = ?1 AND f.owner_id != ?1 AND (?2 = '' OR f.dir_path = ?2) "
        "ORDER BY 1 ASC;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    const char *dir_filter = (dir_path != NULL) ? dir_path : "";
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)user_id);
    sqlite3_bind_text(stmt, 2, dir_filter, -1, SQLITE_STATIC);

    DbFileListEntry *arr = NULL;
    size_t count = 0;
    size_t cap = 0;
    int rc;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == cap) {
            size_t new_cap = (cap == 0) ? 8 : cap * 2;
            DbFileListEntry *tmp = realloc(arr, new_cap * sizeof(*arr));
            if (!tmp) {
                free(arr);
                sqlite3_finalize(stmt);
                pthread_mutex_unlock(&g_db_mutex);
                return DB_ERR;
            }
            arr = tmp;
            cap = new_cap;
        }

        DbFileListEntry *e = &arr[count];
        memset(e, 0, sizeof(*e));
        e->file_id    = (uint32_t)sqlite3_column_int64(stmt, 0);
        e->owner_id   = (uint32_t)sqlite3_column_int64(stmt, 1);
        copy_col_text(stmt, 2, e->owner_username, sizeof(e->owner_username));
        copy_col_text(stmt, 3, e->filename, sizeof(e->filename));
        copy_col_text(stmt, 4, e->dir_path, sizeof(e->dir_path));
        e->orig_size  = (uint64_t)sqlite3_column_int64(stmt, 5);
        e->block_size = (uint32_t)sqlite3_column_int64(stmt, 6);
        copy_col_text(stmt, 7, e->hash_b0, sizeof(e->hash_b0));
        copy_col_text(stmt, 8, e->hash_b1, sizeof(e->hash_b1));
        copy_col_text(stmt, 9, e->hash_b2, sizeof(e->hash_b2));
        copy_col_text(stmt, 10, e->hash_bp, sizeof(e->hash_bp));
        e->perm       = (uint8_t)sqlite3_column_int(stmt, 11);
        e->created_at = (int64_t)sqlite3_column_int64(stmt, 12);
        count++;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);

    if (rc != SQLITE_DONE) {
        free(arr);
        return DB_ERR;
    }

    *out_arr = arr;
    *out_count = count;
    return DB_OK;
}

int db_delete_file(uint32_t file_id)
{
    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql = "DELETE FROM files WHERE id = ?1;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)file_id);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_DONE) {
        result = (sqlite3_changes(g_db) > 0) ? DB_OK : DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_upsert_share(uint32_t file_id, uint32_t target_user_id, uint8_t perm)
{
    if (perm != DB_PERM_R && perm != DB_PERM_RW) {
        return DB_ERR_INVALID;
    }

    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "INSERT INTO shares (file_id, target_user_id, permission) "
        "VALUES (?1, ?2, ?3) "
        "ON CONFLICT(file_id, target_user_id) "
        "DO UPDATE SET permission = excluded.permission;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)file_id);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)target_user_id);
    sqlite3_bind_int(stmt, 3, (int)perm);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_DONE) {
        result = DB_OK;
    } else if (rc == SQLITE_CONSTRAINT &&
               sqlite3_extended_errcode(g_db) == SQLITE_CONSTRAINT_FOREIGNKEY) {
        result = DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_delete_share(uint32_t file_id, uint32_t target_user_id)
{
    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "DELETE FROM shares WHERE file_id = ?1 AND target_user_id = ?2;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)file_id);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)target_user_id);

    int rc = sqlite3_step(stmt);
    int result = DB_ERR;
    if (rc == SQLITE_DONE) {
        result = (sqlite3_changes(g_db) > 0) ? DB_OK : DB_ERR_NOT_FOUND;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return result;
}

int db_get_permission(uint32_t user_id, uint32_t file_id)
{
    pthread_mutex_lock(&g_db_mutex);
    if (!g_db) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    static const char *const kSql =
        "SELECT CASE "
        "    WHEN f.owner_id = ?1 THEN 3 "
        "    ELSE COALESCE((SELECT s.permission FROM shares s "
        "                   WHERE s.file_id = f.id AND s.target_user_id = ?1), 0) "
        "END "
        "FROM files f "
        "WHERE f.id = ?2;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, kSql, -1, &stmt, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&g_db_mutex);
        return DB_ERR;
    }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)user_id);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)file_id);

    int rc = sqlite3_step(stmt);
    int perm = DB_ERR;
    if (rc == SQLITE_ROW) {
        perm = sqlite3_column_int(stmt, 0);
    } else if (rc == SQLITE_DONE) {
        perm = DB_PERM_NONE;
    }

    sqlite3_finalize(stmt);
    pthread_mutex_unlock(&g_db_mutex);
    return perm;
}
