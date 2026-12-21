#include "common/crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define CRYPTO_FILE_BUF_SIZE 32768
#define CRYPTO_GCM_CHUNK_MAX (1 << 30)

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char hex_digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex_digits[(in[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = hex_digits[in[i] & 0x0Fu];
    }
    out[len * 2] = '\0';
}

int crypto_random_bytes(uint8_t *out, size_t len)
{
    if (len == 0) {
        return 0;
    }
    if (out == NULL || len > (size_t)INT_MAX) {
        return -1;
    }
    if (RAND_bytes(out, (int)len) != 1) {
        return -1;
    }
    return 0;
}

int crypto_random_hex(char *out, size_t byte_len)
{
    if (out == NULL) {
        return -1;
    }
    if (byte_len == 0) {
        out[0] = '\0';
        return 0;
    }

    uint8_t stack_buf[128];
    uint8_t *buf = stack_buf;
    if (byte_len > sizeof(stack_buf)) {
        buf = malloc(byte_len);
        if (buf == NULL) {
            return -1;
        }
    }

    int rc = crypto_random_bytes(buf, byte_len);
    if (rc == 0) {
        bytes_to_hex(buf, byte_len, out);
    }

    OPENSSL_cleanse(buf, byte_len);
    if (buf != stack_buf) {
        free(buf);
    }
    return rc;
}

int crypto_sha256_buf(const uint8_t *data, size_t len, char out_hex[CRYPTO_SHA256_HEX])
{
    if (out_hex == NULL || (len > 0 && data == NULL)) {
        return -1;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return -1;
    }

    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    int ok = 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
        (len == 0 || EVP_DigestUpdate(ctx, data, len) == 1) &&
        EVP_DigestFinal_ex(ctx, digest, &digest_len) == 1 &&
        digest_len == 32) {
        bytes_to_hex(digest, 32, out_hex);
        ok = 1;
    }

    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

int crypto_sha256_file(const char *path, char out_hex[CRYPTO_SHA256_HEX])
{
    if (path == NULL || out_hex == NULL) {
        return -1;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        fclose(fp);
        return -1;
    }

    uint8_t *buf = malloc(CRYPTO_FILE_BUF_SIZE);
    if (buf == NULL) {
        EVP_MD_CTX_free(ctx);
        fclose(fp);
        return -1;
    }

    int ok = 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1) {
        int update_ok = 1;
        size_t n;
        while ((n = fread(buf, 1, CRYPTO_FILE_BUF_SIZE, fp)) > 0) {
            if (EVP_DigestUpdate(ctx, buf, n) != 1) {
                update_ok = 0;
                break;
            }
        }
        if (update_ok && !ferror(fp)) {
            uint8_t digest[EVP_MAX_MD_SIZE];
            unsigned int digest_len = 0;
            if (EVP_DigestFinal_ex(ctx, digest, &digest_len) == 1 && digest_len == 32) {
                bytes_to_hex(digest, 32, out_hex);
                ok = 1;
            }
        }
    }

    free(buf);
    EVP_MD_CTX_free(ctx);
    fclose(fp);
    return ok ? 0 : -1;
}

int crypto_hash_password(const char *pass,
                         const uint8_t salt[CRYPTO_SALT_LEN],
                         uint8_t out_hash[CRYPTO_HASH_LEN])
{
    if (pass == NULL || salt == NULL || out_hash == NULL) {
        return -1;
    }

    size_t pass_len = strlen(pass);
    if (pass_len > (size_t)INT_MAX) {
        return -1;
    }

    if (PKCS5_PBKDF2_HMAC(pass, (int)pass_len,
                          salt, CRYPTO_SALT_LEN,
                          CRYPTO_PBKDF2_ITERS,
                          EVP_sha256(),
                          CRYPTO_HASH_LEN, out_hash) != 1) {
        return -1;
    }
    return 0;
}

int crypto_verify_password(const char *pass,
                           const uint8_t salt[CRYPTO_SALT_LEN],
                           const uint8_t expected_hash[CRYPTO_HASH_LEN])
{
    if (pass == NULL || salt == NULL || expected_hash == NULL) {
        return -1;
    }

    uint8_t computed[CRYPTO_HASH_LEN];
    if (crypto_hash_password(pass, salt, computed) != 0) {
        return -1;
    }

    int match = (CRYPTO_memcmp(computed, expected_hash, CRYPTO_HASH_LEN) == 0) ? 1 : 0;
    OPENSSL_cleanse(computed, sizeof(computed));
    return match;
}

int crypto_aes_gcm_encrypt(const uint8_t key[CRYPTO_AES_KEY_LEN],
                           const uint8_t *pt, size_t pt_len,
                           uint8_t iv[CRYPTO_AES_IV_LEN],
                           uint8_t tag[CRYPTO_AES_TAG_LEN],
                           uint8_t *ct)
{
    if (key == NULL || iv == NULL || tag == NULL) {
        return -1;
    }
    if (pt_len > 0 && (pt == NULL || ct == NULL)) {
        return -1;
    }
    if (crypto_random_bytes(iv, CRYPTO_AES_IV_LEN) != 0) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return -1;
    }

    int ok = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CRYPTO_AES_IV_LEN, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1) {

        size_t offset = 0;
        size_t out_total = 0;
        int update_ok = 1;

        while (offset < pt_len) {
            size_t chunk = pt_len - offset;
            if (chunk > (size_t)CRYPTO_GCM_CHUNK_MAX) {
                chunk = (size_t)CRYPTO_GCM_CHUNK_MAX;
            }
            int out_len = 0;
            if (EVP_EncryptUpdate(ctx, ct + out_total, &out_len,
                                  pt + offset, (int)chunk) != 1) {
                update_ok = 0;
                break;
            }
            offset += chunk;
            out_total += (size_t)out_len;
        }

        if (update_ok) {
            int final_len = 0;
            uint8_t dummy_out[16];
            uint8_t *final_dst = (pt_len > 0) ? (ct + out_total) : dummy_out;
            if (EVP_EncryptFinal_ex(ctx, final_dst, &final_len) == 1 &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                    CRYPTO_AES_TAG_LEN, tag) == 1) {
                ok = 1;
            }
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

int crypto_aes_gcm_decrypt(const uint8_t key[CRYPTO_AES_KEY_LEN],
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t iv[CRYPTO_AES_IV_LEN],
                           const uint8_t tag[CRYPTO_AES_TAG_LEN],
                           uint8_t *pt)
{
    if (key == NULL || iv == NULL || tag == NULL) {
        return -1;
    }
    if (ct_len > 0 && (ct == NULL || pt == NULL)) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return -1;
    }

    uint8_t tag_copy[CRYPTO_AES_TAG_LEN];
    memcpy(tag_copy, tag, CRYPTO_AES_TAG_LEN);

    int ok = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CRYPTO_AES_IV_LEN, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1) {

        size_t offset = 0;
        size_t out_total = 0;
        int update_ok = 1;

        while (offset < ct_len) {
            size_t chunk = ct_len - offset;
            if (chunk > (size_t)CRYPTO_GCM_CHUNK_MAX) {
                chunk = (size_t)CRYPTO_GCM_CHUNK_MAX;
            }
            int out_len = 0;
            if (EVP_DecryptUpdate(ctx, pt + out_total, &out_len,
                                  ct + offset, (int)chunk) != 1) {
                update_ok = 0;
                break;
            }
            offset += chunk;
            out_total += (size_t)out_len;
        }

        if (update_ok &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                                CRYPTO_AES_TAG_LEN, tag_copy) == 1) {
            int final_len = 0;
            uint8_t dummy_out[16];
            uint8_t *final_dst = (ct_len > 0) ? (pt + out_total) : dummy_out;
            if (EVP_DecryptFinal_ex(ctx, final_dst, &final_len) > 0) {
                ok = 1;
            }
        }
    }

    OPENSSL_cleanse(tag_copy, sizeof(tag_copy));
    if (!ok && ct_len > 0 && pt != NULL) {
        OPENSSL_cleanse(pt, ct_len);
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

int crypto_load_or_create_key(const char *path, uint8_t key[CRYPTO_AES_KEY_LEN])
{
    if (path == NULL || key == NULL) {
        return -1;
    }

    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        size_t total = 0;
        while (total < CRYPTO_AES_KEY_LEN) {
            ssize_t n = read(fd, key + total, CRYPTO_AES_KEY_LEN - total);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                OPENSSL_cleanse(key, CRYPTO_AES_KEY_LEN);
                return -1;
            }
            if (n == 0) {
                break;
            }
            total += (size_t)n;
        }

        uint8_t extra = 0;
        ssize_t trailing = read(fd, &extra, 1);
        close(fd);

        if (total != CRYPTO_AES_KEY_LEN || trailing != 0) {
            OPENSSL_cleanse(key, CRYPTO_AES_KEY_LEN);
            return -1;
        }
        return 0;
    }

    if (errno != ENOENT) {
        return -1;
    }

    if (crypto_random_bytes(key, CRYPTO_AES_KEY_LEN) != 0) {
        return -1;
    }

    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        OPENSSL_cleanse(key, CRYPTO_AES_KEY_LEN);
        return -1;
    }

    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(path);
        OPENSSL_cleanse(key, CRYPTO_AES_KEY_LEN);
        return -1;
    }

    size_t written = 0;
    while (written < CRYPTO_AES_KEY_LEN) {
        ssize_t n = write(fd, key + written, CRYPTO_AES_KEY_LEN - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(path);
            OPENSSL_cleanse(key, CRYPTO_AES_KEY_LEN);
            return -1;
        }
        written += (size_t)n;
    }

    if (close(fd) != 0) {
        unlink(path);
        OPENSSL_cleanse(key, CRYPTO_AES_KEY_LEN);
        return -1;
    }
    return 0;
}
