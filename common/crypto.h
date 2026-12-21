#ifndef PCSP_CRYPTO_H
#define PCSP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define CRYPTO_SALT_LEN      16
#define CRYPTO_HASH_LEN      32
#define CRYPTO_SHA256_HEX    65
#define CRYPTO_AES_KEY_LEN   32
#define CRYPTO_AES_IV_LEN    12
#define CRYPTO_AES_TAG_LEN   16
#define CRYPTO_PBKDF2_ITERS  100000

/* Generate cryptographically secure random bytes. Returns 0 on success, -1 on error. */
int crypto_random_bytes(uint8_t *out, size_t len);

/* Generate byte_len random bytes encoded as lowercase hex.
 * out must have capacity >= 2 * byte_len + 1. Returns 0 on success, -1 on error. */
int crypto_random_hex(char *out, size_t byte_len);

/* Compute SHA-256 of a memory buffer as 64 lowercase hex chars + NUL.
 * Returns 0 on success, -1 on error. */
int crypto_sha256_buf(const uint8_t *data, size_t len, char out_hex[CRYPTO_SHA256_HEX]);

/* Compute SHA-256 of a file (read in 32 KB chunks) as 64 lowercase hex chars + NUL.
 * Returns 0 on success, -1 on error. */
int crypto_sha256_file(const char *path, char out_hex[CRYPTO_SHA256_HEX]);

/* Derive a 32-byte password hash using PBKDF2-HMAC-SHA256 (100,000 iterations).
 * Returns 0 on success, -1 on error. */
int crypto_hash_password(const char *pass,
                         const uint8_t salt[CRYPTO_SALT_LEN],
                         uint8_t out_hash[CRYPTO_HASH_LEN]);

/* Verify a password against salt and expected_hash in constant time.
 * Returns 1 if valid, 0 if mismatch, -1 on error. */
int crypto_verify_password(const char *pass,
                           const uint8_t salt[CRYPTO_SALT_LEN],
                           const uint8_t expected_hash[CRYPTO_HASH_LEN]);

/* Encrypt plaintext with AES-256-GCM. Generates a random 12-byte IV.
 * ct must have capacity >= pt_len (may be NULL if pt_len == 0).
 * Returns 0 on success, -1 on error. */
int crypto_aes_gcm_encrypt(const uint8_t key[CRYPTO_AES_KEY_LEN],
                           const uint8_t *pt, size_t pt_len,
                           uint8_t iv[CRYPTO_AES_IV_LEN],
                           uint8_t tag[CRYPTO_AES_TAG_LEN],
                           uint8_t *ct);

/* Decrypt ciphertext with AES-256-GCM and verify the 16-byte authentication tag.
 * pt must have capacity >= ct_len (may be NULL if ct_len == 0).
 * Returns 0 on success, -1 on authentication failure or error. */
int crypto_aes_gcm_decrypt(const uint8_t key[CRYPTO_AES_KEY_LEN],
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t iv[CRYPTO_AES_IV_LEN],
                           const uint8_t tag[CRYPTO_AES_TAG_LEN],
                           uint8_t *pt);

/* Load a 32-byte master key from path, or generate and save one with mode 0600
 * if the file does not exist. Returns 0 on success, -1 on error. */
int crypto_load_or_create_key(const char *path, uint8_t key[CRYPTO_AES_KEY_LEN]);

#endif
