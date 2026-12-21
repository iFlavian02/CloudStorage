#include "common/crypto.h"

#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_random(void)
{
    uint8_t r1[32], r2[32];
    assert(crypto_random_bytes(r1, sizeof(r1)) == 0);
    assert(crypto_random_bytes(r2, sizeof(r2)) == 0);
    assert(memcmp(r1, r2, sizeof(r1)) != 0);
    assert(crypto_random_bytes(NULL, 0) == 0);
    assert(crypto_random_bytes(NULL, 16) == -1);

    char hex1[33], hex2[33];
    assert(crypto_random_hex(hex1, 16) == 0);
    assert(crypto_random_hex(hex2, 16) == 0);
    assert(strlen(hex1) == 32);
    assert(strlen(hex2) == 32);
    assert(strcmp(hex1, hex2) != 0);
    for (size_t i = 0; i < 32; i++) {
        assert(isxdigit((unsigned char)hex1[i]));
        assert(!isupper((unsigned char)hex1[i]));
    }

    char empty_hex[2] = { 'x', 'y' };
    assert(crypto_random_hex(empty_hex, 0) == 0);
    assert(empty_hex[0] == '\0');
}

static void test_sha256_vectors(void)
{
    char hex[CRYPTO_SHA256_HEX];

    /* Empty string */
    assert(crypto_sha256_buf(NULL, 0, hex) == 0);
    assert(strcmp(hex,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* "abc" */
    const char *v1 = "abc";
    assert(crypto_sha256_buf((const uint8_t *)v1, strlen(v1), hex) == 0);
    assert(strcmp(hex,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* 448-bit NIST vector */
    const char *v2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert(crypto_sha256_buf((const uint8_t *)v2, strlen(v2), hex) == 0);
    assert(strcmp(hex,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    /* File SHA-256 across multiple 32 KB chunks */
    const size_t data_len = 80000;
    uint8_t *data = malloc(data_len);
    assert(data != NULL);
    for (size_t i = 0; i < data_len; i++) {
        data[i] = (uint8_t)((i * 131u + 17u) & 0xFFu);
    }

    char expected_hex[CRYPTO_SHA256_HEX];
    assert(crypto_sha256_buf(data, data_len, expected_hex) == 0);

    const char *tmp_path = "/tmp/test_pcs_sha256.bin";
    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    assert(fwrite(data, 1, data_len, fp) == data_len);
    assert(fclose(fp) == 0);

    char file_hex[CRYPTO_SHA256_HEX];
    assert(crypto_sha256_file(tmp_path, file_hex) == 0);
    assert(strcmp(file_hex, expected_hex) == 0);

    unlink(tmp_path);
    free(data);

    assert(crypto_sha256_file("/tmp/nonexistent_pcs_file_xyz", file_hex) == -1);
}

static void test_pbkdf2(void)
{
    uint8_t salt1[CRYPTO_SALT_LEN];
    uint8_t salt2[CRYPTO_SALT_LEN];
    assert(crypto_random_bytes(salt1, sizeof(salt1)) == 0);
    assert(crypto_random_bytes(salt2, sizeof(salt2)) == 0);

    uint8_t hash1[CRYPTO_HASH_LEN];
    uint8_t hash2[CRYPTO_HASH_LEN];
    assert(crypto_hash_password("S3cur3P@ss!", salt1, hash1) == 0);
    assert(crypto_hash_password("S3cur3P@ss!", salt1, hash2) == 0);
    assert(memcmp(hash1, hash2, CRYPTO_HASH_LEN) == 0);

    /* Valid password */
    assert(crypto_verify_password("S3cur3P@ss!", salt1, hash1) == 1);
    /* Wrong password */
    assert(crypto_verify_password("WrongPass!", salt1, hash1) == 0);
    /* Different salt */
    assert(crypto_verify_password("S3cur3P@ss!", salt2, hash1) == 0);

    /* Invalid args */
    assert(crypto_hash_password(NULL, salt1, hash1) == -1);
    assert(crypto_verify_password(NULL, salt1, hash1) == -1);
}

static void test_aes_gcm(void)
{
    uint8_t key[CRYPTO_AES_KEY_LEN];
    assert(crypto_random_bytes(key, sizeof(key)) == 0);

    /* 1. Empty plaintext round-trip */
    uint8_t iv[CRYPTO_AES_IV_LEN];
    uint8_t tag[CRYPTO_AES_TAG_LEN];
    assert(crypto_aes_gcm_encrypt(key, NULL, 0, iv, tag, NULL) == 0);
    assert(crypto_aes_gcm_decrypt(key, NULL, 0, iv, tag, NULL) == 0);

    /* Corrupt tag on empty plaintext */
    tag[0] ^= 0x01;
    assert(crypto_aes_gcm_decrypt(key, NULL, 0, iv, tag, NULL) == -1);

    /* 2. Non-empty plaintext round-trip (~70 KB) */
    const size_t pt_len = 70000;
    uint8_t *pt = malloc(pt_len);
    uint8_t *ct = malloc(pt_len);
    uint8_t *dec = malloc(pt_len);
    assert(pt != NULL && ct != NULL && dec != NULL);

    for (size_t i = 0; i < pt_len; i++) {
        pt[i] = (uint8_t)((i * 73u + 5u) & 0xFFu);
    }

    assert(crypto_aes_gcm_encrypt(key, pt, pt_len, iv, tag, ct) == 0);
    assert(memcmp(pt, ct, pt_len) != 0);

    assert(crypto_aes_gcm_decrypt(key, ct, pt_len, iv, tag, dec) == 0);
    assert(memcmp(pt, dec, pt_len) == 0);

    /* 3. Flip 1 bit in ciphertext -> must fail */
    ct[pt_len / 2] ^= 0x04;
    assert(crypto_aes_gcm_decrypt(key, ct, pt_len, iv, tag, dec) == -1);
    ct[pt_len / 2] ^= 0x04;

    /* 4. Flip 1 bit in tag -> must fail */
    tag[CRYPTO_AES_TAG_LEN - 1] ^= 0x80;
    assert(crypto_aes_gcm_decrypt(key, ct, pt_len, iv, tag, dec) == -1);
    tag[CRYPTO_AES_TAG_LEN - 1] ^= 0x80;

    /* 5. Flip 1 bit in IV -> must fail */
    iv[0] ^= 0x01;
    assert(crypto_aes_gcm_decrypt(key, ct, pt_len, iv, tag, dec) == -1);
    iv[0] ^= 0x01;

    /* 6. Wrong key -> must fail */
    uint8_t wrong_key[CRYPTO_AES_KEY_LEN];
    memcpy(wrong_key, key, sizeof(key));
    wrong_key[0] ^= 0x01;
    assert(crypto_aes_gcm_decrypt(wrong_key, ct, pt_len, iv, tag, dec) == -1);

    /* Original still decrypts cleanly */
    assert(crypto_aes_gcm_decrypt(key, ct, pt_len, iv, tag, dec) == 0);
    assert(memcmp(pt, dec, pt_len) == 0);

    free(pt);
    free(ct);
    free(dec);
}

static void test_load_or_create_key(void)
{
    const char *key_path = "/tmp/test_pcs_master.key";
    unlink(key_path);

    uint8_t k1[CRYPTO_AES_KEY_LEN];
    uint8_t k2[CRYPTO_AES_KEY_LEN];

    assert(crypto_load_or_create_key(key_path, k1) == 0);

    struct stat st;
    assert(stat(key_path, &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    assert(st.st_size == CRYPTO_AES_KEY_LEN);

    assert(crypto_load_or_create_key(key_path, k2) == 0);
    assert(memcmp(k1, k2, CRYPTO_AES_KEY_LEN) == 0);

    unlink(key_path);
}

int main(void)
{
    test_random();
    test_sha256_vectors();
    test_pbkdf2();
    test_aes_gcm();
    test_load_or_create_key();

    printf("test_crypto: all crypto unit tests passed.\n");
    return 0;
}
