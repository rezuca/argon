#ifndef ARGON_CRYPTO_H
#define ARGON_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 180-4 SHA-256 */
void argon_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
int argon_sha256_file(const char *path, uint8_t out[32], char hex_out[65]);

/* RFC 2104 HMAC-SHA256 */
void argon_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[32]);

/* RFC 8439 ChaCha20 keystream XOR */
void argon_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                        uint32_t counter, const uint8_t *in,
                        uint8_t *out, size_t len);

/* Authenticated Encrypt-then-MAC (ChaCha20 + HMAC-SHA256)
 * File format: "ARGN" (4B) | nonce (12B) | ciphertext (N) | hmac_sha256 (32B)
 */
int argon_seal_file(const char *in_path, const char *out_path,
                    const char *passphrase);
int argon_unseal_file(const char *in_path, const char *out_path,
                      const char *passphrase);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_CRYPTO_H */
