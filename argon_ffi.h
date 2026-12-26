#ifndef ARGON_FFI_H
#define ARGON_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Flat C-ABI bridge matching Titanium's ti_to_c_type():
 *   int -> int64_t
 *   str -> const char *
 */
const char *argon_ffi_version(void);
int64_t argon_ffi_pull(const char *image_ref);
int64_t argon_ffi_doctor(const char *rootfs, int64_t fix);
int64_t argon_ffi_ps(void);
int64_t argon_ffi_stop(const char *id);
int64_t argon_ffi_rm(const char *id);
int64_t argon_ffi_sha256(const char *path, char hex_out[65]);
int64_t argon_ffi_seal(const char *in_path, const char *out_path, const char *passphrase);
int64_t argon_ffi_unseal(const char *in_path, const char *out_path, const char *passphrase);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_FFI_H */
