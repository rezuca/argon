#include "argon_ffi.h"
#include "argon_crypto.h"
#include "argon_doctor.h"
#include "argon_oci.h"
#include "argon_state.h"

#include <stdint.h>

const char *argon_ffi_version(void) {
    return "1.0.0";
}

int64_t argon_ffi_pull(const char *image_ref) {
    char home[256], rootfs[512];
    int rc = argon_default_home(home, sizeof(home));
    if (rc < 0) return (int64_t)rc;
    return (int64_t)argon_oci_pull(image_ref, home, rootfs, sizeof(rootfs));
}

int64_t argon_ffi_doctor(const char *rootfs, int64_t fix) {
    char home[256];
    int rc = argon_default_home(home, sizeof(home));
    if (rc < 0) return (int64_t)rc;
    return (int64_t)argon_doctor_run(home, rootfs, fix ? 1 : 0);
}

int64_t argon_ffi_ps(void) {
    char home[256];
    int rc = argon_default_home(home, sizeof(home));
    if (rc < 0) return (int64_t)rc;
    return (int64_t)argon_state_list(home);
}

int64_t argon_ffi_stop(const char *id) {
    char home[256];
    int rc = argon_default_home(home, sizeof(home));
    if (rc < 0) return (int64_t)rc;
    return (int64_t)argon_state_stop(home, id);
}

int64_t argon_ffi_rm(const char *id) {
    char home[256];
    int rc = argon_default_home(home, sizeof(home));
    if (rc < 0) return (int64_t)rc;
    return (int64_t)argon_state_rm(home, id);
}

int64_t argon_ffi_sha256(const char *path, char hex_out[65]) {
    uint8_t digest[32];
    return (int64_t)argon_sha256_file(path, digest, hex_out);
}

int64_t argon_ffi_seal(const char *in_path, const char *out_path, const char *passphrase) {
    return (int64_t)argon_seal_file(in_path, out_path, passphrase);
}

int64_t argon_ffi_unseal(const char *in_path, const char *out_path, const char *passphrase) {
    return (int64_t)argon_unseal_file(in_path, out_path, passphrase);
}
