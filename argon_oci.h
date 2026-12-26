#ifndef ARGON_OCI_H
#define ARGON_OCI_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARGON_OCI_MAX_LAYERS 64

typedef struct {
    char registry[128];     /* e.g. registry-1.docker.io, ghcr.io */
    char repository[256];   /* e.g. library/alpine */
    char reference[128];    /* tag or sha256:... digest */
    int is_digest;          /* 1 if reference is a digest */
} argon_image_ref_t;

typedef struct {
    char config_digest[80];
    char layer_digests[ARGON_OCI_MAX_LAYERS][80];
    size_t layer_count;
} argon_oci_manifest_t;

/* Parse an OCI image reference (e.g. "alpine", "alpine:3.20", "ghcr.io/org/app:v1"). */
int argon_oci_parse_ref(const char *ref, argon_image_ref_t *out);

/* Build standard OCI v2 HTTP endpoints. */
int argon_oci_auth_url(const argon_image_ref_t *ref, char *buf, size_t buf_sz);
int argon_oci_manifest_url(const argon_image_ref_t *ref, char *buf, size_t buf_sz);
int argon_oci_blob_url(const argon_image_ref_t *ref, const char *digest,
                       char *buf, size_t buf_sz);

/* Extract config & layer sha256 digests from an OCI v2 manifest JSON string. */
int argon_oci_parse_manifest(const char *json, argon_oci_manifest_t *out);

/* Compute local content-addressed blob path: <argon_home>/blobs/sha256/<hex> */
int argon_oci_blob_path(const char *argon_home, const char *digest,
                        char *buf, size_t buf_sz);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_OCI_H */
/* Extra v0.2 multi-arch & live pull helpers */
const char *argon_oci_host_arch(void);
int argon_oci_select_platform_digest(const char *index_json, const char *target_arch,
                                     char *out_digest, size_t out_sz);
int argon_oci_pull(const char *image_ref, const char *argon_home,
                   char *out_rootfs, size_t out_sz);
