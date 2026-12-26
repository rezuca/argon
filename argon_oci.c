#include "argon_oci.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "argon_sys.h"
#include "argon_tar.h"

static int has_registry_host(const char *first_seg) {
    if (!first_seg) return 0;
    return (strchr(first_seg, '.') != NULL) ||
           (strchr(first_seg, ':') != NULL) ||
           (strcmp(first_seg, "localhost") == 0);
}

int argon_oci_parse_ref(const char *ref, argon_image_ref_t *out) {
    if (!ref || ref[0] == '\0' || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    char tmp[512];
    if (strlen(ref) >= sizeof(tmp)) return -ENAMETOOLONG;
    snprintf(tmp, sizeof(tmp), "%s", ref);

    /* Split optional @sha256:... digest first */
    char *at = strchr(tmp, '@');
    if (at) {
        *at = '\0';
        snprintf(out->reference, sizeof(out->reference), "%s", at + 1);
        out->is_digest = 1;
    } else {
        /* Tag is ':' after the last '/' (so registry ports aren't mistaken for tags) */
        char *last_slash = strrchr(tmp, '/');
        char *colon = strrchr(tmp, ':');
        if (colon && (!last_slash || colon > last_slash)) {
            *colon = '\0';
            snprintf(out->reference, sizeof(out->reference), "%s", colon + 1);
        } else {
            snprintf(out->reference, sizeof(out->reference), "latest");
        }
    }

    char *first_slash = strchr(tmp, '/');
    if (first_slash) {
        size_t seg_len = (size_t)(first_slash - tmp);
        char first_seg[128];
        if (seg_len >= sizeof(first_seg)) return -ENAMETOOLONG;
        memcpy(first_seg, tmp, seg_len);
        first_seg[seg_len] = '\0';

        if (has_registry_host(first_seg)) {
            if (strcmp(first_seg, "docker.io") == 0) {
                snprintf(out->registry, sizeof(out->registry), "registry-1.docker.io");
            } else {
                snprintf(out->registry, sizeof(out->registry), "%s", first_seg);
            }
            snprintf(out->repository, sizeof(out->repository), "%s", first_slash + 1);
        } else {
            snprintf(out->registry, sizeof(out->registry), "registry-1.docker.io");
            if (strlen(tmp) >= sizeof(out->repository)) return -ENAMETOOLONG;
            memcpy(out->repository, tmp, strlen(tmp) + 1);
        }
    } else {
        snprintf(out->registry, sizeof(out->registry), "registry-1.docker.io");
        if (strlen(tmp) + 8 >= sizeof(out->repository)) return -ENAMETOOLONG;
        memcpy(out->repository, "library/", 8);
        memcpy(out->repository + 8, tmp, strlen(tmp) + 1);
    }

    if (out->repository[0] == '\0' || out->reference[0] == '\0') {
        return -EINVAL;
    }
    return 0;
}

int argon_oci_auth_url(const argon_image_ref_t *ref, char *buf, size_t buf_sz) {
    if (!ref || !buf || buf_sz == 0) return -EINVAL;
    if (strcmp(ref->registry, "registry-1.docker.io") == 0) {
        int n = snprintf(buf, buf_sz,
                         "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull",
                         ref->repository);
        return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
    }
    if (strcmp(ref->registry, "ghcr.io") == 0) {
        int n = snprintf(buf, buf_sz,
                         "https://ghcr.io/token?scope=repository:%s:pull",
                         ref->repository);
        return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
    }
    buf[0] = '\0';
    return 0;
}

int argon_oci_manifest_url(const argon_image_ref_t *ref, char *buf, size_t buf_sz) {
    if (!ref || !buf || buf_sz == 0) return -EINVAL;
    int n = snprintf(buf, buf_sz, "https://%s/v2/%s/manifests/%s",
                     ref->registry, ref->repository, ref->reference);
    return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
}

int argon_oci_blob_url(const argon_image_ref_t *ref, const char *digest,
                       char *buf, size_t buf_sz) {
    if (!ref || !digest || !buf || buf_sz == 0) return -EINVAL;
    int n = snprintf(buf, buf_sz, "https://%s/v2/%s/blobs/%s",
                     ref->registry, ref->repository, digest);
    return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
}

static int copy_next_sha256(const char *start, const char *limit,
                            char *out, size_t out_sz, const char **after) {
    const char *needle = "\"sha256:";
    const char *p = strstr(start, needle);
    if (!p || (limit && p >= limit)) return 0;
    p += 1; /* skip opening quote */
    const char *end = strchr(p, '"');
    if (!end || (limit && end > limit)) return 0;
    size_t len = (size_t)(end - p);
    if (len == 0 || len >= out_sz) return 0;
    memcpy(out, p, len);
    out[len] = '\0';
    if (after) *after = end + 1;
    return 1;
}

int argon_oci_parse_manifest(const char *json, argon_oci_manifest_t *out) {
    if (!json || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    /* Find optional "config" section digest */
    const char *cfg = strstr(json, "\"config\"");
    if (cfg) {
        const char *cfg_end = strchr(cfg, '}');
        copy_next_sha256(cfg, cfg_end, out->config_digest, sizeof(out->config_digest), NULL);
    }

    /* Find "layers" array and collect sha256 digests in order */
    const char *layers = strstr(json, "\"layers\"");
    if (!layers) return -ENOENT;
    const char *arr_start = strchr(layers, '[');
    const char *arr_end = arr_start ? strchr(arr_start, ']') : NULL;
    if (!arr_start || !arr_end) return -EINVAL;

    const char *cursor = arr_start;
    while (out->layer_count < ARGON_OCI_MAX_LAYERS) {
        const char *next = NULL;
        if (!copy_next_sha256(cursor, arr_end,
                              out->layer_digests[out->layer_count],
                              sizeof(out->layer_digests[0]), &next)) {
            break;
        }
        out->layer_count++;
        cursor = next;
    }

    return (int)out->layer_count;
}

int argon_oci_blob_path(const char *argon_home, const char *digest,
                        char *buf, size_t buf_sz) {
    if (!argon_home || !digest || !buf || buf_sz == 0) return -EINVAL;
    const char *hex = digest;
    if (strncmp(digest, "sha256:", 7) == 0) hex = digest + 7;
    if (strchr(hex, '/') || strstr(hex, "..")) return -EPERM;

    int n = snprintf(buf, buf_sz, "%s/blobs/sha256/%s", argon_home, hex);
    return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
}

const char *argon_oci_host_arch(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__x86_64__) || defined(_M_X64)
    return "amd64";
#elif defined(__arm__)
    return "arm";
#elif defined(__riscv) && (__riscv_xlen == 64)
    return "riscv64";
#else
    return "amd64";
#endif
}

int argon_oci_select_platform_digest(const char *index_json, const char *target_arch,
                                     char *out_digest, size_t out_sz) {
    if (!index_json || !target_arch || !out_digest || out_sz == 0) return -EINVAL;
    out_digest[0] = '\0';

    const char *mans = strstr(index_json, "\"manifests\"");
    if (!mans) return -ENOENT;

    char arch_pat[64];
    snprintf(arch_pat, sizeof(arch_pat), "\"%s\"", target_arch);

    const char *cur = mans;
    while ((cur = strstr(cur, "\"digest\"")) != NULL) {
        const char *digest_val = NULL;
        char dig[80];
        if (!copy_next_sha256(cur, NULL, dig, sizeof(dig), &digest_val)) break;

        /* Look forward inside this manifest object for platform.architecture & os */
        const char *next_dig = strstr(digest_val, "\"digest\"");
        const char *limit = next_dig ? next_dig : (cur + strlen(cur));

        const char *plat = strstr(digest_val, "\"platform\"");
        if (plat && plat < limit) {
            const char *ap = strstr(plat, "\"architecture\"");
            const char *op = strstr(plat, "\"os\"");
            if (ap && ap < limit && op && op < limit) {
                const char *av = strstr(ap + 14, arch_pat);
                const char *ov = strstr(op + 4, "\"linux\"");
                if (av && av < limit && ov && ov < limit) {
                    snprintf(out_digest, out_sz, "%s", dig);
                    return 0;
                }
            }
        }
        cur = digest_val;
    }
    return -ENOENT;
}

static int load_basic_auth(const char *argon_home, const char *registry,
                           char *out_userpass, size_t out_sz) {
    out_userpass[0] = '\0';
    char apath[512];
    snprintf(apath, sizeof(apath), "%s/auth.conf", argon_home);
    FILE *fp = fopen(apath, "r");
    if (!fp) return 0;
    char line[640], reg[128], user[128], tok[384];
    int found = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (sscanf(line, "%127s %127s %383s", reg, user, tok) == 3) {
            if (strcmp(reg, registry) == 0 ||
                (strcmp(reg, "docker.io") == 0 && strcmp(registry, "registry-1.docker.io") == 0)) {
                snprintf(out_userpass, out_sz, "%s:%s", user, tok);
                found = 1;
                break;
            }
        }
    }
    fclose(fp);
    return found;
}

static int run_curl(const char *url, const char *accept_hdr, const char *bearer_tok,
                    const char *basic_auth, const char *out_file) {
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        char auth_hdr[4200];
        char acc_arg[256];
        const char *argv[16];
        int k = 0;
        argv[k++] = "curl";
        argv[k++] = "-fsSL";
        argv[k++] = "--retry";
        argv[k++] = "2";
        if (accept_hdr && accept_hdr[0]) {
            snprintf(acc_arg, sizeof(acc_arg), "Accept: %s", accept_hdr);
            argv[k++] = "-H";
            argv[k++] = acc_arg;
        }
        if (bearer_tok && bearer_tok[0]) {
            snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s", bearer_tok);
            argv[k++] = "-H";
            argv[k++] = auth_hdr;
        }
        if (basic_auth && basic_auth[0]) {
            argv[k++] = "-u";
            argv[k++] = basic_auth;
        }
        argv[k++] = "-o";
        argv[k++] = out_file;
        argv[k++] = url;
        argv[k] = NULL;
        execvp("curl", (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return -EIO;
    return 0;
}

static char *read_text_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > 8 * 1024 * 1024) { fclose(fp); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t nr = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[nr] = '\0';
    return buf;
}

static int extract_token(const char *json, char *out, size_t out_sz) {
    if (!json || !out || out_sz == 0) return 0;
    const char *p = strstr(json, "\"token\"");
    if (!p) p = strstr(json, "\"access_token\"");
    if (!p) return 0;
    p = strchr(p, ':');
    if (!p) return 0;
    p = strchr(p, '"');
    if (!p) return 0;
    p++;
    const char *end = strchr(p, '"');
    if (!end) return 0;
    size_t len = (size_t)(end - p);
    if (len == 0 || len >= out_sz) return 0;
    memcpy(out, p, len);
    out[len] = '\0';
    return 1;
}

static void sanitize_repo_tag(const argon_image_ref_t *ref, char *out, size_t out_sz) {
    size_t k = 0;
    for (const char *p = ref->repository; *p && k + 1 < out_sz; p++) {
        out[k++] = (*p == '/' || *p == ':') ? '_' : *p;
    }
    if (k + 1 < out_sz) out[k++] = '_';
    for (const char *p = ref->reference; *p && k + 1 < out_sz; p++) {
        out[k++] = (*p == '/' || *p == ':') ? '_' : *p;
    }
    out[k] = '\0';
}

int argon_oci_pull(const char *image_ref, const char *argon_home,
                   char *out_rootfs, size_t out_sz) {
    if (!image_ref || !argon_home) return -EINVAL;

    argon_image_ref_t ref;
    int rc = argon_oci_parse_ref(image_ref, &ref);
    if (rc < 0) return rc;

    char blobs_dir[512], tmp_dir[512];
    snprintf(blobs_dir, sizeof(blobs_dir), "%s/blobs/sha256", argon_home);
    snprintf(tmp_dir, sizeof(tmp_dir), "%s/tmp", argon_home);
    if ((rc = argon_mkdir_p(blobs_dir, 0755)) < 0) return rc;
    if ((rc = argon_mkdir_p(tmp_dir, 0755)) < 0) return rc;

    /* 1. Fetch anonymous bearer token if registry uses token auth */
    char auth_url[512], tok_file[544], token[4096];
    token[0] = '\0';
    argon_oci_auth_url(&ref, auth_url, sizeof(auth_url));
    if (auth_url[0]) {
        snprintf(tok_file, sizeof(tok_file), "%s/token.json", tmp_dir);
        printf("[argon:pull] auth -> %s\n", ref.registry);
        char basic_auth[520];
        if (load_basic_auth(argon_home, ref.registry, basic_auth, sizeof(basic_auth))) {
            printf("[argon:pull] using saved auth.conf for %s\n", ref.registry);
        }
        rc = run_curl(auth_url, NULL, NULL, basic_auth, tok_file);
        if (rc == 0) {
            char *tj = read_text_file(tok_file);
            if (tj) { if (!extract_token(tj, token, sizeof(token))) fprintf(stderr, "[argon:pull] warning: token parse failed\n"); free(tj); }
            unlink(tok_file);
        }
    }

    /* 2. Fetch manifest (supports both v2 manifest & multi-arch OCI index) */
    char man_url[512], man_file[544];
    argon_oci_manifest_url(&ref, man_url, sizeof(man_url));
    snprintf(man_file, sizeof(man_file), "%s/manifest.json", tmp_dir);
    const char *accept_idx = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
    printf("[argon:pull] manifest -> %s:%s\n", ref.repository, ref.reference);
    if ((rc = run_curl(man_url, accept_idx, token, NULL, man_file)) < 0) return rc;

    /* Save friendly tag folder name BEFORE resolving multi-arch digest */
    char safe_name[256];
    sanitize_repo_tag(&ref, safe_name, sizeof(safe_name));
    char *mj = read_text_file(man_file);
    unlink(man_file);
    if (!mj) return -EIO;

    /* 3. Resolve multi-arch index if present */
    if (strstr(mj, "\"manifests\"")) {
        char plat_dig[80];
        const char *arch = argon_oci_host_arch();
        if (argon_oci_select_platform_digest(mj, arch, plat_dig, sizeof(plat_dig)) == 0) {
            printf("[argon:pull] multi-arch -> linux/%s (%s)\n", arch, plat_dig);
            free(mj);
            snprintf(ref.reference, sizeof(ref.reference), "%s", plat_dig);
            argon_oci_manifest_url(&ref, man_url, sizeof(man_url));
            const char *accept_man = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
            if ((rc = run_curl(man_url, accept_man, token, NULL, man_file)) < 0) return rc;
            mj = read_text_file(man_file);
            unlink(man_file);
            if (!mj) return -EIO;
        }
    }

    argon_oci_manifest_t man;
    int lcnt = argon_oci_parse_manifest(mj, &man);
    free(mj);
    if (lcnt <= 0) return (lcnt < 0) ? lcnt : -ENOENT;

    /* 4. Prepare target rootfs directory */
    char rootfs[512];
    snprintf(rootfs, sizeof(rootfs), "%s/images/%s/rootfs", argon_home, safe_name);
    if ((rc = argon_mkdir_p(rootfs, 0755)) < 0) return rc;

    /* 5. Download (if uncached) and unpack every layer in order */
    for (size_t i = 0; i < man.layer_count; i++) {
        char bpath[640], burl[512];
        if ((rc = argon_oci_blob_path(argon_home, man.layer_digests[i], bpath, sizeof(bpath))) < 0) return rc;
        struct stat st;
        if (stat(bpath, &st) != 0 || st.st_size == 0) {
            argon_oci_blob_url(&ref, man.layer_digests[i], burl, sizeof(burl));
            printf("[argon:pull] layer %zu/%zu download %s\n", i + 1, man.layer_count, man.layer_digests[i]);
            if ((rc = run_curl(burl, NULL, token, NULL, bpath)) < 0) return rc;
        } else {
            printf("[argon:pull] layer %zu/%zu cached   %s\n", i + 1, man.layer_count, man.layer_digests[i]);
        }
        argon_tar_stats_t ts;
        if ((rc = argon_tar_extract(bpath, rootfs, &ts)) < 0) return rc;
    }

    if (out_rootfs && out_sz > 0) snprintf(out_rootfs, out_sz, "%s", rootfs);
    printf("[argon:pull] ready -> %s\n", rootfs);
    return 0;
}
