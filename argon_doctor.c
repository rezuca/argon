#define _GNU_SOURCE
#include "argon_doctor.h"
#include "argon_net.h"
#include "argon_sys.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int tool_in_path(const char *name) {
    const char *path = getenv("PATH");
    if (!path) return 0;
    char full[PATH_MAX];
    const char *p = path;
    while (*p) {
        const char *col = strchr(p, ':');
        size_t len = col ? (size_t)(col - p) : strlen(p);
        if (len > 0 && len + strlen(name) + 2 < sizeof(full)) {
            memcpy(full, p, len);
            snprintf(full + len, sizeof(full) - len, "/%s", name);
            if (access(full, X_OK) == 0) return 1;
        }
        if (!col) break;
        p = col + 1;
    }
    return 0;
}

static int clean_stale_tmp(const char *tmp_dir) {
    DIR *d = opendir(tmp_dir);
    if (!d) return 0;
    int removed = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char full[PATH_MAX];
        int n = snprintf(full, sizeof(full), "%s/%s", tmp_dir, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(full) && unlink(full) == 0) removed++;
    }
    closedir(d);
    return removed;
}

int argon_doctor_run(const char *argon_home, const char *rootfs, int fix) {
    int issues = 0;
    int fixed = 0;

    printf("=== argon doctor (mode=%s) ===\n", fix ? "auto-fix" : "check");

    /* 1. Host tool checks */
    const char *req_tools[] = { "curl", "gzip", NULL };
    const char *opt_tools[] = { "zstd", "proot", "ip", NULL };
    for (int i = 0; req_tools[i]; i++) {
        if (tool_in_path(req_tools[i])) {
            printf("[ok]   tool '%s' found\n", req_tools[i]);
        } else {
            printf("[fail] required tool '%s' missing\n", req_tools[i]);
            issues++;
        }
    }
    for (int i = 0; opt_tools[i]; i++) {
        printf("[%s]   optional tool '%s' %s\n",
               tool_in_path(opt_tools[i]) ? "ok" : "warn",
               opt_tools[i],
               tool_in_path(opt_tools[i]) ? "found" : "not installed");
    }

    /* 2. LD_PRELOAD check (Termux pitfall) */
    const char *ldp = getenv("LD_PRELOAD");
    if (ldp && ldp[0]) {
        printf("[warn] LD_PRELOAD is set (%s) — Argon auto-unsets it inside containers\n", ldp);
    } else {
        printf("[ok]   LD_PRELOAD clean\n");
    }

    /* 3. Store directory integrity */
    const char *subdirs[] = { "blobs/sha256", "images", "containers", "tmp", NULL };
    for (int i = 0; subdirs[i]; i++) {
        char dpath[PATH_MAX];
        int dn = snprintf(dpath, sizeof(dpath), "%s/%s", argon_home, subdirs[i]);
        if (dn < 0 || (size_t)dn >= sizeof(dpath)) continue;
        struct stat st;
        if (stat(dpath, &st) == 0 && S_ISDIR(st.st_mode)) {
            printf("[ok]   store dir '%s'\n", dpath);
        } else if (fix && argon_mkdir_p(dpath, 0755) == 0) {
            printf("[fix]  created missing dir '%s'\n", dpath);
            fixed++;
        } else {
            printf("[fail] missing store dir '%s'\n", dpath);
            issues++;
        }
    }

    /* 4. Stale temp files */
    if (fix) {
        char tmp_dir[PATH_MAX];
        snprintf(tmp_dir, sizeof(tmp_dir), "%s/tmp", argon_home);
        int cleaned = clean_stale_tmp(tmp_dir);
        if (cleaned > 0) {
            printf("[fix]  removed %d stale temp file(s)\n", cleaned);
            fixed += cleaned;
        }
    }

    /* 5. Optional rootfs health checks */
    if (rootfs && rootfs[0]) {
        char sh_path[PATH_MAX];
        snprintf(sh_path, sizeof(sh_path), "%s/bin/sh", rootfs);
        int sh_ok = (access(sh_path, X_OK) == 0);
        if (!sh_ok) {
            /* Resolve absolute guest symlinks (e.g. /bin/sh -> /bin/busybox) relative to rootfs */
            char link_target[PATH_MAX];
            ssize_t ln = readlink(sh_path, link_target, sizeof(link_target) - 1);
            if (ln > 0) {
                link_target[ln] = '\0';
                char resolved[PATH_MAX + 64];
                if (link_target[0] == '/') {
                    snprintf(resolved, sizeof(resolved), "%s%s", rootfs, link_target);
                } else {
                    snprintf(resolved, sizeof(resolved), "%s/bin/%s", rootfs, link_target);
                }
                sh_ok = (access(resolved, X_OK) == 0);
            }
        }
        if (sh_ok) {
            printf("[ok]   rootfs '%s/bin/sh' executable\n", rootfs);
        } else {
            printf("[fail] rootfs '%s/bin/sh' missing or not executable\n", rootfs);
            issues++;
        }

        char resolv_path[PATH_MAX];
        snprintf(resolv_path, sizeof(resolv_path), "%s/etc/resolv.conf", rootfs);
        if (access(resolv_path, F_OK) == 0) {
            printf("[ok]   guest DNS /etc/resolv.conf present\n");
        } else if (fix && argon_write_guest_dns(rootfs, "argon-box", "1.1.1.1") == 0) {
            printf("[fix]  wrote missing guest /etc/resolv.conf & /etc/hosts\n");
            fixed++;
        } else {
            printf("[warn] guest /etc/resolv.conf missing (run --doctor --fix)\n");
        }
    }

    printf("=== summary: issues=%d fixed=%d ===\n", issues, fixed);
    return issues;
}
