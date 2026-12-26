#define _DEFAULT_SOURCE
#include "argon_build.h"
#include "argon_crypto.h"
#include "argon_doctor.h"
#include "argon_elf.h"
#include "argon_sys.h"
#include "argon_net.h"
#include "argon_oci.h"
#include "argon_state.h"
#include "argon_tar.h"

#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void print_usage(const char *prog) {
    printf("argon-boot 1.0.0 (Argon Element 18 — C11 runtime shim, host=%s)\n",
           argon_host_arch_name());
    printf("Usage:\n");
    printf("  %s [flags] --rootfs <dir> -- <cmd> [args...]\n", prog);
    printf("  %s --inspect-elf <binary>\n", prog);
    printf("  %s --extract-layer <file.tar> <dest_dir>\n", prog);
    printf("  %s --parse-ref <image[:tag]>\n", prog);
    printf("  %s --parse-manifest <manifest.json>\n", prog);
    printf("  %s --parse-argonfile <Argonfile>\n", prog);
    printf("  %s --pull <image[:tag]>\n", prog);
    printf("  %s --ps | --stop <id> | --rm <id>\n", prog);
    printf("  %s --sha256 <file>\n", prog);
    printf("  %s --seal <in> <out> <passphrase>\n", prog);
    printf("  %s --unseal <in> <out> <passphrase>\n", prog);
    printf("  %s --doctor [--fix] [--rootfs <dir>]\n", prog);
    printf("  %s --forward <host_port> <target_ip> <target_port>\n", prog);
    printf("  %s --setup-nat <subnet> <ext_if>\n", prog);
    printf("  %s --build-cache <Argonfile>\n", prog);
    printf("  %s --vol-create <name> | --vol-ls | --vol-rm <name>\n", prog);
    printf("  %s --stack-plan <ArgonStack>\n", prog);
    printf("  %s --stack-up <ArgonStack> [--proot-fallback]\n", prog);
    printf("  %s --login <registry> <user> <token>\n", prog);
    printf("  %s --build <Argonfile> <out_rootfs>\n", prog);
    printf("  %s --images | --rmi <name>\n", prog);
    printf("  %s --logs <id> | --exec <id> -- <cmd> [args...]\n", prog);
    printf("\nFlags:\n");
    printf("  --lower <dir> --upper <dir> --work <dir>   Stack copy-on-write overlayfs\n");
    printf("  --hostname <name>                          Set UTS hostname (default argon-box)\n");
    printf("  --workdir <path>                           Set in-container cwd (default /)\n");
    printf("  --mem-mb <n>                               cgroups v2 memory.max (MiB)\n");
    printf("  --cpu <pct>                                cgroups v2 cpu.max (%% of 1 core)\n");
    printf("  --pids <n>                                 cgroups v2 pids.max\n");
    printf("  --rootless                                 Unprivileged USER namespace maps\n");
    printf("  --net-isolate                              Private NET namespace\n");
    printf("  -v, --volume <host:container[:ro]>         Bind-mount host volume (max 16)\n");
    printf("  -p, --publish <host:ctr[/tcp|udp]>         Register port mapping\n");
    printf("  --dns <nameserver>                         Write guest /etc/resolv.conf & /etc/hosts\n");
    printf("  --ro                                       Remount rootfs read-only\n");
    printf("  --mask-proc                                Mask sensitive /proc files\n");
    printf("  --seccomp                                  Install hardened seccomp-bpf filter\n");
    printf("  --arch-check                               Verify ELF arch before exec\n");
    printf("  --proot-fallback                           Use proot when clone() returns EINVAL/EPERM\n");
    printf("  --bench                                    Print wall-clock timing (us/ms)\n");
}

static long long dir_size_bytes(const char *path) {
    DIR *d = opendir(path);
    if (!d) return 0;
    long long total = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[1024];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        struct stat sb;
        if (lstat(child, &sb) != 0) continue;
        if (S_ISDIR(sb.st_mode)) total += dir_size_bytes(child);
        else total += (long long)sb.st_size;
    }
    closedir(d);
    return total;
}

static int remove_tree(const char *path) {
    struct stat sb;
    if (lstat(path, &sb) != 0) return -errno;
    if (!S_ISDIR(sb.st_mode)) return unlink(path) == 0 ? 0 : -errno;
    DIR *d = opendir(path);
    if (!d) return -errno;
    struct dirent *de;
    int rc = 0;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[1024];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        int sub = remove_tree(child);
        if (sub < 0) rc = sub;
    }
    closedir(d);
    if (rmdir(path) != 0) rc = -errno;
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "--inspect-elf") == 0) {
        if (argc < 3) {
            fprintf(stderr, "argon-boot: --inspect-elf requires <binary>\n");
            return 2;
        }
        argon_elf_info_t info;
        int rc = argon_elf_inspect(argv[2], &info);
        if (rc < 0) {
            fprintf(stderr, "argon-boot: inspect failed: %s\n", strerror(-rc));
            return 1;
        }
        if (!info.is_elf) {
            printf("file=%s type=non-elf (script/other) host=%s\n",
                   argv[2], argon_host_arch_name());
            return 0;
        }
        printf("file=%s type=elf%d arch=%s e_machine=%u matches_host=%s host=%s\n",
               argv[2], info.bits, info.arch, (unsigned)info.e_machine,
               info.matches_host ? "yes" : "no", argon_host_arch_name());
        return info.matches_host ? 0 : 3;
    }

    if (strcmp(argv[1], "--extract-layer") == 0) {
        if (argc < 4) {
            fprintf(stderr, "argon-boot: --extract-layer requires <file.tar> <dest_dir>\n");
            return 2;
        }
        uint64_t hash = 0;
        if (argon_file_fnv64(argv[2], &hash) != 0) {
            fprintf(stderr, "argon-boot: cannot read layer '%s'\n", argv[2]);
            return 1;
        }
        argon_tar_stats_t st;
        int rc = argon_tar_extract(argv[2], argv[3], &st);
        if (rc < 0) {
            fprintf(stderr, "argon-boot: extract failed: %s (errno=%d)\n",
                    strerror(-rc), -rc);
            return 1;
        }
        printf("fnv64=%016llx files=%zu dirs=%zu symlinks=%zu bytes=%llu dest=%s\n",
               (unsigned long long)hash, st.files_extracted, st.dirs_created,
               st.symlinks_created, (unsigned long long)st.bytes_written, argv[3]);
        return 0;
    }

    if (strcmp(argv[1], "--parse-ref") == 0) {
        if (argc < 3) {
            fprintf(stderr, "argon-boot: --parse-ref requires <image[:tag]>\n");
            return 2;
        }
        argon_image_ref_t ref;
        int rc = argon_oci_parse_ref(argv[2], &ref);
        if (rc < 0) {
            fprintf(stderr, "argon-boot: invalid image ref '%s'\n", argv[2]);
            return 1;
        }
        char auth_url[512], man_url[512];
        argon_oci_auth_url(&ref, auth_url, sizeof(auth_url));
        argon_oci_manifest_url(&ref, man_url, sizeof(man_url));
        printf("registry=%s\nrepository=%s\nreference=%s\nis_digest=%d\nauth_url=%s\nmanifest_url=%s\n",
               ref.registry, ref.repository, ref.reference, ref.is_digest, auth_url, man_url);
        return 0;
    }

    if (strcmp(argv[1], "--parse-manifest") == 0) {
        if (argc < 3) {
            fprintf(stderr, "argon-boot: --parse-manifest requires <manifest.json>\n");
            return 2;
        }
        FILE *fp = fopen(argv[2], "rb");
        if (!fp) {
            fprintf(stderr, "argon-boot: cannot open '%s'\n", argv[2]);
            return 1;
        }
        fseek(fp, 0, SEEK_END);
        long sz = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        if (sz <= 0 || sz > 4 * 1024 * 1024) {
            fclose(fp);
            fprintf(stderr, "argon-boot: invalid manifest size\n");
            return 1;
        }
        char *buf = (char *)malloc((size_t)sz + 1);
        if (!buf) { fclose(fp); return 1; }
        size_t nr = fread(buf, 1, (size_t)sz, fp);
        fclose(fp);
        buf[nr] = '\0';

        argon_oci_manifest_t man;
        int count = argon_oci_parse_manifest(buf, &man);
        free(buf);
        if (count < 0) {
            fprintf(stderr, "argon-boot: manifest parse failed (rc=%d)\n", count);
            return 1;
        }
        printf("config=%s\nlayers=%zu\n", man.config_digest[0] ? man.config_digest : "none", man.layer_count);
        for (size_t k = 0; k < man.layer_count; k++) {
            char bpath[512];
            argon_oci_blob_path("~/.argon", man.layer_digests[k], bpath, sizeof(bpath));
            printf("layer[%zu]=%s blob=%s\n", k, man.layer_digests[k], bpath);
        }
        return 0;
    }

    if (strcmp(argv[1], "--parse-argonfile") == 0) {
        if (argc < 3) {
            fprintf(stderr, "argon-boot: --parse-argonfile requires <Argonfile>\n");
            return 2;
        }
        argon_build_plan_t plan;
        char err[256];
        int rc = argon_parse_argonfile(argv[2], &plan, err, sizeof(err));
        if (rc < 0) {
            fprintf(stderr, "argon-boot: %s\n", err[0] ? err : strerror(-rc));
            return 1;
        }
        printf("base=%s workdir=%s steps=%zu cmd=%s\n",
               plan.base_image, plan.workdir, plan.step_count,
               plan.cmd[0] ? plan.cmd : "none");
        for (size_t k = 0; k < plan.step_count; k++) {
            printf("  [%zu] L%d %s %s\n", k + 1, plan.steps[k].line_no,
                   argon_step_kind_name(plan.steps[k].kind), plan.steps[k].arg);
        }
        return 0;
    }

    if (strcmp(argv[1], "--pull") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --pull requires <image[:tag]>\n"); return 2; }
        char home[256], rootfs[512];
        argon_default_home(home, sizeof(home));
        int rc = argon_oci_pull(argv[2], home, rootfs, sizeof(rootfs));
        if (rc < 0) { fprintf(stderr, "argon-boot: pull failed: %s (rc=%d)\n", strerror(-rc), rc); return 1; }
        return 0;
    }

    if (strcmp(argv[1], "--ps") == 0) {
        char home[256];
        argon_default_home(home, sizeof(home));
        return argon_state_list(home) == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--stop") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --stop requires <id>\n"); return 2; }
        char home[256];
        argon_default_home(home, sizeof(home));
        int rc = argon_state_stop(home, argv[2]);
        if (rc < 0) { fprintf(stderr, "argon-boot: stop failed: %s\n", strerror(-rc)); return 1; }
        printf("stopped %s\n", argv[2]);
        return 0;
    }

    if (strcmp(argv[1], "--rm") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --rm requires <id>\n"); return 2; }
        char home[256];
        argon_default_home(home, sizeof(home));
        int rc = argon_state_rm(home, argv[2]);
        if (rc < 0) { fprintf(stderr, "argon-boot: rm failed: %s\n", strerror(-rc)); return 1; }
        printf("removed %s\n", argv[2]);
        return 0;
    }

    if (strcmp(argv[1], "--sha256") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --sha256 requires <file>\n"); return 2; }
        uint8_t digest[32];
        char hex[65];
        int rc = argon_sha256_file(argv[2], digest, hex);
        if (rc < 0) { fprintf(stderr, "argon-boot: sha256 failed: %s\n", strerror(-rc)); return 1; }
        printf("sha256:%s  %s\n", hex, argv[2]);
        return 0;
    }

    if (strcmp(argv[1], "--seal") == 0) {
        if (argc < 5) { fprintf(stderr, "argon-boot: --seal requires <in> <out> <passphrase>\n"); return 2; }
        int rc = argon_seal_file(argv[2], argv[3], argv[4]);
        if (rc < 0) { fprintf(stderr, "argon-boot: seal failed: %s\n", strerror(-rc)); return 1; }
        printf("sealed %s -> %s (ChaCha20+HMAC-SHA256)\n", argv[2], argv[3]);
        return 0;
    }

    if (strcmp(argv[1], "--unseal") == 0) {
        if (argc < 5) { fprintf(stderr, "argon-boot: --unseal requires <in> <out> <passphrase>\n"); return 2; }
        int rc = argon_unseal_file(argv[2], argv[3], argv[4]);
        if (rc < 0) { fprintf(stderr, "argon-boot: unseal failed: %s\n", strerror(-rc)); return 1; }
        printf("unsealed %s -> %s (auth ok)\n", argv[2], argv[3]);
        return 0;
    }

    if (strcmp(argv[1], "--doctor") == 0) {
        int fix = 0;
        const char *rf = NULL;
        for (int k = 2; k < argc; k++) {
            if (strcmp(argv[k], "--fix") == 0) fix = 1;
            else if (strcmp(argv[k], "--rootfs") == 0 && k + 1 < argc) rf = argv[++k];
        }
        char home[256];
        argon_default_home(home, sizeof(home));
        return argon_doctor_run(home, rf, fix) == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--forward") == 0) {
        if (argc < 5) { fprintf(stderr, "argon-boot: --forward requires <host_port> <target_ip> <target_port>\n"); return 2; }
        int rc = argon_net_forward_tcp((uint16_t)atoi(argv[2]), argv[3], (uint16_t)atoi(argv[4]));
        if (rc < 0) { fprintf(stderr, "argon-boot: forward failed: %s\n", strerror(-rc)); return 1; }
        return 0;
    }

    if (strcmp(argv[1], "--build-cache") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --build-cache requires <Argonfile>\n"); return 2; }
        argon_build_plan_t plan;
        char err[256];
        if (argon_parse_argonfile(argv[2], &plan, err, sizeof(err)) < 0) {
            fprintf(stderr, "argon-boot: argonfile error: %s\n", err);
            return 1;
        }
        char home[256];
        argon_default_home(home, sizeof(home));
        return argon_build_cache_plan(&plan, home) == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--vol-create") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --vol-create requires <name>\n"); return 2; }
        const char *name = argv[2];
        if (!name[0] || strchr(name, '/') || strstr(name, "..")) {
            fprintf(stderr, "argon-boot: invalid volume name '%s'\n", name);
            return 2;
        }
        char home[256], vdir[320], p[512];
        argon_default_home(home, sizeof(home));
        mkdir(home, 0755);
        snprintf(vdir, sizeof(vdir), "%s/volumes", home);
        mkdir(vdir, 0755);
        snprintf(p, sizeof(p), "%s/%s", vdir, name);
        if (mkdir(p, 0755) != 0 && errno != EEXIST) {
            fprintf(stderr, "argon-boot: vol-create failed: %s\n", strerror(errno));
            return 1;
        }
        printf("%s\n", p);
        return 0;
    }

    if (strcmp(argv[1], "--vol-ls") == 0) {
        char home[256], vdir[320];
        argon_default_home(home, sizeof(home));
        snprintf(vdir, sizeof(vdir), "%s/volumes", home);
        DIR *d = opendir(vdir);
        if (!d) { printf("(no volumes)\n"); return 0; }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            printf("%s\n", de->d_name);
        }
        closedir(d);
        return 0;
    }

    if (strcmp(argv[1], "--vol-rm") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --vol-rm requires <name>\n"); return 2; }
        const char *name = argv[2];
        if (!name[0] || strchr(name, '/') || strstr(name, "..")) {
            fprintf(stderr, "argon-boot: invalid volume name '%s'\n", name);
            return 2;
        }
        char home[256], p[512];
        argon_default_home(home, sizeof(home));
        snprintf(p, sizeof(p), "%s/volumes/%s", home, name);
        if (rmdir(p) != 0) {
            fprintf(stderr, "argon-boot: vol-rm failed: %s (must be empty)\n", strerror(errno));
            return 1;
        }
        printf("removed volume %s\n", name);
        return 0;
    }

    if (strcmp(argv[1], "--stack-plan") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --stack-plan requires <ArgonStack>\n"); return 2; }
        FILE *fp = fopen(argv[2], "r");
        if (!fp) { fprintf(stderr, "argon-boot: open '%s' failed: %s\n", argv[2], strerror(errno)); return 1; }
        char line[512];
        int services = 0;
        char cur_svc[128] = "", cur_img[256] = "", cur_port[64] = "", cur_vol[192] = "", cur_env[192] = "", cur_cmd[256] = "";
        printf("=== argon stack plan: %s ===\n", argv[2]);
        for (;;) {
            int eof = (fgets(line, sizeof(line), fp) == NULL);
            if (!eof) {
                char *p = line;
                while (*p == ' ' || *p == '\t') p++;
                size_t len = strlen(p);
                while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) p[--len] = '\0';
                if (len == 0 || p[0] == '#') continue;
                char key[64] = "", val[384] = "";
                if (sscanf(p, "%63s %383[^\n]", key, val) < 2) continue;
                if (strcmp(key, "service") == 0) {
                    if (cur_svc[0]) {
                        services++;
                        printf("  [%d] service=%s image=%s port=%s vol=%s env=%s cmd=%s\n",
                               services, cur_svc, cur_img[0] ? cur_img : "-", cur_port[0] ? cur_port : "-",
                               cur_vol[0] ? cur_vol : "-", cur_env[0] ? cur_env : "-", cur_cmd[0] ? cur_cmd : "-");
                    }
                    snprintf(cur_svc, sizeof(cur_svc), "%s", val);
                    cur_img[0] = cur_port[0] = cur_vol[0] = cur_env[0] = cur_cmd[0] = '\0';
                } else if (strcmp(key, "image") == 0) {
                    snprintf(cur_img, sizeof(cur_img), "%s", val);
                } else if (strcmp(key, "port") == 0) {
                    snprintf(cur_port, sizeof(cur_port), "%s", val);
                } else if (strcmp(key, "volume") == 0) {
                    snprintf(cur_vol, sizeof(cur_vol), "%s", val);
                } else if (strcmp(key, "env") == 0) {
                    snprintf(cur_env, sizeof(cur_env), "%s", val);
                } else if (strcmp(key, "cmd") == 0) {
                    snprintf(cur_cmd, sizeof(cur_cmd), "%s", val);
                }
            }
            if (eof) {
                if (cur_svc[0]) {
                    services++;
                    printf("  [%d] service=%s image=%s port=%s vol=%s env=%s cmd=%s\n",
                           services, cur_svc, cur_img[0] ? cur_img : "-", cur_port[0] ? cur_port : "-",
                           cur_vol[0] ? cur_vol : "-", cur_env[0] ? cur_env : "-", cur_cmd[0] ? cur_cmd : "-");
                }
                break;
            }
        }
        fclose(fp);
        printf("=== total services: %d ===\n", services);
        return services > 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--stack-up") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --stack-up requires <ArgonStack>\n"); return 2; }
        int use_proot = 0;
        for (int k = 3; k < argc; k++) {
            if (strcmp(argv[k], "--proot-fallback") == 0) use_proot = 1;
        }
        FILE *fp = fopen(argv[2], "r");
        if (!fp) { fprintf(stderr, "argon-boot: open '%s' failed: %s\n", argv[2], strerror(errno)); return 1; }
        char home[256];
        argon_default_home(home, sizeof(home));

        typedef struct {
            char name[128], image[256], vol[192], cmd[256], dep[128];
        } stack_svc_t;
        stack_svc_t svcs[16];
        int nsvc = 0;
        memset(svcs, 0, sizeof(svcs));

        char line[512];
        while (fgets(line, sizeof(line), fp) != NULL) {
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            size_t len = strlen(p);
            while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) p[--len] = '\0';
            if (len == 0 || p[0] == '#') continue;
            char key[64] = "", val[384] = "";
            if (sscanf(p, "%63s %383[^\n]", key, val) < 2) continue;
            if (strcmp(key, "service") == 0 && nsvc < 16) {
                snprintf(svcs[nsvc].name, sizeof(svcs[nsvc].name), "%s", val);
                nsvc++;
            } else if (nsvc > 0) {
                stack_svc_t *s = &svcs[nsvc - 1];
                if (strcmp(key, "image") == 0) snprintf(s->image, sizeof(s->image), "%s", val);
                else if (strcmp(key, "volume") == 0) snprintf(s->vol, sizeof(s->vol), "%s", val);
                else if (strcmp(key, "cmd") == 0) snprintf(s->cmd, sizeof(s->cmd), "%s", val);
                else if (strcmp(key, "depends_on") == 0) snprintf(s->dep, sizeof(s->dep), "%s", val);
            }
        }
        fclose(fp);
        if (nsvc == 0) { fprintf(stderr, "argon-boot: no services found in %s\n", argv[2]); return 1; }

        pid_t pids[16];
        int done[16];
        int rc_map[16];
        memset(pids, 0, sizeof(pids));
        memset(done, 0, sizeof(done));
        memset(rc_map, 0, sizeof(rc_map));
        int failed = 0;
        int remaining = nsvc;
        while (remaining > 0) {
            int progressed = 0;
            for (int i = 0; i < nsvc; i++) {
                if (done[i] || pids[i] > 0) continue;
                stack_svc_t *s = &svcs[i];
                if (s->dep[0]) {
                    int dep_idx = -1;
                    for (int j = 0; j < nsvc; j++) {
                        if (strcmp(svcs[j].name, s->dep) == 0) { dep_idx = j; break; }
                    }
                    if (dep_idx >= 0 && !done[dep_idx]) continue;
                    if (dep_idx >= 0 && rc_map[dep_idx] != 0) {
                        fprintf(stderr, "[stack:up] skipping service=%s (dependency '%s' failed)\n", s->name, s->dep);
                        done[i] = 1; rc_map[i] = 1; failed++; remaining--; progressed = 1;
                        continue;
                    }
                }
            /* Resolve image to local rootfs path (direct path or ~/.argon/images/<repo_tag>/rootfs) */
            char rootfs[640];
            struct stat sb;
            if (stat(s->image, &sb) == 0 && S_ISDIR(sb.st_mode)) {
                snprintf(rootfs, sizeof(rootfs), "%s", s->image);
            } else {
                char tag[256];
                size_t ti = 0;
                int has_slash = (strchr(s->image, '/') != NULL);
                if (!has_slash) {
                    const char *pref = "library_";
                    for (size_t k = 0; pref[k] && ti + 1 < sizeof(tag); k++) tag[ti++] = pref[k];
                }
                for (size_t k = 0; s->image[k] && ti + 1 < sizeof(tag); k++) {
                    char c = s->image[k];
                    tag[ti++] = (c == '/' || c == ':') ? '_' : c;
                }
                tag[ti] = '\0';
                snprintf(rootfs, sizeof(rootfs), "%s/images/%s/rootfs", home, tag);
            }
            /* Resolve named volume prefix (name:/ctr[:ro]) */
            char vol_arg[768] = "";
            if (s->vol[0]) {
                const char *colon = strchr(s->vol, ':');
                if (colon && s->vol[0] != '/') {
                    char vname[128];
                    size_t vn = (size_t)(colon - s->vol);
                    if (vn >= sizeof(vname)) vn = sizeof(vname) - 1;
                    memcpy(vname, s->vol, vn);
                    vname[vn] = '\0';
                    char vhost[448];
                    snprintf(vhost, sizeof(vhost), "%s/volumes/%s", home, vname);
                    mkdir(home, 0755);
                    char vroot[280];
                    snprintf(vroot, sizeof(vroot), "%s/volumes", home);
                    mkdir(vroot, 0755);
                    mkdir(vhost, 0755);
                    snprintf(vol_arg, sizeof(vol_arg), "%s%s", vhost, colon);
                } else {
                    snprintf(vol_arg, sizeof(vol_arg), "%s", s->vol);
                }
            }

            printf("[stack:up] starting service=%s rootfs=%s\n", s->name, rootfs);
            fflush(stdout);
            pid_t pid = fork();
            if (pid == 0) {
                char *cargv[20];
                int ca = 0;
                cargv[ca++] = argv[0];
                cargv[ca++] = "--rootfs";
                cargv[ca++] = rootfs;
                cargv[ca++] = "--hostname";
                cargv[ca++] = s->name;
                cargv[ca++] = "--rootless";
                if (use_proot) cargv[ca++] = "--proot-fallback";
                if (vol_arg[0]) {
                    cargv[ca++] = "-v";
                    cargv[ca++] = vol_arg;
                }
                cargv[ca++] = "--";
                cargv[ca++] = "/bin/sh";
                cargv[ca++] = "-c";
                cargv[ca++] = s->cmd[0] ? s->cmd : "true";
                cargv[ca] = NULL;
                execv(argv[0], cargv);
                perror("execv");
                _exit(127);
            }
                pids[i] = pid;
                progressed = 1;
            }
            if (!progressed) {
                /* Wait for any running service to finish, or break on circular dep */
                int any_running = 0;
                for (int i = 0; i < nsvc; i++) {
                    if (pids[i] > 0 && !done[i]) { any_running = 1; break; }
                }
                if (!any_running) {
                    fprintf(stderr, "[stack:up] error: unresolved circular dependency\n");
                    return 1;
                }
            }
            /* Reap any started services whose pids are live */
            int st = 0;
            pid_t rpid = waitpid(-1, &st, 0);
            if (rpid > 0) {
                for (int i = 0; i < nsvc; i++) {
                    if (pids[i] == rpid) {
                        int code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
                        done[i] = 1;
                        rc_map[i] = code;
                        remaining--;
                        printf("[stack:up] service=%s pid=%d exit=%d\n", svcs[i].name, (int)rpid, code);
                        if (code != 0) failed++;
                        break;
                    }
                }
            }
        }
        return failed == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--login") == 0) {
        if (argc < 5) { fprintf(stderr, "argon-boot: --login requires <registry> <user> <token>\n"); return 2; }
        char home[256], apath[320];
        argon_default_home(home, sizeof(home));
        mkdir(home, 0755);
        snprintf(apath, sizeof(apath), "%s/auth.conf", home);
        FILE *fp = fopen(apath, "w");
        if (!fp) { fprintf(stderr, "argon-boot: auth write failed: %s\n", strerror(errno)); return 1; }
        chmod(apath, 0600);
        fprintf(fp, "%s %s %s\n", argv[2], argv[3], argv[4]);
        fclose(fp);
        printf("[argon:auth] saved credentials for %s -> %s (mode 0600)\n", argv[2], apath);
        return 0;
    }

    if (strcmp(argv[1], "--build") == 0) {
        if (argc < 4) { fprintf(stderr, "argon-boot: --build requires <Argonfile> <out_rootfs>\n"); return 2; }
        argon_build_plan_t plan;
        char err[256];
        if (argon_parse_argonfile(argv[2], &plan, err, sizeof(err)) < 0) {
            fprintf(stderr, "argon-boot: argonfile error: %s\n", err);
            return 1;
        }
        const char *out_root = argv[3];
        mkdir(out_root, 0755);
        char home[256];
        argon_default_home(home, sizeof(home));
        for (size_t i = 0; i < plan.step_count; i++) {
            const argon_build_step_t *st = &plan.steps[i];
            if (st->kind == ARGON_STEP_WORKDIR && st->arg[0] == '/') {
                char wd[640];
                snprintf(wd, sizeof(wd), "%s%s", out_root, st->arg);
                mkdir(wd, 0755);
            } else if (st->kind == ARGON_STEP_COPY) {
                char src[256], dst[256];
                if (sscanf(st->arg, "%255s %255s", src, dst) == 2 &&
                    !strstr(src, "..") && !strstr(dst, "..") && dst[0] == '/') {
                    FILE *in = fopen(src, "rb");
                    if (in) {
                        char outp[640];
                        snprintf(outp, sizeof(outp), "%s%s", out_root, dst);
                        FILE *out = fopen(outp, "wb");
                        if (out) {
                            char buf[4096];
                            size_t n;
                            while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
                            fclose(out);
                            printf("[build] COPY %s -> %s\n", src, outp);
                        }
                        fclose(in);
                    } else {
                        printf("[build] COPY skip (missing src %s)\n", src);
                    }
                }
            }
        }
        return argon_build_cache_plan(&plan, home) == 0 ? 0 : 1;
    }

    if (strcmp(argv[1], "--images") == 0) {
        char home[256], idir[320];
        argon_default_home(home, sizeof(home));
        snprintf(idir, sizeof(idir), "%s/images", home);
        DIR *d = opendir(idir);
        printf("%-36s %s\n", "IMAGE", "SIZE");
        if (!d) return 0;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char p[640];
            snprintf(p, sizeof(p), "%s/%s", idir, de->d_name);
            struct stat sb;
            if (stat(p, &sb) != 0 || !S_ISDIR(sb.st_mode)) continue;
            long long bytes = dir_size_bytes(p);
            if (bytes >= 1024 * 1024)
                printf("%-36s %.2f MiB\n", de->d_name, (double)bytes / (1024.0 * 1024.0));
            else
                printf("%-36s %lld KiB\n", de->d_name, (bytes + 1023) / 1024);
        }
        closedir(d);
        return 0;
    }

    if (strcmp(argv[1], "--rmi") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --rmi requires <image_name>\n"); return 2; }
        const char *name = argv[2];
        if (!name[0] || strchr(name, '/') || strstr(name, "..")) {
            fprintf(stderr, "argon-boot: invalid image name '%s'\n", name);
            return 2;
        }
        char home[256], p[640];
        argon_default_home(home, sizeof(home));
        snprintf(p, sizeof(p), "%s/images/%s", home, name);
        int rc = remove_tree(p);
        if (rc < 0) { fprintf(stderr, "argon-boot: rmi failed: %s\n", strerror(-rc)); return 1; }
        printf("removed image %s\n", name);
        return 0;
    }

    if (strcmp(argv[1], "--logs") == 0) {
        if (argc < 3) { fprintf(stderr, "argon-boot: --logs requires <id>\n"); return 2; }
        const char *id = argv[2];
        if (!id[0] || strchr(id, '/') || strstr(id, "..")) {
            fprintf(stderr, "argon-boot: invalid container id '%s'\n", id);
            return 2;
        }
        char home[256], lp[640];
        argon_default_home(home, sizeof(home));
        snprintf(lp, sizeof(lp), "%s/containers/%s/log", home, id);
        FILE *fp = fopen(lp, "r");
        if (!fp) { fprintf(stderr, "argon-boot: no log for container '%s' (%s)\n", id, lp); return 1; }
        char buf[1024];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) fwrite(buf, 1, n, stdout);
        fclose(fp);
        return 0;
    }

    if (strcmp(argv[1], "--exec") == 0) {
        if (argc < 5) { fprintf(stderr, "argon-boot: --exec requires <id> -- <cmd> [args...]\n"); return 2; }
        const char *id = argv[2];
        if (!id[0] || strchr(id, '/') || strstr(id, "..")) {
            fprintf(stderr, "argon-boot: invalid container id '%s'\n", id);
            return 2;
        }
        int sep = -1;
        for (int k = 3; k < argc; k++) {
            if (strcmp(argv[k], "--") == 0) { sep = k; break; }
        }
        if (sep < 0 || sep + 1 >= argc) {
            fprintf(stderr, "argon-boot: --exec requires '-- <cmd>'\n");
            return 2;
        }
        char home[256], sp[640], rootfs[640] = "";
        argon_default_home(home, sizeof(home));
        snprintf(sp, sizeof(sp), "%s/containers/%s/rootfs", home, id);
        struct stat sb;
        if (stat(sp, &sb) == 0 && S_ISDIR(sb.st_mode)) {
            snprintf(rootfs, sizeof(rootfs), "%s", sp);
        } else {
            /* Fallback: treat id as image dir name under ~/.argon/images/<id>/rootfs */
            snprintf(rootfs, sizeof(rootfs), "%s/images/%s/rootfs", home, id);
            if (stat(rootfs, &sb) != 0 || !S_ISDIR(sb.st_mode)) {
                fprintf(stderr, "argon-boot: container/image '%s' rootfs not found\n", id);
                return 1;
            }
        }
        char *cargv[64];
        int ca = 0;
        cargv[ca++] = argv[0];
        cargv[ca++] = "--rootfs";
        cargv[ca++] = rootfs;
        cargv[ca++] = "--rootless";
        cargv[ca++] = "--proot-fallback";
        cargv[ca++] = "--";
        for (int k = sep + 1; k < argc && ca < 63; k++) cargv[ca++] = argv[k];
        cargv[ca] = NULL;
        execv(argv[0], cargv);
        perror("execv");
        return 127;
    }

    if (strcmp(argv[1], "--setup-nat") == 0) {
        if (argc < 4) { fprintf(stderr, "argon-boot: --setup-nat requires <subnet> <ext_if>\n"); return 2; }
        int rc = argon_net_setup_nat(argv[2], argv[3]);
        if (rc < 0) { fprintf(stderr, "argon-boot: setup-nat failed: %s (requires root/CAP_NET_ADMIN & iptables)\n", strerror(-rc)); return 1; }
        printf("[argon:net] NAT MASQUERADE enabled: %s -> %s\n", argv[2], argv[3]);
        return 0;
    }

    argon_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.hostname = "argon-box";
    cfg.workdir = "/";
    cfg.ns_flags = ARGON_NS_DEFAULT;
    int bench = 0;
    const char *dns_ns = NULL;
    argon_port_map_t ports[ARGON_MAX_PORTS];
    size_t port_count = 0;

    int i = 1;
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--rootfs") == 0 && i + 1 < argc) {
            cfg.rootfs = argv[++i];
        } else if (strcmp(argv[i], "--lower") == 0 && i + 1 < argc) {
            cfg.lower_dir = argv[++i];
        } else if (strcmp(argv[i], "--upper") == 0 && i + 1 < argc) {
            cfg.upper_dir = argv[++i];
        } else if (strcmp(argv[i], "--work") == 0 && i + 1 < argc) {
            cfg.work_dir = argv[++i];
        } else if (strcmp(argv[i], "--hostname") == 0 && i + 1 < argc) {
            cfg.hostname = argv[++i];
        } else if (strcmp(argv[i], "--cgroup") == 0 && i + 1 < argc) {
            cfg.cgroup_name = argv[++i];
        } else if (strcmp(argv[i], "--mem-mb") == 0 && i + 1 < argc) {
            cfg.mem_limit_bytes = (uint64_t)strtoull(argv[++i], NULL, 10) * 1024ULL * 1024ULL;
        } else if (strcmp(argv[i], "--cpu") == 0 && i + 1 < argc) {
            cfg.cpu_quota_pct = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--pids") == 0 && i + 1 < argc) {
            cfg.pids_max = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--net-isolate") == 0) {
            cfg.ns_flags |= ARGON_NS_NET;
        } else if (strcmp(argv[i], "--rootless") == 0) {
            cfg.rootless = 1;
            cfg.ns_flags |= ARGON_NS_USER;
        } else if ((strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--volume") == 0) && i + 1 < argc) {
            if (cfg.volume_count < ARGON_MAX_VOLUMES &&
                argon_parse_volume(argv[++i], &cfg.volumes[cfg.volume_count]) == 0) {
                cfg.volume_count++;
            } else {
                fprintf(stderr, "argon-boot: invalid volume spec\n");
                return 2;
            }
        } else if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--publish") == 0) && i + 1 < argc) {
            if (port_count < ARGON_MAX_PORTS && argon_parse_port_map(argv[++i], &ports[port_count]) == 0) {
                port_count++;
            } else {
                fprintf(stderr, "argon-boot: invalid port map spec\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--dns") == 0 && i + 1 < argc) {
            dns_ns = argv[++i];
        } else if (strcmp(argv[i], "--mask-proc") == 0) {
            cfg.mask_proc = 1;
        } else if (strcmp(argv[i], "--ro") == 0) {
            cfg.readonly_rootfs = 1;
        } else if (strcmp(argv[i], "--seccomp") == 0) {
            cfg.enable_seccomp = 1;
        } else if (strcmp(argv[i], "--arch-check") == 0) {
            cfg.arch_check = 1;
        } else if (strcmp(argv[i], "--proot-fallback") == 0) {
            cfg.proot_fallback = 1;
        } else if (strcmp(argv[i], "--bench") == 0) {
            bench = 1;
        } else if (strcmp(argv[i], "--workdir") == 0 && i + 1 < argc) {
            cfg.workdir = argv[++i];
        } else {
            fprintf(stderr, "argon-boot: unknown flag '%s'\n", argv[i]);
            return 2;
        }
    }

    if (i >= argc) {
        fprintf(stderr, "argon-boot: missing command after '--'\n");
        return 2;
    }

    cfg.argv = &argv[i];
    if (!cfg.cgroup_name && (cfg.mem_limit_bytes || cfg.cpu_quota_pct || cfg.pids_max)) {
        cfg.cgroup_name = "default";
    }

    if (dns_ns && cfg.rootfs) {
        (void)argon_write_guest_dns(cfg.rootfs, cfg.hostname, dns_ns);
    }
    if (port_count > 0 && bench) {
        for (size_t pk = 0; pk < port_count; pk++) {
            fprintf(stderr, "[argon-net] map %u->%u/%s\n",
                    (unsigned)ports[pk].host_port, (unsigned)ports[pk].container_port, ports[pk].proto);
        }
    }
    argon_result_t res;
    int rc = argon_spawn(&cfg, &res);
    if (bench) {
        fprintf(stderr, "[argon-bench] pid=%d elapsed=%llu us (%.3f ms) exit=%d\n",
                res.pid, (unsigned long long)res.elapsed_us,
                (double)res.elapsed_us / 1000.0, res.exit_code);
    }
    if (rc < 0) {
        fprintf(stderr, "argon-boot: %s (errno=%d)\n", res.err_msg, res.err);
        return res.exit_code ? res.exit_code : 1;
    }
    return res.exit_code;
}
