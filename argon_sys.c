#define _GNU_SOURCE
#include "argon_sys.h"
#include "argon_elf.h"
#include "argon_seccomp.h"
#include <time.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARGON_STACK_SIZE (1024 * 1024)

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static void set_err(argon_result_t *res, int code, const char *fmt, ...) {
    if (!res) return;
    res->err = code;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(res->err_msg, sizeof(res->err_msg), fmt, ap);
    va_end(ap);
}

int argon_write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_CREAT, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(data);
    ssize_t wr = write(fd, data, len);
    int saved = errno;
    close(fd);
    if (wr < 0 || (size_t)wr != len) return saved ? -saved : -EIO;
    return 0;
}

int argon_mkdir_p(const char *path, uint32_t mode) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -EINVAL;
    memcpy(tmp, path, len + 1);
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
                return -errno;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    return 0;
}

int argon_parse_volume(const char *spec, argon_volume_t *out) {
    if (!spec || spec[0] == '\0' || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    const char *c1 = strchr(spec, ':');
    if (!c1) return -EINVAL;
    size_t hlen = (size_t)(c1 - spec);
    if (hlen == 0 || hlen >= sizeof(out->host_path)) return -EINVAL;
    memcpy(out->host_path, spec, hlen);
    out->host_path[hlen] = '\0';

    const char *rest = c1 + 1;
    const char *c2 = strchr(rest, ':');
    if (c2) {
        size_t clen = (size_t)(c2 - rest);
        if (clen == 0 || clen >= sizeof(out->container_path)) return -EINVAL;
        memcpy(out->container_path, rest, clen);
        out->container_path[clen] = '\0';
        if (strcmp(c2 + 1, "ro") == 0) out->readonly = 1;
    } else {
        if (strlen(rest) == 0 || strlen(rest) >= sizeof(out->container_path)) return -EINVAL;
        snprintf(out->container_path, sizeof(out->container_path), "%s", rest);
    }
    return 0;
}

static void apply_masked_proc(void) {
    const char *masked[] = {
        "/proc/kcore",
        "/proc/keys",
        "/proc/timer_list",
        "/proc/sched_debug",
        NULL
    };
    for (int i = 0; masked[i]; i++) {
        if (access(masked[i], F_OK) == 0) {
            mount("/dev/null", masked[i], NULL, MS_BIND | MS_RDONLY, NULL);
        }
    }
}

static void apply_volumes(const argon_config_t *cfg) {
    if (!cfg || !cfg->rootfs) return;
    for (size_t i = 0; i < cfg->volume_count && i < ARGON_MAX_VOLUMES; i++) {
        const argon_volume_t *v = &cfg->volumes[i];
        char target[PATH_MAX];
        int n = snprintf(target, sizeof(target), "%s/%s",
                         cfg->rootfs, v->container_path[0] == '/' ? v->container_path + 1 : v->container_path);
        if (n <= 0 || (size_t)n >= sizeof(target)) continue;
        argon_mkdir_p(target, 0755);
        if (mount(v->host_path, target, NULL, MS_BIND | MS_REC, NULL) == 0 && v->readonly) {
            mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
        }
    }
}

int argon_mount_overlay(const char *lower, const char *upper,
                        const char *work, const char *merged) {
    if (!lower || !upper || !work || !merged) return -EINVAL;
    int rc;
    if ((rc = argon_mkdir_p(upper, 0755)) < 0) return rc;
    if ((rc = argon_mkdir_p(work, 0755)) < 0) return rc;
    if ((rc = argon_mkdir_p(merged, 0755)) < 0) return rc;

    char opts[PATH_MAX * 3];
    int n = snprintf(opts, sizeof(opts),
                     "lowerdir=%s,upperdir=%s,workdir=%s",
                     lower, upper, work);
    if (n < 0 || (size_t)n >= sizeof(opts)) return -ENAMETOOLONG;

    if (mount("overlay", merged, "overlay", 0, opts) != 0) {
        return -errno;
    }
    return 0;
}

int argon_apply_cgroups_v2(const char *name, int pid,
                           uint64_t mem_bytes, uint32_t cpu_pct,
                           uint32_t pids_max) {
    if (!name || name[0] == '\0' || pid <= 0) return -EINVAL;

    char cg_dir[PATH_MAX - 64];
    int dn = snprintf(cg_dir, sizeof(cg_dir), "/sys/fs/cgroup/argon/%s", name);
    if (dn < 0 || (size_t)dn >= sizeof(cg_dir)) return -ENAMETOOLONG;
    int rc = argon_mkdir_p(cg_dir, 0755);
    if (rc < 0) return rc;

    char path[PATH_MAX];
    char buf[128];

    if (mem_bytes > 0) {
        snprintf(path, sizeof(path), "%s/memory.max", cg_dir);
        snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)mem_bytes);
        if ((rc = argon_write_file(path, buf)) < 0) return rc;
    }

    if (cpu_pct > 0) {
        /* 100ms period; quota = cpu_pct * 1000 us */
        unsigned long long quota = (unsigned long long)cpu_pct * 1000ULL;
        snprintf(path, sizeof(path), "%s/cpu.max", cg_dir);
        snprintf(buf, sizeof(buf), "%llu 100000\n", quota);
        if ((rc = argon_write_file(path, buf)) < 0) return rc;
    }

    if (pids_max > 0) {
        snprintf(path, sizeof(path), "%s/pids.max", cg_dir);
        snprintf(buf, sizeof(buf), "%u\n", pids_max);
        if ((rc = argon_write_file(path, buf)) < 0) return rc;
    }

    snprintf(path, sizeof(path), "%s/cgroup.procs", cg_dir);
    snprintf(buf, sizeof(buf), "%d\n", pid);
    return argon_write_file(path, buf);
}

static int run_proot_fallback(const argon_config_t *cfg, argon_result_t *res, uint64_t t0) {
    if (!cfg->rootfs || !cfg->rootfs[0]) return -EINVAL;

    size_t argc = 0;
    while (cfg->argv[argc]) argc++;

    /* proot -r <rootfs> -0 -w <workdir> [-b host:ctr ...] <cmd...> */
    size_t max_args = 8 + cfg->volume_count * 2 + argc + 1;
    char **pargv = (char **)calloc(max_args, sizeof(char *));
    if (!pargv) return -ENOMEM;

    size_t k = 0;
    pargv[k++] = "proot";
    pargv[k++] = "-r";
    pargv[k++] = (char *)cfg->rootfs;
    pargv[k++] = "-0";
    pargv[k++] = "-w";
    pargv[k++] = (char *)((cfg->workdir && cfg->workdir[0]) ? cfg->workdir : "/");

    char vol_specs[ARGON_MAX_VOLUMES][520];
    for (size_t i = 0; i < cfg->volume_count && i < ARGON_MAX_VOLUMES; i++) {
        snprintf(vol_specs[i], sizeof(vol_specs[i]), "%s:%s",
                 cfg->volumes[i].host_path, cfg->volumes[i].container_path);
        pargv[k++] = "-b";
        pargv[k++] = vol_specs[i];
    }
    for (size_t i = 0; i < argc; i++) pargv[k++] = cfg->argv[i];
    pargv[k] = NULL;

    /* Resolve proot binary on host PATH before replacing PATH for guest */
    char proot_bin[PATH_MAX];
    proot_bin[0] = '\0';
    const char *host_path = getenv("PATH");
    if (host_path) {
        const char *p = host_path;
        while (*p) {
            const char *col = strchr(p, ':');
            size_t len = col ? (size_t)(col - p) : strlen(p);
            if (len > 0 && len + 7 < sizeof(proot_bin)) {
                memcpy(proot_bin, p, len);
                snprintf(proot_bin + len, sizeof(proot_bin) - len, "/proot");
                if (access(proot_bin, X_OK) == 0) break;
                proot_bin[0] = '\0';
            }
            if (!col) break;
            p = col + 1;
        }
    }
    if (!proot_bin[0]) {
        free(pargv);
        return -ENOENT;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        free(pargv);
        return -e;
    }

    if (pid == 0) {
        unsetenv("LD_PRELOAD");
        setenv("PATH", "/bin:/sbin:/usr/bin:/usr/sbin", 1);
        execv(proot_bin, pargv);
        _exit(127);
    }
    res->pid = (int)pid;
    int status = 0;
    waitpid(pid, &status, 0);
    res->elapsed_us = now_us() - t0;
    free(pargv);

    if (WIFEXITED(status)) res->exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) res->exit_code = 128 + WTERMSIG(status);
    res->err = 0;
    res->err_msg[0] = '\0';
    return 0;
}

static int pivot_root_sys(const char *new_root, const char *put_old) {
    return (int)syscall(SYS_pivot_root, new_root, put_old);
}

static int setup_rootfs(const char *rootfs) {
    /* Prevent mount propagation back to the host */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        return -errno;
    }

    /* Bind-mount rootfs onto itself so pivot_root accepts it */
    if (mount(rootfs, rootfs, NULL, MS_BIND | MS_REC, NULL) != 0) {
        return -errno;
    }

    char old_root[PATH_MAX];
    snprintf(old_root, sizeof(old_root), "%s/.argon_old", rootfs);
    if (mkdir(old_root, 0700) != 0 && errno != EEXIST) {
        return -errno;
    }

    if (pivot_root_sys(rootfs, old_root) == 0) {
        if (chdir("/") != 0) return -errno;
        if (umount2("/.argon_old", MNT_DETACH) != 0) {
            /* Non-fatal: continue */
        }
        rmdir("/.argon_old");
    } else {
        /* Fallback to chroot when kernel blocks pivot_root (e.g. restricted userns) */
        if (chdir(rootfs) != 0) return -errno;
        if (chroot(".") != 0) return -errno;
        if (chdir("/") != 0) return -errno;
    }

    /* Minimal virtual filesystems */
    mkdir("/proc", 0555);
    mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);

    mkdir("/tmp", 01777);
    mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=64m");

    mkdir("/dev", 0755);
    return 0;
}

typedef struct {
    const argon_config_t *cfg;
    int sync_rd;
    int err_wr;
} child_ctx_t;

static void report_child_err(int fd, int err_code) {
    ssize_t ignored = write(fd, &err_code, sizeof(err_code));
    (void)ignored;
}

static int child_entry(void *arg) {
    child_ctx_t *ctx = (child_ctx_t *)arg;
    const argon_config_t *cfg = ctx->cfg;

    /* Wait until parent configures userns maps and cgroups */
    char token = 0;
    ssize_t n = read(ctx->sync_rd, &token, 1);
    close(ctx->sync_rd);
    if (n != 1 || token != 'G') {
        report_child_err(ctx->err_wr, ECHILD);
        _exit(126);
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        report_child_err(ctx->err_wr, errno);
        _exit(126);
    }

    if ((cfg->ns_flags & ARGON_NS_UTS) && cfg->hostname && cfg->hostname[0]) {
        if (sethostname(cfg->hostname, strlen(cfg->hostname)) != 0) {
            report_child_err(ctx->err_wr, errno);
            _exit(126);
        }
    }

    if (cfg->rootfs && cfg->rootfs[0]) {
        apply_volumes(cfg);
        int rc = setup_rootfs(cfg->rootfs);
        if (rc < 0) {
            report_child_err(ctx->err_wr, -rc);
            _exit(126);
        }
        if (cfg->mask_proc) {
            apply_masked_proc();
        }
    }

    if (cfg->readonly_rootfs && cfg->rootfs && cfg->rootfs[0]) {
        if (mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
            /* Non-fatal if restricted userns rejects remount */
        }
    }

    const char *wd = (cfg->workdir && cfg->workdir[0]) ? cfg->workdir : "/";
    if (chdir(wd) != 0) {
        report_child_err(ctx->err_wr, errno);
        _exit(126);
    }

    if (cfg->arch_check) {
        argon_elf_info_t info;
        if (argon_elf_inspect(cfg->argv[0], &info) > 0 && !info.matches_host) {
            report_child_err(ctx->err_wr, ENOEXEC);
            _exit(126);
        }
    }

    if (cfg->enable_seccomp) {
        if (argon_install_seccomp() < 0) {
            report_child_err(ctx->err_wr, EPERM);
            _exit(126);
        }
    }

    close(ctx->err_wr);

    unsetenv("LD_PRELOAD");
    if (cfg->envp) {
        execve(cfg->argv[0], cfg->argv, cfg->envp);
    } else {
        setenv("PATH", "/bin:/sbin:/usr/bin:/usr/sbin", 1);
        execv(cfg->argv[0], cfg->argv);
    }
    _exit(127);
}

static int write_userns_maps(int pid) {
    char path[PATH_MAX];
    char buf[128];
    uid_t uid = getuid();
    gid_t gid = getgid();

    snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);
    int rc = argon_write_file(path, "deny\n");
    if (rc < 0 && rc != -ENOENT) return rc;

    snprintf(path, sizeof(path), "/proc/%d/uid_map", pid);
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)uid);
    if ((rc = argon_write_file(path, buf)) < 0) return rc;

    snprintf(path, sizeof(path), "/proc/%d/gid_map", pid);
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)gid);
    return argon_write_file(path, buf);
}

int argon_spawn(const argon_config_t *cfg, argon_result_t *res) {
    if (!cfg || !res || !cfg->argv || !cfg->argv[0]) {
        set_err(res, EINVAL, "invalid argon_config_t or missing argv");
        return -EINVAL;
    }
    memset(res, 0, sizeof(*res));
    uint64_t t0 = now_us();

    /* Optional overlayfs mount before clone */
    if (cfg->lower_dir && cfg->upper_dir && cfg->work_dir && cfg->rootfs) {
        int orc = argon_mount_overlay(cfg->lower_dir, cfg->upper_dir,
                                      cfg->work_dir, cfg->rootfs);
        if (orc < 0) {
            set_err(res, -orc, "overlayfs mount failed: %s", strerror(-orc));
            return orc;
        }
    }

    int sync_pipe[2];
    int err_pipe[2];
    if (pipe2(sync_pipe, O_CLOEXEC) != 0) {
        int e = errno;
        set_err(res, e, "pipe2(sync) failed: %s", strerror(e));
        return -e;
    }
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        int e = errno;
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        set_err(res, e, "pipe2(err) failed: %s", strerror(e));
        return -e;
    }

    void *stack = malloc(ARGON_STACK_SIZE);
    if (!stack) {
        close(sync_pipe[0]); close(sync_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        set_err(res, ENOMEM, "failed to allocate clone stack");
        return -ENOMEM;
    }

    int flags = SIGCHLD;
    if (cfg->ns_flags & ARGON_NS_UTS)  flags |= CLONE_NEWUTS;
    if (cfg->ns_flags & ARGON_NS_PID)  flags |= CLONE_NEWPID;
    if (cfg->ns_flags & ARGON_NS_IPC)  flags |= CLONE_NEWIPC;
    if (cfg->ns_flags & ARGON_NS_MNT)  flags |= CLONE_NEWNS;
    if (cfg->ns_flags & ARGON_NS_NET)  flags |= CLONE_NEWNET;
    if (cfg->ns_flags & ARGON_NS_USER) flags |= CLONE_NEWUSER;

    child_ctx_t ctx = {
        .cfg = cfg,
        .sync_rd = sync_pipe[0],
        .err_wr = err_pipe[1]
    };

    char *stack_top = (char *)stack + ARGON_STACK_SIZE;
    int pid = clone(child_entry, stack_top, flags, &ctx);
    int clone_err = errno;

    close(sync_pipe[0]);
    close(err_pipe[1]);

    if (pid < 0) {
        close(sync_pipe[1]);
        close(err_pipe[0]);
        free(stack);
        if (cfg->proot_fallback && (clone_err == EINVAL || clone_err == EPERM)) {
            int frc = run_proot_fallback(cfg, res, t0);
            if (frc == 0) return 0;
            set_err(res, -frc, "proot fallback failed: %s", strerror(-frc));
            return frc;
        }
        set_err(res, clone_err, "clone() failed: %s", strerror(clone_err));
        return -clone_err;
    }
    res->pid = pid;

    if (cfg->rootless && (cfg->ns_flags & ARGON_NS_USER)) {
        int mrc = write_userns_maps(pid);
        if (mrc < 0) {
            set_err(res, -mrc, "userns map failed: %s", strerror(-mrc));
            char abort_tok = 'X';
            ssize_t ig = write(sync_pipe[1], &abort_tok, 1);
            (void)ig;
            close(sync_pipe[1]);
            close(err_pipe[0]);
            waitpid(pid, NULL, 0);
            free(stack);
            return mrc;
        }
    }

    if (cfg->cgroup_name && cfg->cgroup_name[0] &&
        (cfg->mem_limit_bytes > 0 || cfg->cpu_quota_pct > 0 || cfg->pids_max > 0)) {
        /* Best-effort when running rootless without delegated cgroup */
        (void)argon_apply_cgroups_v2(cfg->cgroup_name, pid,
                                     cfg->mem_limit_bytes,
                                     cfg->cpu_quota_pct,
                                     cfg->pids_max);
    }

    char go_tok = 'G';
    ssize_t wr = write(sync_pipe[1], &go_tok, 1);
    (void)wr;
    close(sync_pipe[1]);

    int child_err = 0;
    ssize_t rd = read(err_pipe[0], &child_err, sizeof(child_err));
    close(err_pipe[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    res->elapsed_us = now_us() - t0;
    free(stack);

    if (rd == (ssize_t)sizeof(child_err) && child_err != 0) {
        set_err(res, child_err, "container init failed: %s", strerror(child_err));
        res->exit_code = 126;
        return -child_err;
    }

    if (WIFEXITED(status)) {
        res->exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res->exit_code = 128 + WTERMSIG(status);
    }
    return 0;
}
