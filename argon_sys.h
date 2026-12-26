#ifndef ARGON_SYS_H
#define ARGON_SYS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Isolation flags bitmask */
#define ARGON_NS_UTS     (1u << 0)
#define ARGON_NS_PID     (1u << 1)
#define ARGON_NS_IPC     (1u << 2)
#define ARGON_NS_MNT     (1u << 3)
#define ARGON_NS_NET     (1u << 4)
#define ARGON_NS_USER    (1u << 5)
#define ARGON_NS_DEFAULT (ARGON_NS_UTS | ARGON_NS_PID | ARGON_NS_IPC | ARGON_NS_MNT)

#define ARGON_MAX_VOLUMES 16

typedef struct {
    char host_path[256];
    char container_path[256];
    int readonly;
} argon_volume_t;

typedef struct {
    const char *id;            /* Short container ID */
    const char *hostname;      /* Container UTS hostname */
    const char *rootfs;        /* Target merged or raw rootfs path */
    const char *lower_dir;     /* Optional overlayfs lowerdir */
    const char *upper_dir;     /* Optional overlayfs upperdir */
    const char *work_dir;      /* Optional overlayfs workdir */
    const char *cgroup_name;   /* Optional cgroups v2 subdir under /sys/fs/cgroup/argon/ */
    const char *workdir;       /* In-container cwd (default "/") */
    char *const *argv;         /* Null-terminated command argv */
    char *const *envp;         /* Null-terminated environment */
    argon_volume_t volumes[ARGON_MAX_VOLUMES];
    size_t volume_count;
    uint64_t mem_limit_bytes;  /* 0 = unlimited */
    uint32_t cpu_quota_pct;    /* 0 = unlimited, e.g. 50 = 50% of 1 core */
    uint32_t pids_max;         /* 0 = unlimited */
    uint32_t ns_flags;         /* Bitmask of ARGON_NS_* */
    int rootless;              /* 1 = write uid_map/gid_map for current user */
    int readonly_rootfs;       /* 1 = remount rootfs MS_RDONLY after pivot_root */
    int enable_seccomp;        /* 1 = install hardened seccomp-bpf filter */
    int mask_proc;             /* 1 = mask sensitive /proc paths (kcore, keys, etc.) */
    int arch_check;            /* 1 = verify ELF architecture matches host */
    int proot_fallback;        /* 1 = fall back to proot when clone() returns EINVAL/EPERM */
} argon_config_t;

typedef struct {
    int pid;                   /* Child PID on host */
    int exit_code;             /* Exit status or negative signal */
    int err;                   /* errno on failure, 0 on success */
    uint64_t elapsed_us;       /* Total spawn-to-exit wall time (microseconds) */
    char err_msg[256];         /* Human-readable error context */
} argon_result_t;

/* Core runtime entrypoints exposed to Titanium Native FFI or CLI */
int argon_write_file(const char *path, const char *data);
int argon_mkdir_p(const char *path, uint32_t mode);
int argon_parse_volume(const char *spec, argon_volume_t *out);
int argon_mount_overlay(const char *lower, const char *upper,
                        const char *work, const char *merged);
int argon_apply_cgroups_v2(const char *name, int pid,
                           uint64_t mem_bytes, uint32_t cpu_pct,
                           uint32_t pids_max);
int argon_spawn(const argon_config_t *cfg, argon_result_t *res);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_SYS_H */
