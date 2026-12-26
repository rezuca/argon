#define _GNU_SOURCE
#include "argon_seccomp.h"

#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#define ARGON_DENY_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

int argon_install_seccomp(void) {
    struct sock_filter filter[] = {
        /* Load syscall number */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned)offsetof(struct seccomp_data, nr)),

        /* Block high-risk host-escape / kernel-mutation syscalls */
#ifdef SYS_kexec_load
        ARGON_DENY_SYSCALL(SYS_kexec_load),
#endif
#ifdef SYS_init_module
        ARGON_DENY_SYSCALL(SYS_init_module),
#endif
#ifdef SYS_finit_module
        ARGON_DENY_SYSCALL(SYS_finit_module),
#endif
#ifdef SYS_delete_module
        ARGON_DENY_SYSCALL(SYS_delete_module),
#endif
#ifdef SYS_reboot
        ARGON_DENY_SYSCALL(SYS_reboot),
#endif
#ifdef SYS_swapon
        ARGON_DENY_SYSCALL(SYS_swapon),
#endif
#ifdef SYS_swapoff
        ARGON_DENY_SYSCALL(SYS_swapoff),
#endif
#ifdef SYS_bpf
        ARGON_DENY_SYSCALL(SYS_bpf),
#endif
#ifdef SYS_userfaultfd
        ARGON_DENY_SYSCALL(SYS_userfaultfd),
#endif

        /* Allow everything else by default */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -errno;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        return -errno;
    }
    return 0;
}
