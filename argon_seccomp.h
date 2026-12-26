#ifndef ARGON_SECCOMP_H
#define ARGON_SECCOMP_H

#ifdef __cplusplus
extern "C" {
#endif

/* Install a minimal hardened seccomp-bpf filter blocking high-risk
 * container-escape syscalls (module loading, kexec, reboot, swap, bpf).
 * Returns 0 on success, negative errno on failure or unsupported kernel.
 */
int argon_install_seccomp(void);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_SECCOMP_H */
