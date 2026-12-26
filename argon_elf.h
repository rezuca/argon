#ifndef ARGON_ELF_H
#define ARGON_ELF_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int is_elf;           /* 1 if valid ELF magic */
    int bits;             /* 32 or 64 */
    uint16_t e_machine;   /* EM_X86_64=62, EM_AARCH64=183, etc. */
    const char *arch;     /* Human-readable arch name */
    int matches_host;     /* 1 if runnable on this host CPU */
} argon_elf_info_t;

int argon_elf_inspect(const char *path, argon_elf_info_t *out);
const char *argon_host_arch_name(void);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_ELF_H */
