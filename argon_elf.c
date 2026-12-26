#include "argon_elf.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define ARGON_EM_386      3
#define ARGON_EM_ARM      40
#define ARGON_EM_X86_64   62
#define ARGON_EM_AARCH64  183
#define ARGON_EM_RISCV    243

static const char *machine_to_name(uint16_t m) {
    switch (m) {
        case ARGON_EM_386:     return "x86";
        case ARGON_EM_ARM:     return "arm";
        case ARGON_EM_X86_64:  return "x86_64";
        case ARGON_EM_AARCH64: return "aarch64";
        case ARGON_EM_RISCV:   return "riscv64";
        default:               return "unknown";
    }
}

static uint16_t host_machine(void) {
#if defined(__x86_64__) || defined(_M_X64)
    return ARGON_EM_X86_64;
#elif defined(__aarch64__) || defined(_M_ARM64)
    return ARGON_EM_AARCH64;
#elif defined(__arm__)
    return ARGON_EM_ARM;
#elif defined(__riscv) && (__riscv_xlen == 64)
    return ARGON_EM_RISCV;
#elif defined(__i386__)
    return ARGON_EM_386;
#else
    return 0;
#endif
}

const char *argon_host_arch_name(void) {
    return machine_to_name(host_machine());
}

int argon_elf_inspect(const char *path, argon_elf_info_t *out) {
    if (!path || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->arch = "unknown";

    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;

    unsigned char hdr[20];
    ssize_t n = read(fd, hdr, sizeof(hdr));
    int saved = errno;
    close(fd);
    if (n < 0) return -saved;
    if (n < 20) return 0; /* Too short to be ELF, e.g. shell script */

    if (hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        return 0; /* Not an ELF binary (likely #! script) */
    }

    out->is_elf = 1;
    out->bits = (hdr[4] == 2) ? 64 : (hdr[4] == 1) ? 32 : 0;

    int little_endian = (hdr[5] == 1);
    if (little_endian) {
        out->e_machine = (uint16_t)(hdr[18] | ((uint16_t)hdr[19] << 8));
    } else {
        out->e_machine = (uint16_t)(((uint16_t)hdr[18] << 8) | hdr[19]);
    }
    out->arch = machine_to_name(out->e_machine);
    out->matches_host = (out->e_machine == host_machine());
    return 1;
}
