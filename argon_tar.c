#define _GNU_SOURCE
#include "argon_tar.h"
#include "argon_sys.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/wait.h>

typedef struct {
    char name[100];
    char mode[8];
    char uid[8];
    char gid[8];
    char size[12];
    char mtime[12];
    char chksum[8];
    char typeflag;
    char linkname[100];
    char magic[6];
    char version[2];
    char uname[32];
    char gname[32];
    char devmajor[8];
    char devminor[8];
    char prefix[155];
    char pad[12];
} ustar_hdr_t;

static int is_zero_block(const unsigned char *blk) {
    for (size_t i = 0; i < 512; i++) {
        if (blk[i] != 0) return 0;
    }
    return 1;
}

static uint64_t parse_octal(const char *s, size_t n) {
    uint64_t val = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == ' ' || c == '\0') {
            if (val > 0 || c == '\0') break;
            continue;
        }
        if (c >= '0' && c <= '7') {
            val = (val << 3) | (uint64_t)(c - '0');
        } else {
            break;
        }
    }
    return val;
}

/* Reject absolute paths and any '..' path traversal segment */
static int is_safe_relpath(const char *rel) {
    if (!rel || rel[0] == '\0') return 0;
    if (rel[0] == '/') return 0;
    const char *p = rel;
    while (*p) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) {
            return 0;
        }
        const char *slash = strchr(p, '/');
        if (!slash) break;
        p = slash + 1;
    }
    return 1;
}

static void strip_leading_dotslash(const char *in, char *out, size_t out_sz) {
    while (in[0] == '.' && in[1] == '/') in += 2;
    while (in[0] == '/') in++;
    snprintf(out, out_sz, "%s", in);
}

static int rm_recursive(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return (errno == ENOENT) ? 0 : -errno;
    if (!S_ISDIR(st.st_mode)) {
        return (unlink(path) == 0) ? 0 : -errno;
    }
    DIR *d = opendir(path);
    if (!d) return -errno;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int cn = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (cn > 0 && (size_t)cn < sizeof(child)) {
            rm_recursive(child);
        }
    }
    closedir(d);
    return (rmdir(path) == 0) ? 0 : -errno;
}

static int clear_dir_contents(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return (errno == ENOENT) ? 0 : -errno;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int cn = snprintf(child, sizeof(child), "%s/%s", dir, ent->d_name);
        if (cn > 0 && (size_t)cn < sizeof(child)) {
            rm_recursive(child);
        }
    }
    closedir(d);
    return 0;
}

static int is_gzip_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    unsigned char magic[2] = {0, 0};
    ssize_t n = read(fd, magic, 2);
    close(fd);
    return (n == 2 && magic[0] == 0x1f && magic[1] == 0x8b);
}

static int is_zstd_file(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    unsigned char magic[4] = {0, 0, 0, 0};
    ssize_t n = read(fd, magic, 4);
    close(fd);
    return (n == 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd);
}

static ssize_t read_exact(int fd, void *buf, size_t n) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r == 0) return (got == 0) ? 0 : -EIO;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static int skip_bytes(int fd, int is_pipe, uint64_t n) {
    if (n == 0) return 0;
    if (!is_pipe) {
        return (lseek(fd, (off_t)n, SEEK_CUR) < 0) ? -errno : 0;
    }
    unsigned char buf[1024];
    while (n > 0) {
        size_t chunk = n > sizeof(buf) ? sizeof(buf) : (size_t)n;
        ssize_t r = read_exact(fd, buf, chunk);
        if (r <= 0) return (r < 0) ? (int)r : -EIO;
        n -= (uint64_t)r;
    }
    return 0;
}

static int open_tar_stream(const char *path, pid_t *gz_pid) {
    *gz_pid = -1;
    int use_zstd = is_zstd_file(path);
    if (is_gzip_file(path) || use_zstd) {
        int fds[2];
        if (pipe(fds) != 0) return -errno;
        pid_t pid = fork();
        if (pid < 0) {
            int e = errno;
            close(fds[0]);
            close(fds[1]);
            return -e;
        }
        if (pid == 0) {
            close(fds[0]);
            if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(127);
            close(fds[1]);
            if (use_zstd) execlp("zstd", "zstd", "-dc", "--", path, (char *)NULL);
            else execlp("gzip", "gzip", "-dc", "--", path, (char *)NULL);
            _exit(127);
        }
        close(fds[1]);
        *gz_pid = pid;
        return fds[0];
    }
    return open(path, O_RDONLY);
}

static int ensure_parent_dir(const char *fullpath) {
    char tmp[PATH_MAX];
    size_t len = strlen(fullpath);
    if (len == 0 || len >= sizeof(tmp)) return -ENAMETOOLONG;
    memcpy(tmp, fullpath, len + 1);
    char *slash = strrchr(tmp, '/');
    if (!slash) return 0;
    *slash = '\0';
    return argon_mkdir_p(tmp, 0755);
}

int argon_tar_extract(const char *tar_path, const char *dest_dir,
                      argon_tar_stats_t *stats) {
    if (!tar_path || !dest_dir) return -EINVAL;
    if (stats) memset(stats, 0, sizeof(*stats));

    int rc = argon_mkdir_p(dest_dir, 0755);
    if (rc < 0) return rc;

    pid_t gz_pid = -1;
    int fd = open_tar_stream(tar_path, &gz_pid);
    if (fd < 0) return fd;

    unsigned char blk[512];
    char io_buf[8192];
    int ret = 0;

    for (;;) {
        ssize_t n = read_exact(fd, blk, 512);
        if (n == 0) break;
        if (n != 512) { ret = (n < 0) ? (int)n : -EIO; break; }
        if (is_zero_block(blk)) break;

        const ustar_hdr_t *hdr = (const ustar_hdr_t *)blk;
        char raw_name[257];
        raw_name[0] = '\0';
        if (hdr->prefix[0] != '\0') {
            snprintf(raw_name, sizeof(raw_name), "%.155s/%.100s", hdr->prefix, hdr->name);
        } else {
            snprintf(raw_name, sizeof(raw_name), "%.100s", hdr->name);
        }

        char rel[257];
        strip_leading_dotslash(raw_name, rel, sizeof(rel));
        uint64_t fsize = parse_octal(hdr->size, sizeof(hdr->size));
        uint32_t fmode = (uint32_t)parse_octal(hdr->mode, sizeof(hdr->mode));
        if (fmode == 0) fmode = 0644;

        uint64_t padded = (fsize + 511ULL) & ~511ULL;

        if (rel[0] == '\0' || strcmp(rel, ".") == 0) {
            rc = skip_bytes(fd, gz_pid > 0, padded);
            if (rc < 0) { ret = rc; break; }
            continue;
        }

        if (!is_safe_relpath(rel)) {
            ret = -EPERM; /* Block path traversal */
            break;
        }

        char full[PATH_MAX];
        int fn = snprintf(full, sizeof(full), "%s/%s", dest_dir, rel);
        if (fn < 0 || (size_t)fn >= sizeof(full)) {
            ret = -ENAMETOOLONG;
            break;
        }

        /* OCI layer whiteout handling: .wh..wh..opq clears directory, .wh.<name> removes target */
        const char *base = strrchr(rel, '/');
        base = base ? (base + 1) : rel;
        if (strcmp(base, ".wh..wh..opq") == 0) {
            char dir_only[PATH_MAX];
            snprintf(dir_only, sizeof(dir_only), "%s", full);
            char *sl = strrchr(dir_only, '/');
            if (sl) { *sl = '\0'; clear_dir_contents(dir_only); }
            rc = skip_bytes(fd, gz_pid > 0, padded);
            if (rc < 0) { ret = rc; break; }
            continue;
        }
        if (strncmp(base, ".wh.", 4) == 0 && base[4] != '\0') {
            char target[PATH_MAX];
            const char *slash = strrchr(rel, '/');
            if (slash) {
                size_t dlen = (size_t)(slash - rel);
                snprintf(target, sizeof(target), "%s/%.*s/%s", dest_dir, (int)dlen, rel, base + 4);
            } else {
                snprintf(target, sizeof(target), "%s/%s", dest_dir, base + 4);
            }
            rm_recursive(target);
            rc = skip_bytes(fd, gz_pid > 0, padded);
            if (rc < 0) { ret = rc; break; }
            continue;
        }

        char tf = hdr->typeflag;
        if (tf == '5') {
            rc = argon_mkdir_p(full, fmode | 0700);
            if (rc < 0) { ret = rc; break; }
            if (stats) stats->dirs_created++;
        } else if (tf == '2') {
            char target[101];
            snprintf(target, sizeof(target), "%.100s", hdr->linkname);
            rc = ensure_parent_dir(full);
            if (rc < 0) { ret = rc; break; }
            unlink(full);
            if (symlink(target, full) != 0) {
                ret = -errno; break;
            }
            if (stats) stats->symlinks_created++;
        } else if (tf == '1') {
            /* Hardlink (used heavily by Alpine BusyBox, e.g. /bin/sh -> /bin/busybox) */
            char raw_target[101];
            snprintf(raw_target, sizeof(raw_target), "%.100s", hdr->linkname);
            char rel_target[257];
            strip_leading_dotslash(raw_target, rel_target, sizeof(rel_target));
            if (!is_safe_relpath(rel_target)) {
                ret = -EPERM;
                break;
            }
            char target_full[PATH_MAX];
            int tn = snprintf(target_full, sizeof(target_full), "%s/%s", dest_dir, rel_target);
            if (tn < 0 || (size_t)tn >= sizeof(target_full)) {
                ret = -ENAMETOOLONG;
                break;
            }
            rc = ensure_parent_dir(full);
            if (rc < 0) { ret = rc; break; }
            unlink(full);
            if (link(target_full, full) != 0) {
                ret = -errno;
                break;
            }
            if (stats) stats->files_extracted++;
        } else if (tf == '0' || tf == '\0') {
            rc = ensure_parent_dir(full);
            if (rc < 0) { ret = rc; break; }
            int out_fd = open(full, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)(fmode & 0777));
            if (out_fd < 0) { ret = -errno; break; }

            uint64_t rem = fsize;
            while (rem > 0) {
                size_t chunk = rem > sizeof(io_buf) ? sizeof(io_buf) : (size_t)rem;
                ssize_t r = read(fd, io_buf, chunk);
                if (r <= 0) { ret = (r < 0) ? -errno : -EIO; break; }
                ssize_t w = write(out_fd, io_buf, (size_t)r);
                if (w != r) { ret = (w < 0) ? -errno : -EIO; break; }
                rem -= (uint64_t)r;
                if (stats) stats->bytes_written += (uint64_t)r;
            }
            close(out_fd);
            if (ret < 0) break;

            rc = skip_bytes(fd, gz_pid > 0, padded - fsize);
            if (rc < 0) { ret = rc; break; }
            if (stats) stats->files_extracted++;
            continue;
        }

        rc = skip_bytes(fd, gz_pid > 0, padded);
        if (rc < 0) { ret = rc; break; }
    }

    close(fd);
    if (gz_pid > 0) {
        int st = 0;
        waitpid(gz_pid, &st, 0);
        if (ret == 0 && (!WIFEXITED(st) || WEXITSTATUS(st) != 0)) ret = -EIO;
    }
    return ret;
}

int argon_file_fnv64(const char *path, uint64_t *out_hash) {
    if (!path || !out_hash) return -EINVAL;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;

    uint64_t h = 14695981039346656037ULL;
    unsigned char buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            h ^= (uint64_t)buf[i];
            h *= 1099511628211ULL;
        }
    }
    int saved = errno;
    close(fd);
    if (n < 0) return -saved;
    *out_hash = h;
    return 0;
}
