#ifndef ARGON_TAR_H
#define ARGON_TAR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    size_t files_extracted;
    size_t dirs_created;
    size_t symlinks_created;
    uint64_t bytes_written;
} argon_tar_stats_t;

/* Safely extract a POSIX ustar .tar archive into dest_dir.
 * Blocks absolute paths and '..' path traversal components.
 */
int argon_tar_extract(const char *tar_path, const char *dest_dir,
                      argon_tar_stats_t *stats);

/* Compute a fast 64-bit FNV-1a digest of a file (for local layer cache keys). */
int argon_file_fnv64(const char *path, uint64_t *out_hash);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_TAR_H */
