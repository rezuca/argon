#define _GNU_SOURCE
#include "argon_state.h"
#include "argon_sys.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void copy_field(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    size_t len = src ? strlen(src) : 0;
    if (len >= dst_sz) len = dst_sz - 1;
    if (len > 0) memcpy(dst, src, len);
    dst[len] = '\0';
}

int argon_default_home(char *buf, size_t buf_sz) {
    const char *env_home = getenv("ARGON_HOME");
    if (env_home && env_home[0]) {
        copy_field(buf, buf_sz, env_home);
        return 0;
    }
    const char *home = getenv("HOME");
    if (!home || !home[0]) home = "/tmp";
    int n = snprintf(buf, buf_sz, "%s/.argon", home);
    return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
}

static int valid_id(const char *id) {
    if (!id || id[0] == '\0') return 0;
    if (strchr(id, '/') || strstr(id, "..")) return 0;
    return 1;
}

static int state_path(const char *argon_home, const char *id,
                      char *buf, size_t buf_sz) {
    if (!valid_id(id)) return -EINVAL;
    int n = snprintf(buf, buf_sz, "%s/containers/%s.state", argon_home, id);
    return (n < 0 || (size_t)n >= buf_sz) ? -ENAMETOOLONG : 0;
}

int argon_state_save(const char *argon_home, const argon_container_rec_t *rec) {
    if (!argon_home || !rec || !valid_id(rec->id)) return -EINVAL;

    char dir[PATH_MAX];
    int dn = snprintf(dir, sizeof(dir), "%s/containers", argon_home);
    if (dn < 0 || (size_t)dn >= sizeof(dir)) return -ENAMETOOLONG;
    int rc = argon_mkdir_p(dir, 0755);
    if (rc < 0) return rc;

    char path[PATH_MAX];
    if ((rc = state_path(argon_home, rec->id, path, sizeof(path))) < 0) return rc;

    char body[768];
    snprintf(body, sizeof(body),
             "id=%s\npid=%d\nimage=%s\ncmd=%s\nstatus=%s\ncreated_ts=%llu\n",
             rec->id, rec->pid, rec->image, rec->cmd, rec->status,
             (unsigned long long)rec->created_ts);
    return argon_write_file(path, body);
}

int argon_state_load(const char *argon_home, const char *id,
                     argon_container_rec_t *out) {
    if (!argon_home || !out || !valid_id(id)) return -EINVAL;
    memset(out, 0, sizeof(*out));

    char path[PATH_MAX];
    int rc = state_path(argon_home, id, path, sizeof(path));
    if (rc < 0) return rc;

    FILE *fp = fopen(path, "r");
    if (!fp) return -errno;

    char line[384];
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (strncmp(line, "id=", 3) == 0) copy_field(out->id, sizeof(out->id), line + 3);
        else if (strncmp(line, "pid=", 4) == 0) out->pid = atoi(line + 4);
        else if (strncmp(line, "image=", 6) == 0) copy_field(out->image, sizeof(out->image), line + 6);
        else if (strncmp(line, "cmd=", 4) == 0) copy_field(out->cmd, sizeof(out->cmd), line + 4);
        else if (strncmp(line, "status=", 7) == 0) copy_field(out->status, sizeof(out->status), line + 7);
        else if (strncmp(line, "created_ts=", 11) == 0) out->created_ts = (uint64_t)strtoull(line + 11, NULL, 10);
    }
    fclose(fp);
    return 0;
}

int argon_state_list(const char *argon_home) {
    char dir[PATH_MAX];
    int dn = snprintf(dir, sizeof(dir), "%s/containers", argon_home);
    if (dn < 0 || (size_t)dn >= sizeof(dir)) return -ENAMETOOLONG;

    DIR *d = opendir(dir);
    printf("%-14s %-8s %-10s %-24s %s\n", "CONTAINER ID", "PID", "STATUS", "IMAGE", "COMMAND");
    if (!d) return 0;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len <= 6 || strcmp(ent->d_name + len - 6, ".state") != 0) continue;
        char id[64];
        size_t idlen = len - 6;
        if (idlen >= sizeof(id)) continue;
        memcpy(id, ent->d_name, idlen);
        id[idlen] = '\0';

        argon_container_rec_t rec;
        if (argon_state_load(argon_home, id, &rec) == 0) {
            const char *st = rec.status;
            if (strcmp(rec.status, "running") == 0 && rec.pid > 0 && kill(rec.pid, 0) != 0) {
                st = "exited";
            }
            printf("%-14s %-8d %-10s %-24s %s\n",
                   rec.id, rec.pid, st, rec.image, rec.cmd);
        }
    }
    closedir(d);
    return 0;
}

int argon_state_stop(const char *argon_home, const char *id) {
    argon_container_rec_t rec;
    int rc = argon_state_load(argon_home, id, &rec);
    if (rc < 0) return rc;

    if (rec.pid > 0 && kill(rec.pid, 0) == 0) {
        kill(rec.pid, SIGTERM);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000000L };
        nanosleep(&ts, NULL);
        if (kill(rec.pid, 0) == 0) {
            kill(rec.pid, SIGKILL);
        }
    }
    copy_field(rec.status, sizeof(rec.status), "stopped");
    return argon_state_save(argon_home, &rec);
}

int argon_state_rm(const char *argon_home, const char *id) {
    char path[PATH_MAX];
    int rc = state_path(argon_home, id, path, sizeof(path));
    if (rc < 0) return rc;
    if (unlink(path) != 0) return -errno;
    return 0;
}
