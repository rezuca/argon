#include "argon_build.h"
#include "argon_crypto.h"
#include <sys/stat.h>

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

const char *argon_step_kind_name(argon_step_kind_t k) {
    switch (k) {
        case ARGON_STEP_FROM:    return "FROM";
        case ARGON_STEP_ENV:     return "ENV";
        case ARGON_STEP_WORKDIR: return "WORKDIR";
        case ARGON_STEP_COPY:    return "COPY";
        case ARGON_STEP_RUN:     return "RUN";
        case ARGON_STEP_EXPOSE:  return "EXPOSE";
        case ARGON_STEP_USER:    return "USER";
        case ARGON_STEP_CMD:     return "CMD";
        default:                 return "UNKNOWN";
    }
}

static char *trim_ws(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int match_kind(const char *kw, argon_step_kind_t *out) {
    if (strcmp(kw, "FROM") == 0)    { *out = ARGON_STEP_FROM;    return 1; }
    if (strcmp(kw, "ENV") == 0)     { *out = ARGON_STEP_ENV;     return 1; }
    if (strcmp(kw, "WORKDIR") == 0) { *out = ARGON_STEP_WORKDIR; return 1; }
    if (strcmp(kw, "COPY") == 0)    { *out = ARGON_STEP_COPY;    return 1; }
    if (strcmp(kw, "RUN") == 0)     { *out = ARGON_STEP_RUN;     return 1; }
    if (strcmp(kw, "EXPOSE") == 0)  { *out = ARGON_STEP_EXPOSE;  return 1; }
    if (strcmp(kw, "USER") == 0)    { *out = ARGON_STEP_USER;    return 1; }
    if (strcmp(kw, "CMD") == 0)     { *out = ARGON_STEP_CMD;     return 1; }
    return 0;
}

int argon_parse_argonfile(const char *path, argon_build_plan_t *plan,
                          char *err_buf, size_t err_sz) {
    if (!path || !plan) return -EINVAL;
    memset(plan, 0, sizeof(*plan));
    snprintf(plan->workdir, sizeof(plan->workdir), "/");
    if (err_buf && err_sz) err_buf[0] = '\0';

    FILE *fp = fopen(path, "r");
    if (!fp) {
        int e = errno;
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "cannot open '%s': %s", path, strerror(e));
        return -e;
    }

    char line[512];
    int line_no = 0;
    while (fgets(line, sizeof(line), fp)) {
        line_no++;
        char *p = trim_ws(line);
        if (p[0] == '\0' || p[0] == '#') continue;

        char *sp = p;
        while (*sp && !isspace((unsigned char)*sp)) sp++;
        if (*sp == '\0') {
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "line %d: missing argument for '%s'", line_no, p);
            fclose(fp);
            return -EINVAL;
        }
        *sp = '\0';
        char *arg = trim_ws(sp + 1);
        if (arg[0] == '\0') {
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "line %d: empty argument for '%s'", line_no, p);
            fclose(fp);
            return -EINVAL;
        }

        argon_step_kind_t kind;
        if (!match_kind(p, &kind)) {
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "line %d: unknown directive '%s'", line_no, p);
            fclose(fp);
            return -EINVAL;
        }

        if (plan->step_count >= ARGON_BUILD_MAX_STEPS) {
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "line %d: max steps (%d) exceeded", line_no, ARGON_BUILD_MAX_STEPS);
            fclose(fp);
            return -E2BIG;
        }

        argon_build_step_t *st = &plan->steps[plan->step_count++];
        st->kind = kind;
        st->line_no = line_no;
        snprintf(st->arg, sizeof(st->arg), "%s", arg);

        if (kind == ARGON_STEP_FROM) {
            snprintf(plan->base_image, sizeof(plan->base_image), "%s", arg);
        } else if (kind == ARGON_STEP_WORKDIR) {
            snprintf(plan->workdir, sizeof(plan->workdir), "%s", arg);
        } else if (kind == ARGON_STEP_USER) {
            snprintf(plan->user, sizeof(plan->user), "%s", arg);
        } else if (kind == ARGON_STEP_CMD) {
            snprintf(plan->cmd, sizeof(plan->cmd), "%s", arg);
        }
    }

    fclose(fp);

    if (plan->base_image[0] == '\0') {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "missing required FROM directive");
        return -EINVAL;
    }
    return 0;
}

int argon_build_cache_plan(const argon_build_plan_t *plan, const char *home) {
    if (!plan || !home || !home[0]) return -EINVAL;
    char cache_dir[512];
    snprintf(cache_dir, sizeof(cache_dir), "%s/build-cache", home);
    mkdir(home, 0755);
    mkdir(cache_dir, 0755);

    char prev_hex[65] = "0000000000000000000000000000000000000000000000000000000000000000";
    size_t hits = 0, misses = 0;

    for (size_t i = 0; i < plan->step_count; i++) {
        const argon_build_step_t *st = &plan->steps[i];
        char key_in[640];
        int kn = snprintf(key_in, sizeof(key_in), "%s|%s|%s",
                          prev_hex, argon_step_kind_name(st->kind), st->arg);
        if (kn < 0 || (size_t)kn >= sizeof(key_in)) kn = (int)sizeof(key_in) - 1;

        uint8_t digest[32];
        char hex[65];
        argon_sha256((const uint8_t *)key_in, (size_t)kn, digest);
        for (int b = 0; b < 32; b++) snprintf(hex + b * 2, 3, "%02x", digest[b]);

        char marker[640];
        snprintf(marker, sizeof(marker), "%s/%s", cache_dir, hex);
        struct stat sb;
        int cached = (stat(marker, &sb) == 0);
        if (cached) {
            hits++;
            printf("  [%zu/%zu] %-7s %-36s [CACHED %.12s]\n",
                   i + 1, plan->step_count, argon_step_kind_name(st->kind), st->arg, hex);
        } else {
            misses++;
            FILE *fp = fopen(marker, "wb");
            if (fp) {
                fprintf(fp, "%s %s\n", argon_step_kind_name(st->kind), st->arg);
                fclose(fp);
            }
            printf("  [%zu/%zu] %-7s %-36s [BUILD  %.12s]\n",
                   i + 1, plan->step_count, argon_step_kind_name(st->kind), st->arg, hex);
        }
        memcpy(prev_hex, hex, 65);
    }
    printf("cache summary: hits=%zu misses=%zu store=%s\n", hits, misses, cache_dir);
    return 0;
}
