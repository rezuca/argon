#ifndef ARGON_BUILD_H
#define ARGON_BUILD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ARGON_BUILD_MAX_STEPS 64

typedef enum {
    ARGON_STEP_FROM = 1,
    ARGON_STEP_ENV,
    ARGON_STEP_WORKDIR,
    ARGON_STEP_COPY,
    ARGON_STEP_RUN,
    ARGON_STEP_EXPOSE,
    ARGON_STEP_USER,
    ARGON_STEP_CMD
} argon_step_kind_t;

typedef struct {
    argon_step_kind_t kind;
    int line_no;
    char arg[384];
} argon_build_step_t;

typedef struct {
    char base_image[256];
    char workdir[256];
    char user[64];
    char cmd[256];
    argon_build_step_t steps[ARGON_BUILD_MAX_STEPS];
    size_t step_count;
} argon_build_plan_t;

const char *argon_step_kind_name(argon_step_kind_t k);
int argon_parse_argonfile(const char *path, argon_build_plan_t *plan,
                          char *err_buf, size_t err_sz);
int argon_build_cache_plan(const argon_build_plan_t *plan, const char *home);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_BUILD_H */
