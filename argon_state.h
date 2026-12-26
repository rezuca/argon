#ifndef ARGON_STATE_H
#define ARGON_STATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char id[32];
    int pid;
    char image[192];
    char cmd[192];
    char status[24];    /* running | exited | stopped */
    uint64_t created_ts;
} argon_container_rec_t;

int argon_default_home(char *buf, size_t buf_sz);
int argon_state_save(const char *argon_home, const argon_container_rec_t *rec);
int argon_state_load(const char *argon_home, const char *id,
                     argon_container_rec_t *out);
int argon_state_list(const char *argon_home);
int argon_state_stop(const char *argon_home, const char *id);
int argon_state_rm(const char *argon_home, const char *id);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_STATE_H */
