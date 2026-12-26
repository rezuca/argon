#ifndef ARGON_DOCTOR_H
#define ARGON_DOCTOR_H

#ifdef __cplusplus
extern "C" {
#endif

/* Run self-diagnostics across host tools, store dirs, kernel namespaces,
 * and optional rootfs integrity. When fix != 0, auto-repairs missing dirs,
 * clears stale temp files, and writes missing guest DNS configs.
 * Returns number of unfixed issues (0 = healthy).
 */
int argon_doctor_run(const char *argon_home, const char *rootfs, int fix);

#ifdef __cplusplus
}
#endif

#endif /* ARGON_DOCTOR_H */
