/* Runyx C ABI — rootless Linux userspace runtime */
#ifndef RUNYX_H
#define RUNYX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RUNYX_ABI_VERSION 1u

#define RUNYX_OK           0
#define RUNYX_ERR_INVALID -1
#define RUNYX_ERR_ROOTFS  -2
#define RUNYX_ERR_ENGINE  -3
#define RUNYX_ERR_BUFFER  -4
#define RUNYX_ERR_PANIC   -5

/* ABI version of the loaded library. */
uint32_t runyx_abi_version(void);

/* Library version string, e.g. "0.1.0". Returns RUNYX_OK. */
int runyx_version(char *buf, size_t len);

/* JSON capability description. Returns RUNYX_OK. */
int runyx_capabilities_json(char *buf, size_t len);

/* Validate a rootfs directory. Returns RUNYX_OK or RUNYX_ERR_ROOTFS with a
 * semicolon-separated problem list written to err. */
int runyx_validate_rootfs(const char *path, char *err, size_t errlen);

/* Run `program` inside `rootfs_path`.
 *
 *   rootfs_path   host path to the rootfs directory
 *   cwd           guest working directory (absolute), or NULL for /root|/
 *   program       guest path or PATH-resolved name
 *   argv          NULL-terminated argv; argv[0] is the guest-visible name
 *   envp          NULL-terminated "K=V" list, or NULL for a default env
 *   binds         NULL-terminated "guest=host" list, or NULL
 *   simulate_root non-zero to report uid/gid 0 and fake privileged ops
 *   exit_code     receives the guest exit code on RUNYX_OK
 *   err, errlen   diagnostic buffer
 *
 * Returns RUNYX_OK, or a negative RUNYX_ERR_* code.
 * The guest inherits this process's stdin/stdout/stderr. */
int runyx_run(const char *rootfs_path,
              const char *cwd,
              const char *program,
              const char *const *argv,
              const char *const *envp,
              const char *const *binds,
              int simulate_root,
              int *exit_code,
              char *err,
              size_t errlen);

/* Human-readable name for an error code. Returns RUNYX_OK. */
int runyx_strerror(int code, char *buf, size_t len);

/* Forward-compatible deallocator for Runyx-allocated strings. */
void runyx_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* RUNYX_H */
