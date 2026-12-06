/*
 * nrhd — src/sandbox.c
 * OpenBSD pledge(2)/unveil(2) syscall sandbox.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * pledge() restricts the syscalls the process may make; unveil() restricts
 * filesystem access. Both are no-ops on non-OpenBSD platforms.
 *
 * Order matters: unveil() must be called before pledge(). pledge() is
 * irreversible and called once at startup; SIGHUP reload does not re-pledge.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <nrhd/config.h>
#include <nrhd/log.h>

#ifdef __OpenBSD__
#include <sys/resource.h>
#include <unistd.h>
/*
 * OpenBSD's unveil() and pledge() are declared in unistd.h, but only when
 * _DEFAULT_SOURCE (or _GNU_SOURCE) is defined. With strict C99 and just
 * _POSIX_C_SOURCE, they are not declared, causing implicit-declaration
 * errors. _DEFAULT_SOURCE is defined above to enable them.
 */
#else
/* Stubs for non-OpenBSD platforms. Marked used to silence -Wunused-function
 * under -Werror; they are never called on these platforms. */
__attribute__((unused)) static int pledge(const char *promises, const char *execpromises)
{
  (void)promises;
  (void)execpromises;
  return 0;
}
__attribute__((unused)) static int unveil(const char *path, const char *flags)
{
  (void)path;
  (void)flags;
  return 0;
}
#endif

/*
 * Apply the sandbox. Returns 0 on success, -1 on failure.
 *
 * On OpenBSD, failure to apply the sandbox is fatal: a sandbox that can be
 * silently bypassed is worse than none. On other platforms, this is a no-op
 * and always succeeds.
 */
int nrhd_sandbox_apply(const cfg_t *cfg, const char *root)
{
  if (!cfg || !cfg->sandbox.enabled)
    return 0;

#ifdef __OpenBSD__
  {
    /*
     * Build the pledge promise string from the config. The default promises
     * (stdio rpath wpath cpath inet proc exec) cover the server's actual
     * needs: logging, pidfiles, subprocess spawning, threading.
     */
    char promises[512] = "";
    size_t i;
    int n;

    for (i = 0; i < cfg->sandbox.npromises; i++) {
      n = snprintf(promises + strlen(promises),
                   sizeof(promises) - strlen(promises),
                   "%s%s", i > 0 ? " " : "",
                   cfg->sandbox.pledge_promises[i]);
      if (n < 0 || (size_t)n >= sizeof(promises) - strlen(promises)) {
        log_error("pledge promise string too long");
        return -1;
      }
    }

    /*
     * unveil() must be called before pledge(). Unveil the document root
     * read-only so the server can serve files but cannot modify them.
     */
    if (root && *root) {
      if (unveil(root, "r") != 0) {
        log_error("unveil(%s, \"r\") failed: %s", root, strerror(errno));
        return -1;
      }
      log_info("unveiled %s read-only", root);
    }

    /* Finalize unveil: no more paths can be added after this. */
    if (unveil(NULL, NULL) != 0) {
      log_error("unveil finalize failed: %s", strerror(errno));
      return -1;
    }

    /*
     * pledge() restricts syscalls. The exec promise allows execve() for
     * subprocess spawning (e.g., pandoc for /md/ rendering).
     */
    if (pledge(promises, NULL) != 0) {
      log_error("pledge(%s) failed: %s", promises, strerror(errno));
      return -1;
    }

    log_info("pledge applied: %s", promises);
  }
#else
  (void)root;
  log_debug("sandbox: not OpenBSD, skipping pledge/unveil");
#endif

  return 0;
}
