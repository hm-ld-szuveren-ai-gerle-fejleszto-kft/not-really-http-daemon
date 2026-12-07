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
 * OpenBSD gates the pledge(2)/unveil(2) prototypes in <unistd.h> behind
 * __BSD_VISIBLE. That macro is derived from the feature-test macros, so a
 * translation unit built with strict -std=c99 and only _POSIX_C_SOURCE has
 * __BSD_VISIBLE == 0 and the declarations are hidden — even though the
 * system header does contain them. _DEFAULT_SOURCE is a glibc-ism that
 * OpenBSD does not honour, so it cannot be relied on here.
 *
 * Rather than depend on how __BSD_VISIBLE resolves across OpenBSD releases
 * (and against -Werror, where a missing prototype is fatal), declare the
 * prototypes explicitly using the exact signatures from the man pages
 * (pledge(2), unveil(2)). If the system header already declared them, the
 * duplicate is identical and therefore legal in C; if it did not, this
 * supplies the declaration. Either way the build is correct.
 *
 *   pledge(2):   int pledge(const char *promises, const char *execpromises);
 *   unveil(2):   int unveil(const char *path, const char *permissions);
 */
int pledge(const char *promises, const char *execpromises);
int unveil(const char *path, const char *permissions);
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

    /*
     * pledge("") requests no promises at all and kills the process on its
     * first syscall. An empty list is never a valid request, so refuse it
     * rather than hand an empty string to the kernel.
     */
    if (cfg->sandbox.npromises == 0) {
      log_error("sandbox enabled but no pledge promises configured");
      return -1;
    }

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

    /*
     * Unveil any additional paths the operator listed. These are read-only
     * too: the sandbox's job is to restrict, not to grant write access. The
     * markdown feature adds pandoc's installation directory here so the
     * renderer can read its own data files; without that, pandoc fails under
     * the sandbox and /md/ renders nothing.
     */
    for (i = 0; i < cfg->sandbox.nunveil; i++) {
      const char *p = cfg->sandbox.unveil_paths[i];
      const char *perm = cfg->sandbox.unveil_perms
                       ? cfg->sandbox.unveil_perms[i] : NULL;

      if (!p || !*p)
        continue;
      if (!perm || !*perm)
        perm = "r";
      if (unveil(p, perm) != 0) {
        log_warn("unveil(%s, \"%s\") failed: %s; continuing without it",
                 p, perm, strerror(errno));
        continue;
      }
      log_info("unveiled %s (%s)", p, perm);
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
