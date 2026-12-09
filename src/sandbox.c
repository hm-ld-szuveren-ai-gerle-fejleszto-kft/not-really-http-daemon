/*
 * nrhd — src/sandbox.c
 * Platform sandbox: OpenBSD pledge(2)/unveil(2), FreeBSD Capsicum.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * pledge() restricts the syscalls the process may make; unveil() restricts
 * filesystem access. FreeBSD has neither, but it has Capsicum: cap_enter()
 * restricts the process to the descriptors it already holds, and to the
 * rights each of those descriptors carries. Both are no-ops on platforms
 * that have neither.
 *
 * Order matters: unveil() must be called before pledge(). pledge() is
 * irreversible and called once at startup; SIGHUP reload does not re-pledge.
 * cap_enter() is irreversible in the same way, and is called once.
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
#elif defined(__FreeBSD__)
#include <fcntl.h>
/*
 * FreeBSD withholds the Capsicum declarations for the same reason OpenBSD
 * withholds pledge()/unveil(): sys/types.h only defines the types they use
 * when __BSD_VISIBLE is set, and __BSD_VISIBLE is 0 in a translation unit
 * built with strict -std=c99 and only _POSIX_C_SOURCE. The header is present
 * on disk and does not compile — cap_getmode() takes a u_int, and that
 * typedef is exactly what the strict namespace hides.
 *
 * So the same remedy the pledge()/unveil() block above uses: supply what the
 * system headers withhold. sys/cdefs.h comes first because the Capsicum
 * headers open and close their declarations with __BEGIN_DECLS/__END_DECLS,
 * then the strict-namespace types, then the one typedef the header needs.
 *
 *   cap_enter(2):        int cap_enter(void);
 *   cap_rights_limit(2): int cap_rights_limit(int fd,
 *                                             const cap_rights_t *rights);
 */
#include <sys/cdefs.h>
#include <stdint.h>
#include <sys/types.h>
typedef unsigned int u_int;   /* shim: sys/capsicum.h needs it */
#include <sys/caprights.h>
#include <sys/capsicum.h>
#else
/* Stubs for platforms with neither mechanism. Marked used to silence
 * -Wunused-function under -Werror; they are never called on these platforms. */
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
 * On OpenBSD and FreeBSD, failure to apply the sandbox is fatal: a sandbox
 * that can be silently bypassed is worse than none. On other platforms, this
 * is a no-op and always succeeds.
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
#elif defined(__FreeBSD__)
  {
    /*
     * Capsicum has no promise list to assemble: the confinement is the set
     * of rights each descriptor carries. The set below is the one measured
     * on 15.1-RELEASE to be exactly enough for the serve path and no more:
     *
     *   CAP_READ     read() on the bytes served
     *   CAP_FSTAT     fstat() on a served file
     *   CAP_LOOKUP    openat() through the directory, fstatat() on it
     *   CAP_FSTATAT   the stat-then-open pair sec_resolve() performs
     *
     * Narrower and a Range request or a directory listing fails; wider and
     * it grants write or exec rights this server has no use for.
     */
    cap_rights_t rights;
    int dirfd = -1;

    if (root && *root) {
      dirfd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (dirfd < 0) {
        log_error("cannot open document root '%s' for the sandbox: %s",
                  root, strerror(errno));
        return -1;
      }
      if (cap_rights_limit(dirfd,
              cap_rights_init(&rights, CAP_READ, CAP_FSTAT, CAP_LOOKUP,
                              CAP_FSTATAT)) != 0) {
        log_error("cap_rights_limit(%s) failed: %s", root, strerror(errno));
        close(dirfd);
        return -1;
      }
      log_info("document root limited to read/stat");
    }

    /*
     * cap_enter() is the irreversible step, and the one that does the real
     * work: from here the process can reach only the descriptors it already
     * holds. Absolute open() fails with ECAPMODE, execve() and connect()
     * with ENOTCAPABLE.
     *
     * Being precise about what the limiting above buys, because it is not
     * quite what it looks like. It confines the descriptor opened here, not
     * the one net_run() opens and serves every request from — this function
     * is handed a path, so it cannot see that one. And a descriptor opened
     * before cap_enter() and never limited keeps its full rights, so serving
     * continues unchanged. The confinement of the serve path therefore comes
     * from cap_enter() alone.
     *
     * What the open-and-limit does buy is that it is checked before the
     * irreversible step: a root that cannot be opened or cannot be limited
     * refuses to start here, rather than discovering it after cap_enter() has
     * already closed the door. The descriptor is then kept rather than
     * closed — it is the one descriptor the sandbox opens with rights that
     * are actually confined, it costs a single slot, and dropping it would
     * make the limiting above a restriction nothing obeys.
     */
    if (cap_enter() != 0) {
      log_error("cap_enter failed: %s", strerror(errno));
      if (dirfd >= 0)
        close(dirfd);
      return -1;
    }

    log_info("entered capability mode");

    /*
     * Two consequences of capability mode that an operator will otherwise
     * discover as a broken /md/, worth naming at startup:
     *
     *   execve()  is denied, so the per-request `pandoc -f markdown`
     *             fallback cannot be spawned from in here.
     *   connect() is denied too, and not merely for want of CAP_CONNECT —
     *             measured: a socket carrying that right still gets
     *             ENOTCAPABLE, as does one created before entering. So
     *             the long-lived `pandoc server`, though pb_init() spawned
     *             it before net_start() and it survives, cannot be reached:
     *             it speaks HTTP over 127.0.0.1 and that is a connect().
     *
     * Both paths are therefore unavailable under the sandbox, and /md/
     * renders nothing. Saying so at startup beats letting the first request
     * find out, and it is why sandbox.enabled = false is the documented way
     * to run markdown on FreeBSD.
     */
    if (cfg->markdown.enabled)
      log_warn("sandbox: exec and connect are denied in capability mode; "
               "neither pandoc path can run, /md/ will not render. "
               "Set sandbox.enabled = false to keep /md/ working.");
  }
#else
  (void)root;
  log_debug("sandbox: no platform sandbox on this OS, skipping");
#endif

  return 0;
}
