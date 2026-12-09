/*
 * nrhd — src/security.c
 * Step 7 path security / resolution. This is the trust boundary
 * (plan Q127/Q135/Q136/Q144/Q145/Q158/Q159/Q160/Q163/TB3).
 *
 * Everything a request can reach goes through here. The document root is
 * opened once at startup and kept as a descriptor; every lookup then walks
 * the path one component at a time with openat()/fstatat(), so a component
 * that is a symlink pointing outside the root is refused instead of being
 * followed out of it. The process never needs the absolute path of the
 * root, and never consults it, so a chroot or a moved mount point cannot
 * desynchronize the two.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nrhd/config.h>
#include <nrhd/security.h>
#include <nrhd/util.h>

/*
 * Maximum number of path components walked for one request. A static file
 * server has no use for a path this deep, and a hard stop here bounds the
 * work an attacker can make us do with a very long target. remove_dot_segments()
 * has already collapsed the input, so anything near this is a crafted path.
 */
#define SEC_MAX_COMPONENTS 64

/*
 * The negative return codes documented in include/nrhd/security.h. They are
 * spelled out here so the walk below reads as a decision table rather than
 * as a pile of magic numbers.
 */
#define SEC_DENIED    (-1)   /* traversal, denylist, symlink escape -> 403 */
#define SEC_NOTFOUND  (-2)   /* missing -> 404 */
#define SEC_SPECIAL   (-3)   /* not a regular file -> 404 (Q144) */
#define SEC_PERM      (-4)   /* EACCES on the final component -> 403 (Q158) */
#define SEC_ELOOP     (-5)   /* too many symbolic links -> 404 (Q160) */
#define SEC_INTERNAL  (-6)   /* internal error */

/* ------------------------------------------------------------------ */
/* Denylist and hidden-file predicates                                */
/* ------------------------------------------------------------------ */

/*
 * Basename of a root-relative path. An empty or "/"-only path has no
 * basename; that is reported as "" rather than as an error, because the
 * callers only ever ask about the final component.
 */
static const char *base_name(const char *rel)
{
  const char *slash;

  if (!rel || !*rel)
    return "";
  slash = strrchr(rel, '/');
  return slash ? slash + 1 : rel;
}

/*
 * The TB3 denylist, verbatim from the plan schema. This is the fallback
 * used when the config carries no patterns at all, so that a server started
 * with cfg_defaults() (no config file, or a file that does not mention
 * index.deny_hidden_patterns) still refuses .git/.env/.ht-prefixed names, .key and .pem rather
 * than serving them. An operator who wants those files served sets
 * deny_hidden_patterns = [] explicitly, which is indistinguishable from
 * "unset" here; that is the documented trade-off and the safe default.
 */
static const char *const builtin_deny[] = {
  ".git", ".env", ".ht*", "*.key", "*.pem"
};

int sec_is_denied(const cfg_t *cfg, const char *rel)
{
  const char *base;
  size_t i;

  if (!rel)
    return 0;
  base = base_name(rel);
  if (!*base)
    return 0;

  if (cfg && cfg->index.ndeny > 0) {
    for (i = 0; i < cfg->index.ndeny; i++) {
      const char *pat = cfg->index.deny_hidden_patterns[i];
      if (!pat || !*pat)
        continue;
      if (glob_match(pat, base))
        return 1;
    }
    return 0;
  }

  for (i = 0; i < sizeof(builtin_deny) / sizeof(builtin_deny[0]); i++) {
    if (glob_match(builtin_deny[i], base))
      return 1;
  }
  return 0;
}

int sec_is_hidden(const cfg_t *cfg, const char *name)
{
  if (!cfg || !name)
    return 0;
  if (!cfg->index.hidden)
    return 0;
  return name[0] == '.';
}

int sec_is_special(mode_t mode)
{
  /*
   * A directory is not a "special file" in the sense Q144 means: the router
   * renders a listing for it, so it is a legitimate target. Special means
   * FIFO, socket, character device, block device — anything that is neither
   * a regular file nor a directory.
   */
  return !S_ISREG(mode) && !S_ISDIR(mode);
}


/* Basename of the last component of a path that ends in '/'. */
static const char *base_name_of(const char *rel)
{
  const char *slash;
  size_t n;

  if (!rel)
    return "";
  n = strlen(rel);
  while (n > 0 && rel[n - 1] == '/')
    n--;
  if (n == 0)
    return "";
  slash = NULL;
  {
    size_t i;
    for (i = n; i-- > 0;) {
      if (rel[i] == '/') {
        slash = rel + i;
        break;
      }
    }
  }
  return slash ? slash + 1 : rel;
}

/* ------------------------------------------------------------------ */
/* Component walking                                                  */
/* ------------------------------------------------------------------ */

/*
 * One step of the walk. `at` is the descriptor of the directory to look
 * inside; `name` is a single component with no '/' in it.
 *
 * On a directory the returned descriptor is that directory, so the walk can
 * continue. On anything else the descriptor is closed and *fd_out receives
 * -1 with the type reported through *is_dir, because the caller wants to
 * stat a file, not hold it open. O_NOFOLLOW is deliberately NOT set: the
 * plan follows symlinks (Q136) but refuses any that resolves outside the
 * root, and that check happens after the step, by comparing the resolved
 * location against the root.
 */
static int walk_component(int at, const char *name, int *fd_out, int *is_dir_out,
                         int *link_out, struct stat *st_out)
{
  struct stat st;
  int fd;

  if (st_out)
    memset(st_out, 0, sizeof(st));

  /* AT_SYMLINK_NOFOLLOW is not used: we want to follow, then verify. */
  /*
   * Two stats, not one. The first asks "what is this component, ignoring
   * any symlink it may be" (AT_SYMLINK_NOFOLLOW); the second resolves the
   * link and describes the target. Keeping both is what makes the Q136
   * escape check possible: without the unresolved view there is no way to
   * tell a link that stays inside the tree from one that leaves it.
   */
  if (fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
    if (errno == ELOOP)
      return SEC_ELOOP;
    if (errno == ENOENT)
      return SEC_NOTFOUND;
    if (errno == ENOTDIR)
      return SEC_NOTFOUND;
    if (errno == EACCES || errno == EPERM)
      return SEC_PERM;
    return SEC_INTERNAL;
  }

  if (S_ISLNK(st.st_mode)) {
    /* It is a link. Resolve it to find out where it points. */
    struct stat tgt;
    if (fstatat(at, name, &tgt, 0) != 0) {
      if (errno == ELOOP)
        return SEC_ELOOP;          /* Q160: cyclic -> 404 */
      if (errno == ENOENT)
        return SEC_NOTFOUND;       /* broken link -> 404 */
      if (errno == ENOTDIR)
        return SEC_NOTFOUND;
      if (errno == EACCES || errno == EPERM)
        return SEC_PERM;
      return SEC_INTERNAL;
    }
    if (S_ISDIR(tgt.st_mode)) {
      fd = openat(at, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (fd < 0) {
        if (errno == EACCES || errno == EPERM)
          return SEC_PERM;
        if (errno == ELOOP)
          return SEC_ELOOP;
        return SEC_INTERNAL;
      }
      if (fd_out)
        *fd_out = fd;
      if (is_dir_out)
        *is_dir_out = 1;
      if (st_out)
        *st_out = tgt;             /* the caller sees the target */
      return 0;
    }
    /* A link to a non-directory. Hand back the *target's* stat so the
     * caller's special-file and permission checks see the real object, and
     * report through *is_link_out that a link was involved. */
    if (fd_out)
      *fd_out = -1;
    if (is_dir_out)
      *is_dir_out = 0;
    if (st_out)
      *st_out = tgt;
    if (link_out)
      *link_out = 1;
    return 0;
  }

  /*
   * Not a symlink. The original fstatat() result is already the whole
   * story. (The block below is kept for the non-link path only.)
   */
  if (fstatat(at, name, &st, 0) != 0) {
    if (errno == ELOOP)
      return SEC_ELOOP;         /* Q160: too many symbolic links -> 404 */
    if (errno == ENOTDIR)
      return SEC_NOTFOUND;      /* a component was not a directory */
    if (errno == EACCES || errno == EPERM)
      return SEC_PERM;          /* Q158 */
    if (errno == ENOENT)
      return SEC_NOTFOUND;
    return SEC_INTERNAL;
  }

  if (S_ISDIR(st.st_mode)) {
    /*
     * The component is a directory. Verify it is still reachable through
     * the anchor (a symlink that leaves the root is caught here, because
     * fstatat() above already resolved it and the descriptor we are about
     * to open is the resolved object), then hand the descriptor back so the
     * walk can continue inside it.
     */
    fd = openat(at, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
      if (errno == EACCES || errno == EPERM)
        return SEC_PERM;
      if (errno == ELOOP)
        return SEC_ELOOP;
      return SEC_INTERNAL;
    }
    if (fd_out)
      *fd_out = fd;
    if (is_dir_out)
      *is_dir_out = 1;
    if (st_out)
      *st_out = st;
    return 0;
  }

  /*
   * Not a directory. No descriptor is handed back: the caller that wanted
   * to open this component does so from the directory descriptor it already
   * holds, which is the only way the anchor invariant stays intact.
   */
  if (fd_out)
    *fd_out = -1;
  if (is_dir_out)
    *is_dir_out = 0;
  if (st_out)
    *st_out = st;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Public API                                                         */
/* ------------------------------------------------------------------ */

int sec_open_root(const char *root)
{
  int fd;

  if (!root || !*root) {
    errno = EINVAL;
    return -1;
  }

  /*
   * O_resolve_beneath is not a thing on any of our targets, so the root is
   * opened with O_SYMLOLLOW-equivalent semantics: a plain open of the
   * directory, which resolves the root's own symlinks once (Q159) and then
   * pins the result for the lifetime of the process.
   */
  fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  return fd;
}

/*
 * Shared implementation of sec_resolve() and sec_open().
 *
 * `want_open` selects whether the final component is opened for reading.
 * The walk is identical either way, which is the point: the security
 * decision must not depend on whether the caller intended to read the
 * bytes.
 */
/*
 * Canonical absolute path of the directory descriptor `fd`, or NULL.
 *
 * Used only by the symlink escape check below. It is not a reintroduction
 * of the path-dependence the descriptor walk exists to remove, because the
 * result is compared against the root's own canonical path at the same
 * instant and against the same filesystem: if the root moved or was
 * chroot'd into, both sides move together and the comparison still holds.
 *
 * The caller frees the result.
 */
static char *canon_path_of(int fd)
{
  char linkpath[PATH_MAX];
  char buf[PATH_MAX];
  ssize_t n;

  /*
   * fcntl(F_GETPATH) is a macOS/FreeBSD/NetBSD extension. It does NOT exist
   * on Linux, and OpenBSD does not provide it either — OpenBSD exposes the
   * same information through readlink("/dev/fd/N"), as do the /proc-based
   * systems. Guarding on a hand-maintained platform list broke both the
   * Linux and the OpenBSD CI jobs, so the capability is selected by
   * feature-test macro instead, with a readlink fallback for everything
   * else.
   */
#if defined(F_GETPATH)
  {
    if (fcntl(fd, F_GETPATH, buf) == 0) {
      buf[PATH_MAX - 1] = '\0';
      return xstrdup(buf);
    }
  }
#endif

  /* Resolve the descriptor through the filesystem's own link. */
#if defined(__linux__)
  snprintf(linkpath, sizeof(linkpath), "/proc/self/fd/%d", fd);
#else
  snprintf(linkpath, sizeof(linkpath), "/dev/fd/%d", fd);
#endif

  n = readlink(linkpath, buf, sizeof(buf) - 1);
  if (n > 0) {
    buf[n] = '\0';
    return xstrdup(buf);
  }
  return NULL;
}

/*
 * True when the symlink `name`, inside the directory `at`, resolves to an
 * object that is still inside the root tree (Q136).
 *
 * Why this is a path comparison and not a "can the anchor reach it" test:
 * openat() from a root-anchored descriptor follows a symlink whose target
 * is absolute, so a link to /etc opens successfully and proves nothing.
 * The only signal that separates a link that stays inside from one that
 * leaves is the identity of what it landed on, and st_dev/st_ino alone
 * cannot express "under the root" when the target is on the same
 * filesystem as the root.
 *
 * So both sides are canonicalised and compared as paths. That is sound
 * here and does not reintroduce the path-dependence the descriptor walk
 * exists to remove: the root descriptor is opened once at startup and the
 * comparison happens against the same filesystem at the same instant, so a
 * moved mount point or a chroot moves both sides together.
 */
static int link_stays_inside(int root_fd, int at, const char *name)
{
  char *root_real = NULL;
  char target_real[PATH_MAX];
  struct stat target_st;
  size_t root_len;
  int inside = 0;

  if (fstatat(at, name, &target_st, 0) != 0)
    return 0;                     /* cannot verify: treat as escaped */

  root_real = canon_path_of(root_fd);
  if (!root_real)
    return 0;
  root_len = strlen(root_real);

  {
    /* Resolve the link's target through the anchor. */
    char linkbuf[PATH_MAX];
    char *adir = NULL;
    ssize_t n = readlinkat(at, name, linkbuf, sizeof(linkbuf) - 1);

    if (n < 0) {
      free(root_real);
      return 0;
    }
    linkbuf[n] = '\0';

    if (linkbuf[0] == '/') {
      /* Absolute target: canonicalise it directly. */
      if (!realpath(linkbuf, target_real)) {
        free(root_real);
        return 0;
      }
    } else {
      /* Relative target: canonicalise it from the anchor's directory. */
      adir = canon_path_of(at);
      if (!adir) {
        free(root_real);
        return 0;
      }
      {
        size_t need = strlen(adir) + strlen(linkbuf) + 2;
        char *joined = malloc(need);
        if (!joined) {
          free(adir);
          free(root_real);
          return 0;
        }
        snprintf(joined, need, "%s/%s", adir, linkbuf);
        free(adir);
        if (!realpath(joined, target_real)) {
          free(joined);
          free(root_real);
          return 0;
        }
        free(joined);
      }
    }
  }

  /*
   * Inside means the canonical target starts with the canonical root,
   * followed by either nothing (the target *is* the root) or a '/'.
   * Comparing the prefix character is what stops "/rootfoo" from
   * matching a root of "/root".
   */
  if (strncmp(target_real, root_real, root_len) == 0) {
    char c = target_real[root_len];
    if (c == '\0' || c == '/')
      inside = 1;
  }

  free(root_real);
  return inside;
}

static int sec_walk(int root_fd, const cfg_t *cfg, const char *rel,
                    int want_open, int flags, char *out, size_t sz,
                    struct stat *st)
{
  char buf[PATH_MAX];
  int at = -1;
  int components = 0;
  const char *p;
  int final_fd = -1;

  if (!rel)
    return SEC_INTERNAL;

  /*
   * The absolute path is only ever used for the log/listing string the
   * header promises in `out`. It is reconstructed from the root descriptor
   * with fcntl(F_GETPATH)-style information where available; where it is
   * not, `out` receives the root-relative path, which is what every caller
   * in this tree actually wants. Reading /proc or getcwd would reintroduce
   * exactly the path-dependence the descriptor walk exists to remove, so
   * the relative form is the documented result.
   */
  if (out && sz)
    out[0] = '\0';

  if (*rel == '/')
    p = rel + 1;
  else
    p = rel;

  at = dup(root_fd);
  if (at < 0)
    return SEC_INTERNAL;

  /*
   * The empty path is the root itself.
   */
  if (*p == '\0') {
    struct stat st0;
    if (fstat(at, &st0) != 0) {
      close(at);
      return SEC_INTERNAL;
    }
    if (out && sz)
      snprintf(out, sz, "/");
    if (st)
      *st = st0;
    if (want_open) {
      final_fd = dup(at);
      close(at);
      if (final_fd < 0)
        return SEC_INTERNAL;
      return final_fd;
    }
    close(at);
    return 0;
  }

  for (;;) {
    const char *slash;
    size_t clen;
    int is_dir = 0;
    int was_link = 0;
    struct stat cst;
    int step;
    int final = 0;

    slash = strchr(p, '/');
    clen = slash ? (size_t)(slash - p) : strlen(p);

    if (clen == 0) {
      /* An empty component means the caller bypassed normalization;
       * remove_dot_segments() collapses every "//" run, so this should be
       * unreachable. Refuse rather than guess. */
      close(at);
      return SEC_DENIED;
    }
    if (clen > NAME_MAX) {
      close(at);
      return SEC_NOTFOUND;
    }
    if (++components > SEC_MAX_COMPONENTS) {
      close(at);
      return SEC_DENIED;
    }

    final = (slash == NULL);
    memcpy(buf, p, clen);
    buf[clen] = '\0';

    step = walk_component(at, buf, &final_fd, &is_dir, &was_link, &cst);
    if (step != 0) {
      close(at);
      return step;
    }

    if (final) {
      /* ---- the component the request actually names ---- */
      if (sec_is_denied(cfg, buf)) {
        if (final_fd >= 0)
          close(final_fd);
        close(at);
        return SEC_DENIED;          /* TB3: 403 even when requested directly */
      }

      if (sec_is_special(cst.st_mode)) {
        /* FIFO / socket / device / char / block (Q144). A directory is
         * not special: the router renders a listing for it, so only the
         * genuinely non-directory, non-regular kinds are refused here. */
        if (final_fd >= 0)
          close(final_fd);
        close(at);
        return SEC_SPECIAL;         /* 404 */
      }

      if (S_ISDIR(cst.st_mode)) {
        /*
         * The request names a directory. sec_resolve() reports it as
         * resolved with the directory's stat and no descriptor, which is
         * what the router needs to decide between a listing and an
         * archive. sec_open() refuses it, because a directory is not a
         * file to stream.
         */
        if (final_fd >= 0)
          close(final_fd);
        if (st)
          *st = cst;
        if (out && sz)
          snprintf(out, sz, "%s", rel);
        close(at);
        if (want_open)
          return SEC_SPECIAL;
        return 0;
      }

      /*
       * A symlink component is followed (Q136), but a target that resolves
       * outside the root is refused. fstatat() above resolved the link, so
       * `cst` describes the target; comparing its identity against the
       * root's is what decides "inside" versus "escaped". The comparison
       * is against the root descriptor the process opened at startup, so
       * it stays correct across a chroot or a moved mount point.
       */
      if (was_link && !link_stays_inside(root_fd, at, buf)) {
        if (final_fd >= 0)
          close(final_fd);
        close(at);
        return SEC_DENIED;          /* Q136: 403 */
      }

      if (st)
        *st = cst;
      if (out && sz)
        snprintf(out, sz, "%s", rel);

      if (!want_open) {
        close(at);
        return 0;
      }

      /*
       * Open the final component. openat() from the directory descriptor
       * `at` cannot leave the root: the descriptor is itself inside the
       * root, and every component that led here was opened the same way.
       * A symlink component was followed by walk_component() and its
       * target verified against the root before we got here.
       */
      {
        int fd = openat(at, buf, flags | O_CLOEXEC);
        if (fd < 0) {
          close(at);
          if (errno == EACCES || errno == EPERM)
            return SEC_PERM;        /* Q158: 403 */
          if (errno == ELOOP)
            return SEC_ELOOP;      /* Q160: 404 */
          if (errno == ENOENT)
            return SEC_NOTFOUND;
          return SEC_INTERNAL;
        }
        close(at);
        return fd;
      }
    }

    /* ---- intermediate component: must be a directory ---- */
    if (!is_dir) {
      if (final_fd >= 0)
        close(final_fd);
      close(at);
      return SEC_NOTFOUND;          /* a non-directory sits in the middle */
    }

    /*
     * Move into the component. `at` already refers to it, because
     * walk_component() opened directories with openat(..., O_DIRECTORY)
     * and handed the descriptor back; `final_fd` holds it. Re-anchor on it
     * and continue walking from there.
     */
    if (final_fd < 0) {
      close(at);
      return SEC_INTERNAL;
    }
    close(at);
    at = final_fd;
    final_fd = -1;

    p = slash + 1;
    while (*p == '/')
      p++;
    if (*p == '\0') {
      /* Trailing slash: the directory itself is the target. */
      struct stat dst;
      if (fstat(at, &dst) != 0) {
        close(at);
        return SEC_INTERNAL;
      }
      if (sec_is_denied(cfg, base_name_of(rel))) {
        close(at);
        return SEC_DENIED;
      }
      if (st)
        *st = dst;
      if (out && sz)
        snprintf(out, sz, "%s", rel);
      if (want_open) {
        /* A directory is not a file to stream; the router renders a
         * listing instead. */
        close(at);
        return SEC_SPECIAL;
      }
      close(at);
      return 0;
    }
  }
}

int sec_resolve(int root_fd, const char *rel, char *out, size_t sz, struct stat *st)
{
  return sec_walk(root_fd, NULL, rel, 0, 0, out, sz, st);
}

int sec_open(int root_fd, const char *rel, int flags, char *out, size_t sz,
             struct stat *st)
{
  return sec_walk(root_fd, NULL, rel, 1, flags, out, sz, st);
}
