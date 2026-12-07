/*
 * nrhd — tests/fuzz/corpus_fuzz.c
 * Corpus-driven mutation fuzzer for toolchains without libFuzzer.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * On macOS (Apple clang) and OpenBSD (base clang) the -fsanitize=fuzzer
 * runtime is unavailable, so `make fuzz` links the harnesses against
 * tests/fuzz/fuzz_driver.c and there is no mutation engine. This program is
 * that engine: it reads a corpus directory, mutates its entries, feeds each
 * mutant to the harness through a forked child, and records anything that
 * crashes.
 *
 * Why fork per input:
 *   A crash in the target must not take the fuzzer down with it, and the
 *   fuzzer has to survive however many inputs throw SIGSEGV/SIGABRT/SIGFPE.
 *   Forking also isolates the harness's global state (the markdown cache, the
 *   pandoc backend, curl's global init) between inputs, so a mutant that
 *   leaves the process in a bad state cannot mask the next one. The cost is a
 *   fork per input, which is acceptable: the harnesses are short-lived and
 *   the corpus is bounded.
 *
 * Mutation operators (applied in random order, one or more per input):
 *   bit flip        flip a random bit
 *   byte overwrite  overwrite a random span with random bytes
 *   byte insert     insert a random byte
 *   byte delete     remove a random byte
 *   byte duplicate  duplicate a random span
 *   byte swap       swap two random bytes
 *   truncate        cut the input at a random offset
 *   interesting     substitute a byte from the harness dictionary
 *
 * The "interesting" operator is what makes this more than random noise: the
 * dictionaries in tests/fuzz/ hold the token shapes the parsers actually
 * care about ("GET", "HTTP/1.1", "%00", "../", "root =", ...). Substituting
 * them steers mutants toward the parse paths that matter instead of wasting
 * cycles on inputs that die in the first byte.
 *
 * Usage:
 *   build/corpus-fuzz <harness-binary> <corpus-dir> <dict-file> [seconds]
 *
 * Crashers are written to <corpus-dir>/../crashes/<name>/ as
 * crash-<sha8>-<signal> so a repeat of the same input is recognisable.
 *
 * Exit status: 0 when no crasher was found, 1 when at least one was.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <dirent.h>

#define MAX_CORPUS   4096
#define MAX_PATH    4096
#define MAX_INPUT (1u << 20)

/* ------------------------------------------------------------------ */
/* RNG                                                                 */
/* ------------------------------------------------------------------ */

/*
 * xorshift64*, seeded from the clock so two runs explore different mutants.
 * Deterministic per-seed, and the seed is printed, so a crasher can be
 * reproduced by re-running with the same seed.
 */
static uint64_t g_rng = 0x853c49e6748fea9bull;

static void rng_seed(uint64_t s)
{
  g_rng = s ? s : 0x853c49e6748fea9bull;
}

static uint64_t rng_next(void)
{
  g_rng ^= g_rng >> 12;
  g_rng ^= g_rng << 25;
  g_rng ^= g_rng >> 27;
  return g_rng * 0x2545F4914F6CDD1Dull;
}

static unsigned rng_below(unsigned n)
{
  return n ? (unsigned)(rng_next() % n) : 0;
}

/* ------------------------------------------------------------------ */
/* Corpus                                                              */
/* ------------------------------------------------------------------ */

static char  g_corpus[MAX_CORPUS][MAX_PATH];
static const uint8_t *g_corpus_data[MAX_CORPUS];
static size_t g_corpus_len[MAX_CORPUS];
static size_t g_n_corpus;

static int load_corpus(const char *dir)
{
  DIR *d = opendir(dir);
  struct dirent *e;

  if (!d) {
    fprintf(stderr, "corpus-fuzz: cannot open corpus '%s': %s\n",
            dir, strerror(errno));
    return -1;
  }

  while ((e = readdir(d)) != NULL && g_n_corpus < MAX_CORPUS) {
    char path[MAX_PATH];
    struct stat st;
    FILE *f;

    if (e->d_name[0] == '.')
      continue;
    snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
      continue;
    if (st.st_size <= 0 || st.st_size > (off_t)MAX_INPUT)
      continue;

    f = fopen(path, "rb");
    if (!f)
      continue;
    g_corpus_len[g_n_corpus] = fread(g_corpus[g_n_corpus], 1, MAX_INPUT, f);
    fclose(f);
    if (g_corpus_len[g_n_corpus] == 0)
      continue;
    g_corpus_data[g_n_corpus] = (const uint8_t *)g_corpus[g_n_corpus];
    snprintf(g_corpus[g_n_corpus], MAX_PATH, "%s", path);
    g_n_corpus++;
  }
  closedir(d);
  return g_n_corpus ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Dictionary                                                          */
/* ------------------------------------------------------------------ */

static char **g_dict;
static size_t g_n_dict;

/*
 * Read a libFuzzer dictionary: one quoted token per line, '#' comments
 * ignored. Tokens are what the "interesting byte" operator substitutes.
 */
static int load_dict(const char *path)
{
  FILE *f;
  char line[512];
  size_t cap = 64;

  if (!path || !*path)
    return 0;
  f = fopen(path, "r");
  if (!f)
    return 0;

  g_dict = calloc(cap, sizeof(*g_dict));
  if (!g_dict) {
    fclose(f);
    return -1;
  }

  while (fgets(line, sizeof(line), f) && g_n_dict < cap - 1) {
    char *p = line;
    char *start, *end;
    char *tok;

    while (*p == ' ' || *p == '\t')
      p++;
    if (*p == '#' || *p == '\n' || *p == '\0')
      continue;

    /* Strip a trailing comment. */
    end = strchr(p, '#');
    if (end)
      *end = '\0';

    /* Tokens are quoted: name="value" */
    start = strchr(p, '"');
    if (!start)
      continue;
    start++;
    end = strchr(start, '"');
    if (!end)
      continue;
    *end = '\0';

    tok = strdup(start);
    if (!tok)
      continue;
    g_dict[g_n_dict++] = tok;

    if (g_n_dict + 1 >= cap) {
      char **nv = realloc(g_dict, cap * 2 * sizeof(*g_dict));
      if (!nv)
        break;
      g_dict = nv;
      cap *= 2;
    }
  }
  fclose(f);
  return 0;
}

static void free_dict(void)
{
  size_t i;
  for (i = 0; i < g_n_dict; i++)
    free(g_dict[i]);
  free(g_dict);
  g_dict = NULL;
  g_n_dict = 0;
}

/* ------------------------------------------------------------------ */
/* Mutation                                                            */
/* ------------------------------------------------------------------ */

static uint8_t g_mut[MAX_INPUT];
static size_t  g_mut_len;

static void mut_reset(const uint8_t *src, size_t n)
{
  if (n > MAX_INPUT)
    n = MAX_INPUT;
  memcpy(g_mut, src, n);
  g_mut_len = n;
}

static void mut_bit_flip(void)
{
  if (!g_mut_len)
    return;
  g_mut[rng_below((unsigned)g_mut_len)] ^= (uint8_t)(1u << rng_below(8));
}

static void mut_overwrite(void)
{
  size_t span, i;
  if (!g_mut_len)
    return;
  span = 1 + rng_below(8);
  if (span > g_mut_len)
    span = g_mut_len;
  {
    size_t at = rng_below((unsigned)g_mut_len);
    for (i = 0; i < span && at + i < g_mut_len; i++)
      g_mut[at + i] = (uint8_t)rng_next();
  }
}

static void mut_insert(void)
{
  size_t pos;
  if (g_mut_len >= MAX_INPUT)
    return;
  pos = rng_below((unsigned)(g_mut_len + 1));
  memmove(g_mut + pos + 1, g_mut + pos, g_mut_len - pos);
  g_mut[pos] = (uint8_t)rng_next();
  g_mut_len++;
}

static void mut_delete(void)
{
  size_t pos;
  if (!g_mut_len)
    return;
  pos = rng_below((unsigned)g_mut_len);
  memmove(g_mut + pos, g_mut + pos + 1, g_mut_len - pos - 1);
  g_mut_len--;
}

static void mut_duplicate(void)
{
  size_t span, i, at;
  if (!g_mut_len || g_mut_len >= MAX_INPUT)
    return;
  span = 1 + rng_below(16);
  if (span > g_mut_len)
    span = g_mut_len;
  at = rng_below((unsigned)g_mut_len);
  /* Copy the span to just after itself; the tail shifts right. */
  if (at + span > g_mut_len)
    span = g_mut_len - at;
  if (g_mut_len + span >= MAX_INPUT)
    span = MAX_INPUT - g_mut_len;
  if (!span)
    return;
  memmove(g_mut + at + span, g_mut + at, span);
  for (i = 0; i < span; i++)
    g_mut[at + i] = g_mut[at + i];
  g_mut_len += span;
}

static void mut_swap(void)
{
  size_t a, b;
  uint8_t t;
  if (g_mut_len < 2)
    return;
  a = rng_below((unsigned)g_mut_len);
  b = rng_below((unsigned)g_mut_len);
  if (a == b)
    return;
  t = g_mut[a];
  g_mut[a] = g_mut[b];
  g_mut[b] = t;
}

static void mut_truncate(void)
{
  if (!g_mut_len)
    return;
  g_mut_len = rng_below((unsigned)g_mut_len);
}

/*
 * Substitute a byte from the dictionary. This is the operator that gives the
 * fuzzer its direction: a plain random byte almost never produces a valid
 * "GET " or "root =" prefix, but a dictionary byte does.
 */
static void mut_dict(void)
{
  size_t at, i;
  const char *tok;
  size_t tlen;

  if (!g_n_dict || !g_mut_len)
    return;
  tok = g_dict[rng_below((unsigned)g_n_dict)];
  tlen = strlen(tok);
  if (!tlen)
    return;

  at = rng_below((unsigned)g_mut_len);
  if (at + tlen > MAX_INPUT)
    tlen = MAX_INPUT - at;
  for (i = 0; i < tlen; i++)
    g_mut[at + i] = (uint8_t)tok[i];
}

static void mut_apply(void)
{
  int n_ops = 1 + (int)rng_below(4);
  int i;

  for (i = 0; i < n_ops; i++) {
    switch (rng_below(g_n_dict ? 8 : 7)) {
    case 0: mut_bit_flip();  break;
    case 1: mut_overwrite(); break;
    case 2: mut_insert();     break;
    case 3: mut_delete();     break;
    case 4: mut_duplicate();  break;
    case 5: mut_swap();       break;
    case 6: mut_truncate();   break;
    default: mut_dict();      break;
    }
  }
}

/*
 * mkdir -p. The crash directory sits next to the corpus, and neither the
 * crashes/ root nor the per-target subdirectory may exist yet on a fresh
 * checkout, so a single mkdir is not enough.
 */
static int mkdirs(const char *path)
{
  char tmp[MAX_PATH];
  size_t i, len;

  len = strlen(path);
  if (len == 0 || len >= sizeof(tmp))
    return -1;
  memcpy(tmp, path, len + 1);

  for (i = 1; i < len; i++) {
    if (tmp[i] != '/')
      continue;
    tmp[i] = '\0';
    if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
      return -1;
    tmp[i] = '/';
  }
  if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
    return -1;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Crash reporting                                                     */
/* ------------------------------------------------------------------ */

/*
 * FNV-1a over the mutant. Not cryptographic; it only has to be stable enough
 * that the same input always produces the same artifact name, so a repeat
 * crash is recognisable instead of piling up duplicates.
 */
static uint32_t fnv1a(const uint8_t *p, size_t n)
{
  uint32_t h = 2166136261u;
  size_t i;
  for (i = 0; i < n; i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h;
}

static int save_crasher(const char *crash_dir, const uint8_t *data, size_t n,
                        int sig)
{
  char name[64];
  char path[MAX_PATH];
  FILE *f;
  uint32_t h = fnv1a(data, n);

  snprintf(name, sizeof(name), "crash-%08x-sig%d", h, sig);
  snprintf(path, sizeof(path), "%s/%s", crash_dir, name);

  /* Already recorded: do not overwrite, just report the duplicate. */
  if (access(path, F_OK) == 0) {
    fprintf(stderr, "  duplicate crasher (already saved): %s\n", name);
    return 0;
  }

  f = fopen(path, "wb");
  if (!f) {
    fprintf(stderr, "corpus-fuzz: cannot write '%s': %s\n",
            path, strerror(errno));
    return -1;
  }
  if (n && fwrite(data, 1, n, f) != n) {
    fclose(f);
    fprintf(stderr, "corpus-fuzz: short write on '%s'\n", path);
    return -1;
  }
  fclose(f);
  fprintf(stderr, "  SAVED CRASHER: %s (%zu bytes, signal %d)\n",
          path, n, sig);
  return 1;
}

/* ------------------------------------------------------------------ */
/* One input, in a child                                               */
/* ------------------------------------------------------------------ */

static int run_one(const char *binary, const uint8_t *data, size_t n,
                   int *out_sig)
{
  pid_t pid;
  int status = 0;
  char path[64];
  FILE *f;
  static unsigned long seq = 0;

  /*
   * The harnesses take a file path, not stdin, so each mutant is written to a
   * uniquely named scratch file. The name carries the pid AND a per-input
   * counter: the pid alone is not enough, because the harness may itself fork
   * (the config harness writes its own scratch file) and two runs of the
   * fuzzer can overlap on the same machine.
   */
  seq++;
  snprintf(path, sizeof(path), "/tmp/nrhd-cf-%ld-%lu.bin",
           (long)getpid(), seq);
  f = fopen(path, "wb");
  if (!f)
    return -1;
  if (n && fwrite(data, 1, n, f) != n) {
    fclose(f);
    unlink(path);
    return -1;
  }
  fclose(f);

  pid = fork();
  if (pid < 0) {
    unlink(path);
    return -1;
  }

  if (pid == 0) {
    /* Child: run the harness on the mutant. */
    execl(binary, binary, path, (char *)NULL);
    _exit(127);
  }

  /*
   * Remove the scratch file only after the child has been waited on. The
   * child opens it by path, so unlinking before waitpid races the exec.
   */
  if (waitpid(pid, &status, 0) < 0) {
    unlink(path);
    return -1;
  }
  unlink(path);

  *out_sig = 0;
  if (WIFSIGNALED(status)) {
    *out_sig = WTERMSIG(status);
    return 1;
  }
  if (WIFEXITED(status)) {
    int code = WEXITSTATUS(status);
    /*
     * 127 is what this function's own child uses when execl fails, so it is a
     * harness-loading problem, not an input problem. Anything else non-zero is
     * the harness reporting a failure by value, which is a crasher.
     */
    if (code != 0 && code != 127) {
      *out_sig = 0;
      return 1;
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static double now_sec(void)
{
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

int main(int argc, char **argv)
{
  const char *binary, *corpus_dir, *dict_path;
  double secs, deadline, start;
  char crash_dir[MAX_PATH];
  uint64_t seed;
  unsigned long iters = 0, crashes = 0;
  size_t i;

  if (argc < 3) {
    fprintf(stderr,
            "usage: %s <harness-binary> <corpus-dir> <dict-file> [seconds]\n"
            "\n"
            "Mutates the corpus and feeds each mutant to the harness in a\n"
            "forked child. Crashers are saved under <corpus-dir>/../crashes/.\n",
            argv[0]);
    return 2;
  }

  binary     = argv[1];
  corpus_dir = argv[2];
  dict_path  = argv[3];
  secs       = argc > 4 ? atof(argv[4]) : 300.0;
  if (secs <= 0)
    secs = 300.0;

  /* Seed from the clock so runs differ; print it so crashers reproduce. */
  seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
  rng_seed(seed);

  if (load_corpus(corpus_dir) != 0) {
    fprintf(stderr, "corpus-fuzz: corpus '%s' is empty or unreadable\n",
            corpus_dir);
    return 2;
  }
  if (load_dict(dict_path) != 0) {
    fprintf(stderr, "corpus-fuzz: cannot read dictionary '%s'\n", dict_path);
    return 2;
  }

  /*
   * Crashers go to tests/fuzz/crashes/<name>, which .gitignore excludes. The
   * corpus is tests/fuzz/corpus/<name>, so the crashes root is one level up
   * from the corpus and one directory over — derive it from the corpus path
   * rather than hard-coding, so the tool works from any checkout layout.
   */
  {
    const char *slash = strrchr(corpus_dir, '/');
    char base[256];

    snprintf(base, sizeof(base), "%s",
             slash ? slash + 1 : corpus_dir);
    snprintf(crash_dir, sizeof(crash_dir), "%s/../crashes/%s",
             corpus_dir, base);
  }
  if (mkdirs(crash_dir) != 0) {
    fprintf(stderr, "corpus-fuzz: cannot create '%s': %s\n",
            crash_dir, strerror(errno));
    return 2;
  }

  fprintf(stderr,
          "corpus-fuzz: %s\n"
          "  harness  %s\n"
          "  corpus   %s (%zu entries)\n"
          "  dict     %s (%zu tokens)\n"
          "  crashes  %s\n"
          "  seed     %llu\n"
          "  budget   %.0fs\n",
          argv[0], binary, corpus_dir, g_n_corpus,
          dict_path && *dict_path ? dict_path : "(none)", g_n_dict,
          crash_dir, (unsigned long long)seed, secs);

  start = now_sec();
  deadline = start + secs;

  while (now_sec() < deadline) {
    const uint8_t *src;
    size_t srclen;
    int sig;
    int rc;

    i = rng_below((unsigned)g_n_corpus);
    src = g_corpus_data[i];
    srclen = g_corpus_len[i];

    mut_reset(src, srclen);
    mut_apply();

    rc = run_one(binary, g_mut, g_mut_len, &sig);
    iters++;

    if (rc < 0) {
      fprintf(stderr, "corpus-fuzz: child failed to run (skipping)\n");
      continue;
    }
    if (rc > 0) {
      crashes++;
      save_crasher(crash_dir, g_mut, g_mut_len, sig);
      /*
       * Stop at the first crasher: the point of a fuzzing run is to find the
       * first bug, then fix it and run again. Continuing would just pile up
       * duplicates of the same defect.
       */
      break;
    }

    /* Progress report, so a long run is not silent. */
    if ((iters % 5000) == 0) {
      double el = now_sec() - start;
      fprintf(stderr, "  %lu inputs, %.0fs elapsed, %.0f/s\n",
              iters, el, iters / (el > 0 ? el : 1));
    }
  }

  fprintf(stderr,
          "corpus-fuzz: done — %lu inputs, %lu crasher(s), seed %llu\n",
          iters, crashes, (unsigned long long)seed);

  free_dict();
  return crashes ? 1 : 0;
}
