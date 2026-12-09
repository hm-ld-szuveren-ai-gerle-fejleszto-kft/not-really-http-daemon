/*
 * nrhd — src/mime.c
 * Step 11 MIME table. Compiled-in defaults plus an optional override file.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <nrhd/mime.h>
#include <nrhd/util.h>
#include <nrhd/log.h>

/* ------------------------------------------------------------------ */
/* Built-in table                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
  const char *ext;    /* extension without the dot, lower case */
  const char *type;
} mime_entry_t;

/*
 * A deliberately small, conservative table. Anything absent falls back to
 * application/octet-stream, which is the safe default for a server that is
 * not trying to guess.
 */
static const mime_entry_t mime_table[] = {
  { "html", "text/html; charset=utf-8" },
  { "htm",  "text/html; charset=utf-8" },
  { "css",  "text/css; charset=utf-8" },
  { "csv",  "text/csv" },
  { "js",   "application/javascript" },
  { "mjs",  "application/javascript" },
  { "json", "application/json" },
  { "map",  "application/json" },
  { "txt",  "text/plain; charset=utf-8" },
  { "md",   "text/plain; charset=utf-8" },
  { "xml",  "application/xml" },
  { "svg",  "image/svg+xml" },
  { "png",  "image/png" },
  { "jpg",  "image/jpeg" },
  { "jpeg", "image/jpeg" },
  { "gif",  "image/gif" },
  { "webp", "image/webp" },
  { "avif", "image/avif" },
  { "ico",  "image/x-icon" },
  { "pdf",  "application/pdf" },
  { "gz",   "application/gzip" },
  { "tgz",  "application/gzip" },
  { "zip",  "application/zip" },
  { "tar",  "application/x-tar" },
  { "wasm", "application/wasm" },
  { "mp4",  "video/mp4" },
  { "webm", "video/webm" },
  { "mp3",  "audio/mpeg" },
  { "wav",  "audio/wav" },
  { "ogg",  "audio/ogg" },
  { "aac",  "audio/aac" },
  { "woff", "font/woff" },
  { "woff2","font/woff2" },
  { "ttf",  "font/ttf" },
  { "otf",  "font/otf" },
  { NULL, NULL }
};

/* Extension -> type overrides loaded from a mime.types file. */
static mime_entry_t *override_table = NULL;
static size_t override_count = 0;
static int mime_ready = 0;

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/* Return the lower-case extension of `path`, or NULL when there is none.
 * The buffer is static; do not hold across calls. */
static const char *path_extension(const char *path)
{
  static char buf[64];
  const char *dot;
  size_t n;

  if (!path)
    return NULL;
  dot = strrchr(path, '.');
  if (!dot || dot == path)
    return NULL;
  n = strlen(dot + 1);
  if (n == 0 || n >= sizeof(buf))
    return NULL;
  {
    size_t i;
    for (i = 0; i < n; i++)
      buf[i] = (char)tolower((unsigned char)dot[1 + i]);
    buf[n] = '\0';
  }
  return buf;
}

/* ------------------------------------------------------------------ */
/* Override file                                                       */
/* ------------------------------------------------------------------ */

static int load_override(const char *path)
{
  FILE *f;
  char line[512];
  mime_entry_t *tbl = NULL;
  size_t cap = 0, n = 0;

  if (!path || !*path)
    return 0;

  f = fopen(path, "r");
  if (!f) {
    log_warn("mime.types '%s' unreadable: %s", path, strerror(errno));
    return -1;
  }

  while (fgets(line, sizeof(line), f)) {
    char *p = line;
    char *type, *exts;
    size_t i;

    /* Skip blanks and comments. */
    while (*p == ' ' || *p == '\t')
      p++;
    if (*p == '\0' || *p == '#' || *p == '\n')
      continue;

    /* "type ext ext ..." — first token is the MIME type. */
    type = p;
    while (*p && !isspace((unsigned char)*p))
      p++;
    if (!*p)
      continue;
    *p++ = '\0';
    while (*p && isspace((unsigned char)*p))
      p++;
    exts = p;

    /* Split the extension list on whitespace. */
    for (i = 0; exts[i]; ) {
      while (exts[i] && isspace((unsigned char)exts[i]))
        i++;
      if (!exts[i])
        break;
      {
        char *start = exts + i;
        while (exts[i] && !isspace((unsigned char)exts[i]))
          i++;
        {
          char save = exts[i];
          exts[i] = '\0';
          if (n == cap) {
            mime_entry_t *nt;
            cap = cap ? cap * 2 : 16;
            nt = realloc(tbl, cap * sizeof(*tbl));
            if (!nt) {
              if (f) fclose(f);
              free(tbl);
              return -1;
            }
            tbl = nt;
          }
          tbl[n].ext = xstrdup(start);
          tbl[n].type = xstrdup(type);
          if (!tbl[n].ext || !tbl[n].type) {
            if (f) fclose(f);
            free(tbl);
            return -1;
          }
          n++;
          exts[i] = save;
        }
      }
    }
  }

  fclose(f);

  /* Replace the table only once the whole file parsed. */
  free(override_table);
  override_table = tbl;
  override_count = n;
  return 0;
}

int mime_init(const cfg_t *cfg)
{
  if (mime_ready)
    return 0;
  mime_ready = 1;
  if (cfg && cfg->mime.types_file && *cfg->mime.types_file)
    return load_override(cfg->mime.types_file);
  return 0;
}

void mime_shutdown(void)
{
  size_t i;

  for (i = 0; i < override_count; i++) {
    free((char *)override_table[i].ext);
    free((char *)override_table[i].type);
  }
  free(override_table);
  override_table = NULL;
  override_count = 0;
  mime_ready = 0;
}

/* ------------------------------------------------------------------ */
/* Lookup                                                             */
/* ------------------------------------------------------------------ */

const char *mime_lookup(const cfg_t *cfg, const char *path)
{
  const char *ext;
  size_t i;

  (void)cfg; /* the override table is loaded at init */

  if (!mime_ready)
    mime_init(cfg);

  ext = path_extension(path);
  if (!ext)
    return "application/octet-stream";

  /* Overrides win over the built-in table. */
  for (i = 0; i < override_count; i++)
    if (strcmp(override_table[i].ext, ext) == 0)
      return override_table[i].type;

  for (i = 0; mime_table[i].ext; i++)
    if (strcmp(mime_table[i].ext, ext) == 0)
      return mime_table[i].type;

  return "application/octet-stream";
}

/* ------------------------------------------------------------------ */
/* Compressibility                                                   */
/* ------------------------------------------------------------------ */

int mime_compressible(const cfg_t *cfg, const char *content_type)
{
  size_t i;

  if (!content_type)
    return 0;

  /* A configured list, when present, is authoritative (Q117). */
  if (cfg && cfg->compression.types && cfg->compression.ntypes) {
    for (i = 0; i < cfg->compression.ntypes; i++) {
      const char *pat = cfg->compression.types[i];
      size_t plen;

      if (!pat)
        continue;
      plen = strlen(pat);
      /* A trailing slash-star matches the whole type family. */
      if (plen > 2 && strcmp(plen > 2 ? pat + plen - 2 : "", "/*") == 0) {
        size_t fam = plen - 2;
        if (strncmp(content_type, pat, fam) == 0 && content_type[fam] == '/')
          return 1;
        continue;
      }
      if (strcmp(content_type, pat) == 0)
        return 1;
      /* Match on the type without parameters. */
      {
        const char *semi = strchr(content_type, ';');
        size_t n = semi ? (size_t)(semi - content_type) : strlen(content_type);
        if (strlen(pat) == n && strncmp(content_type, pat, n) == 0)
          return 1;
      }
    }
    return 0;
  }

  /* Default curated set. */
  if (strncmp(content_type, "text/", 5) == 0)
    return 1;
  if (strcmp(content_type, "application/json") == 0 ||
      strncmp(content_type, "application/json", 16) == 0)
    return 1;
  if (strcmp(content_type, "application/javascript") == 0 ||
      strncmp(content_type, "application/javascript", 23) == 0)
    return 1;
  if (strcmp(content_type, "application/xml") == 0 ||
      strncmp(content_type, "application/xml", 16) == 0)
    return 1;
  if (strcmp(content_type, "image/svg+xml") == 0 ||
      strncmp(content_type, "image/svg+xml", 13) == 0)
    return 1;
  return 0;
}

int mime_already_compressed(const char *content_type)
{
  static const char *const already[] = {
    "image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp",
    "image/avif", "application/zip", "application/gzip", "application/x-tar",
    "application/brotli", "video/mp4", "video/webm", "audio/mpeg",
    "audio/ogg", "audio/aac", "font/woff", "font/woff2", "application/pdf",
    NULL
  };
  size_t i;

  if (!content_type)
    return 0;
  for (i = 0; already[i]; i++) {
    size_t n = strlen(already[i]);
    if (strncmp(content_type, already[i], n) == 0) {
      char next = content_type[n];
      if (next == '\0' || next == ';' || next == ' ')
        return 1;
    }
  }
  return 0;
}
