/*
 * nrhd — src/log.c
 * Step 4 logging. Thread-safe; destinations are a file, syslog, or
 * stdout/stderr. Formats: combined, common, json.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <nrhd/log.h>
#include <nrhd/util.h>

/* ------------------------------------------------------------------ */
/* State                                                              */
/* ------------------------------------------------------------------ */

static pthread_mutex_t log_mx = PTHREAD_MUTEX_INITIALIZER;
static int log_level = NRHD_LOG_INFO;
static int log_use_syslog = 0;
static FILE *log_access_fp = NULL;   /* NULL => stdout */
static FILE *log_error_fp = NULL;    /* NULL => stderr */
static char log_access_path[1024];
static char log_error_path[1024];
static int log_inited = 0;
static const cfg_t *log_cfg = NULL;   /* retained for log_access formatting */

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

static const char *level_name(int level)
{
  switch (level) {
  case NRHD_LOG_DEBUG: return "debug";
  case NRHD_LOG_INFO:  return "info";
  case NRHD_LOG_WARN:  return "warn";
  default:             return "error";
  }
}

static int level_from_name(const char *s)
{
  if (!s)
    return NRHD_LOG_INFO;
  if (strcmp(s, "debug") == 0) return NRHD_LOG_DEBUG;
  if (strcmp(s, "info") == 0)  return NRHD_LOG_INFO;
  if (strcmp(s, "warn") == 0)  return NRHD_LOG_WARN;
  return NRHD_LOG_ERROR;
}

/* Current UTC timestamp in IMF-fixdate form, for the log line. */
static void now_http_date(char *buf, size_t sz)
{
  fmt_http_date(time(NULL), buf, sz);
}

/* ------------------------------------------------------------------ */
/* Destination management                                             */
/* ------------------------------------------------------------------ */

static FILE *open_dest(const char *spec, char *pathbuf, size_t sz)
{
  if (!spec || !*spec || strcmp(spec, "stdout") == 0)
    return stdout;
  if (strcmp(spec, "stderr") == 0)
    return stderr;
  if (strcmp(spec, "syslog") == 0)
    return NULL; /* handled by log_use_syslog */

  snprintf(pathbuf, sz, "%s", spec);
  {
    FILE *f = fopen(spec, "a");
    return f;
  }
}

int log_init(const cfg_t *c)
{
  pthread_mutex_lock(&log_mx);

  if (log_access_fp && log_access_fp != stdout)
    fclose(log_access_fp);
  if (log_error_fp && log_error_fp != stderr)
    fclose(log_error_fp);
  log_access_fp = NULL;
  log_error_fp = NULL;
  log_access_path[0] = '\0';
  log_error_path[0] = '\0';
  log_use_syslog = 0;

  log_cfg = c;

  if (c) {
    log_level = level_from_name(
      c->log.level == NRHD_LOG_DEBUG ? "debug" :
      c->log.level == NRHD_LOG_INFO ? "info" :
      c->log.level == NRHD_LOG_WARN ? "warn" : "error");

    if (c->log.access && strcmp(c->log.access, "syslog") == 0) {
      log_use_syslog = 1;
      openlog("nrhd", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    } else {
      log_access_fp = open_dest(c->log.access, log_access_path,
                                sizeof(log_access_path));
    }

    if (c->log.error && strcmp(c->log.error, "syslog") == 0) {
      if (!log_use_syslog) {
        log_use_syslog = 1;
        openlog("nrhd", LOG_PID | LOG_NDELAY, LOG_DAEMON);
      }
    } else {
      log_error_fp = open_dest(c->log.error, log_error_path,
                              sizeof(log_error_path));
    }
  } else {
    log_level = NRHD_LOG_INFO;
    log_access_fp = stdout;
    log_error_fp = stderr;
  }

  log_inited = 1;
  pthread_mutex_unlock(&log_mx);
  return 0;
}

void log_shutdown(void)
{
  pthread_mutex_lock(&log_mx);
  if (log_access_fp && log_access_fp != stdout && log_access_fp != stderr)
    fclose(log_access_fp);
  if (log_error_fp && log_error_fp != stdout && log_error_fp != stderr)
    fclose(log_error_fp);
  if (log_use_syslog)
    closelog();
  log_access_fp = NULL;
  log_error_fp = NULL;
  log_use_syslog = 0;
  log_inited = 0;
  pthread_mutex_unlock(&log_mx);
}

void log_reopen(void)
{
  pthread_mutex_lock(&log_mx);
  if (log_access_fp && log_access_fp != stdout && log_access_fp != stderr) {
    fclose(log_access_fp);
    log_access_fp = fopen(log_access_path, "a");
  }
  if (log_error_fp && log_error_fp != stdout && log_error_fp != stderr) {
    fclose(log_error_fp);
    log_error_fp = fopen(log_error_path, "a");
  }
  pthread_mutex_unlock(&log_mx);
}

/* ------------------------------------------------------------------ */
/* Diagnostics                                                        */
/* ------------------------------------------------------------------ */

static void log_vmsg(int level, const char *fmt, va_list ap)
{
  char buf[2048];
  int n;

  if (level < log_level)
    return;

  n = vsnprintf(buf, sizeof(buf), fmt, ap);
  if (n < 0)
    return;

  pthread_mutex_lock(&log_mx);

  if (log_use_syslog) {
    int pri = LOG_INFO;
    switch (level) {
    case NRHD_LOG_DEBUG: pri = LOG_DEBUG; break;
    case NRHD_LOG_INFO:  pri = LOG_INFO;  break;
    case NRHD_LOG_WARN:  pri = LOG_WARNING; break;
    default:             pri = LOG_ERR;  break;
    }
    syslog(pri, "%s", buf);
  } else {
    FILE *fp = log_error_fp ? log_error_fp : stderr;
    fprintf(fp, "[%s] %s\n", level_name(level), buf);
    fflush(fp);
  }

  pthread_mutex_unlock(&log_mx);
}

void log_msg(int level, const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  log_vmsg(level, fmt, ap);
  va_end(ap);
}

void log_debug(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  log_vmsg(NRHD_LOG_DEBUG, fmt, ap);
  va_end(ap);
}

void log_info(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  log_vmsg(NRHD_LOG_INFO, fmt, ap);
  va_end(ap);
}

void log_warn(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  log_vmsg(NRHD_LOG_WARN, fmt, ap);
  va_end(ap);
}

void log_error(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  log_vmsg(NRHD_LOG_ERROR, fmt, ap);
  va_end(ap);
}

/* ------------------------------------------------------------------ */
/* Access log                                                         */
/* ------------------------------------------------------------------ */

/* JSON-escape a string value into a buf_t. */
static void json_escape(buf_t *b, const char *s)
{
  const char *p;

  if (!s) {
    buf_append_str(b, "null");
    return;
  }
  buf_append_str(b, "\"");
  for (p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    switch (c) {
    case '"':  buf_append_str(b, "\\\""); break;
    case '\\': buf_append_str(b, "\\\\"); break;
    case '\n': buf_append_str(b, "\\n"); break;
    case '\r': buf_append_str(b, "\\r"); break;
    case '\t': buf_append_str(b, "\\t"); break;
    default:
      if (c < 0x20)
        buf_printf(b, "\\u%04x", c);
      else
        buf_append(b, &c, 1);
      break;
    }
  }
  buf_append_str(b, "\"");
}

char *log_format_line(const cfg_t *c, const log_req_t *r)
{
  buf_t b;
  char date[64];
  const char *fmt;

  if (!c || !r)
    return NULL;

  buf_init(&b);
  now_http_date(date, sizeof(date));
  fmt = c->log.format ? c->log.format : "combined";

  if (strcmp(fmt, "json") == 0) {
    buf_append_str(&b, "{");
    buf_append_str(&b, "\"client\":");
    json_escape(&b, r->client);
    buf_append_str(&b, ",\"time\":\"");
    buf_append_str(&b, date);
    buf_append_str(&b, "\"");
    buf_append_str(&b, ",\"request\":\"");
    /* method + " " + target + " " + version */
    {
      char line[512];
      snprintf(line, sizeof(line), "%s %s %s",
               r->method ? r->method : "-",
               r->target ? r->target : "-",
               r->version ? r->version : "-");
      json_escape(&b, line);
    }
    buf_append_str(&b, "\"");
    buf_printf(&b, ",\"status\":%d", r->status);
    buf_printf(&b, ",\"bytes\":%lld", r->bytes);
    if (r->referer) {
      buf_append_str(&b, ",\"referer\":");
      json_escape(&b, r->referer);
    }
    if (r->user_agent) {
      buf_append_str(&b, ",\"user_agent\":");
      json_escape(&b, r->user_agent);
    }
    /* Configured forwarded headers, logged but never trusted (Q141). */
    for (size_t i = 0; i < r->nforwarded && r->forwarded; i++) {
      if (r->forwarded[i]) {
        buf_printf(&b, ",\"fwd%zu\":", i);
        json_escape(&b, r->forwarded[i]);
      }
    }
    buf_append_str(&b, "}\n");
  } else if (strcmp(fmt, "common") == 0) {
    /* common: client identity user timestamp "request" status bytes */
    buf_printf(&b, "%s - - [%s] \"%s %s %s\" %d %lld",
               r->client ? r->client : "-",
               date,
               r->method ? r->method : "-",
               r->target ? r->target : "-",
               r->version ? r->version : "-",
               r->status, r->bytes);
    buf_append_str(&b, "\n");
  } else {
    /* combined: common + referer + user-agent */
    buf_printf(&b, "%s - - [%s] \"%s %s %s\" %d %lld \"%s\" \"%s\"",
               r->client ? r->client : "-",
               date,
               r->method ? r->method : "-",
               r->target ? r->target : "-",
               r->version ? r->version : "-",
               r->status, r->bytes,
               r->referer ? r->referer : "-",
               r->user_agent ? r->user_agent : "-");
    /* Append the configured forwarded headers (Q141). */
    for (size_t i = 0; i < r->nforwarded && r->forwarded; i++) {
      if (r->forwarded[i])
        buf_printf(&b, " [%s]", r->forwarded[i]);
    }
    buf_append_str(&b, "\n");
  }

  if (!b.p)
    return NULL;
  return b.p;
}

void log_access(const log_req_t *r)
{
  char *line;

  if (!r)
    return;

  pthread_mutex_lock(&log_mx);
  line = log_cfg ? log_format_line(log_cfg, r) : NULL;
  if (line) {
    if (log_use_syslog) {
      syslog(LOG_INFO, "%s", line);
    } else {
      FILE *fp = log_access_fp ? log_access_fp : stdout;
      fputs(line, fp);
      fflush(fp);
    }
    free(line);
  }
  pthread_mutex_unlock(&log_mx);
}