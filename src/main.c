/*
 * nrhd — src/main.c
 * Step 3 CLI + Step 14 daemon/lifecycle entry point.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (C) 2026  HM LD Szuveren AI Gerle Fejleszto Kft.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <nrhd/config.h>
#include <nrhd/pandoc_backend.h>
#include <nrhd/log.h>
#include <nrhd/net.h>
#include <nrhd/version.h>

static void usage(void)
{
  printf(
    "nrhd %s — static autoindex HTTP server\n"
    "\n"
    "usage: nrhd [options]\n"
    "\n"
    "options:\n"
    "  -c, --config PATH   config file (default: $HOME/.nrhd.conf)\n"
    "      --bind ADDR     override the first listener's bind address\n"
    "      --port N        override the first listener's port\n"
    "  -d, --daemon        daemonize after bind\n"
    "      --pidfile PATH  write the pid file\n"
    "      --user NAME     drop to this user after bind\n"
    "      --group NAME    drop to this group after bind\n"
    "      --chroot PATH   chroot after opening the document root\n"
    "  -t, --check         validate the config and exit\n"
    "      --dump-config   print the resolved config and exit\n"
    "      --help-config   print every key, type and default\n"
    "      --log-stdout    force log.access/log.error to stdout\n"
    "  -V, --version       print the version and exit\n"
    "  -h, --help          this help\n"
    "\n"
    "Precedence: CLI overrides the config file, which overrides defaults.\n",
    NRHD_VERSION);
}

/* Config file search (Q31): explicit --config, else $HOME/.nrhd.conf. */
static char *find_config(const char *explicit_path)
{
  char *p;

  if (explicit_path)
    return xstrdup(explicit_path);

  p = getenv("HOME");
  if (!p || !*p)
    return NULL;
  {
    size_t n = strlen(p) + sizeof("/.nrhd.conf");
    char *home = malloc(n);
    if (!home)
      return NULL;
    snprintf(home, n, "%s/.nrhd.conf", p);
    return home;
  }
}

int main(int argc, char **argv)
{
  cfg_cli_t cli;
  cfg_t *cfg = NULL;
  cfg_errs_t errs;
  net_server_t *srv = NULL;
  char *config_path = NULL;
  int i, rc = 0;
  int check = 0, dump = 0;

  memset(&cli, 0, sizeof(cli));
  cli.port = -1;
  memset(&errs, 0, sizeof(errs));

  /* Ignore SIGPIPE globally (Step 5 / Q: check write for EPIPE). */
  signal(SIGPIPE, SIG_IGN);

  for (i = 1; i < argc; i++) {
    const char *a = argv[i];

    if (strcmp(a, "--version") == 0 || strcmp(a, "-V") == 0) {
      printf("%s %s\n", NRHD_NAME, NRHD_VERSION);
      return 0;
    }
    if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
      usage();
      return 0;
    }
    if (strcmp(a, "--help-config") == 0) {
      cfg_help_config();
      return 0;
    }
    if (strcmp(a, "--check") == 0 || strcmp(a, "-t") == 0) {
      check = 1;
      continue;
    }
    if (strcmp(a, "--dump-config") == 0) {
      dump = 1;
      continue;
    }
    if (strcmp(a, "--log-stdout") == 0) {
      cli.log_stdout = 1;
      continue;
    }
    if (strcmp(a, "-c") == 0 || strcmp(a, "--config") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires a path\n", a);
        return 2;
      }
      cli.config_path = argv[++i];
      continue;
    }
    if (strcmp(a, "--bind") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires an address\n", a);
        return 2;
      }
      cli.bind = argv[++i];
      continue;
    }
    if (strcmp(a, "--port") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires a number\n", a);
        return 2;
      }
      cli.port = atoi(argv[++i]);
      continue;
    }
    if (strcmp(a, "-d") == 0 || strcmp(a, "--daemon") == 0) {
      cli.daemon_set = 1;
      cli.daemon = 1;
      continue;
    }
    if (strcmp(a, "--pidfile") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires a path\n", a);
        return 2;
      }
      cli.pidfile = argv[++i];
      continue;
    }
    if (strcmp(a, "--user") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires a name\n", a);
        return 2;
      }
      cli.user = argv[++i];
      continue;
    }
    if (strcmp(a, "--group") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires a name\n", a);
        return 2;
      }
      cli.group = argv[++i];
      continue;
    }
    if (strcmp(a, "--chroot") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "nrhd: %s requires a path\n", a);
        return 2;
      }
      cli.chroot = argv[++i];
      continue;
    }

    /*
     * A bare positional argument is treated as the config path, so that
     * "nrhd --check examples/nrhd.conf" works as the plan's verification
     * step expects.
     */
    if (a[0] == '-') {
      fprintf(stderr, "nrhd: unknown option '%s'\n", a);
      return 2;
    }
    if (cli.config_path) {
      fprintf(stderr, "nrhd: more than one config path given\n");
      return 2;
    }
    cli.config_path = a;
  }

  /*
   * Load the config. An explicit --config that cannot be read is an error
   * (Q31); otherwise a missing $HOME/.nrhd.conf falls back to defaults.
   */
  config_path = find_config(cli.config_path);

  if (cli.config_path) {
    if (cfg_load(config_path, &cfg, &errs) != 0) {
      cfg_errs_print(&errs);
      cfg_errs_free(&errs);
      free(config_path);
      return 1;
    }
  } else {
    if (config_path && access(config_path, R_OK) == 0) {
      if (cfg_load(config_path, &cfg, &errs) != 0) {
        cfg_errs_print(&errs);
        cfg_errs_free(&errs);
        free(config_path);
        return 1;
      }
    } else {
      if (cfg_defaults(&cfg) != 0) {
        fprintf(stderr, "nrhd: out of memory\n");
        return 1;
      }
    }
    /*
     * Resolve the markdown feature on both paths. cfg_load() does this
     * itself, but the no-config-file path goes straight to cfg_defaults(),
     * and auto-detection has to happen there too or /md/ would stay off on a
     * machine that has pandoc installed.
     */
    cfg_markdown_resolve(cfg);
  }
  free(config_path);

  /* CLI overrides the file, which overrides defaults (Q57). */
  cfg_apply_cli(cfg, &cli);

  if (check) {
    /* --check loads and validates, never binds (Q55). */
    if (cfg_validate(cfg, &errs) != 0) {
      cfg_errs_print(&errs);
      cfg_errs_free(&errs);
      cfg_destroy(cfg);
      return 1;
    }
    cfg_errs_free(&errs);
    cfg_destroy(cfg);
    printf("config ok\n");
    return 0;
  }

  if (dump) {
    char *rendered = cfg_render(cfg);
    if (rendered) {
      fputs(rendered, stdout);
      free(rendered);
    }
    cfg_destroy(cfg);
    return 0;
  }

  /* Warn, but do not fail, on loose file permissions (Q67). */
  if (cfg->config_path && cfg_path_loose_permissions(cfg->config_path))
    log_warn("config file %s is accessible to other users",
             cfg->config_path);

  log_init(cfg);

  if (cfg_validate(cfg, &errs) != 0) {
    cfg_errs_print(&errs);
    cfg_errs_free(&errs);
    log_shutdown();
    cfg_destroy(cfg);
    return 1;
  }
  cfg_errs_free(&errs);

  /*
   * Initialise the markdown backend before the listeners start (Q129), so
   * pandoc-server is up before the first request can arrive. A spawn failure
   * is not fatal: pb_init logs and leaves the subprocess path available,
   * because refusing to start would take the whole server down over something
   * the fallback handles.
   */
  if (cfg_markdown_enabled(cfg)) {
    if (pb_init(cfg) != 0)
      log_warn("markdown: backend initialisation failed; /md/ will not render");
  }

  if (net_start(cfg, &srv) != 0) {
    log_error("failed to start listeners");
    pb_shutdown();
    log_shutdown();
    cfg_destroy(cfg);
    return 1;
  }

  /* Daemonize after bind so a privileged port is already open (Q23/Q24). */
  if (cfg->daemon) {
    if (net_daemonize(cfg->pidfile) != 0) {
      log_error("daemonize failed");
      net_stop(srv);
      pb_shutdown();
      log_shutdown();
      cfg_destroy(cfg);
      return 1;
    }
  }

  /* Drop privileges after bind (Q25). */
  if ((cfg->user && *cfg->user) || (cfg->group && *cfg->group)) {
    if (net_drop_privileges(
          cfg->user && *cfg->user ? cfg->user : NULL,
          cfg->group && *cfg->group ? cfg->group : NULL) != 0) {
      log_error("privilege drop failed");
      net_stop(srv);
      pb_shutdown();
      log_shutdown();
      cfg_destroy(cfg);
      return 1;
    }
  }

  /* chroot after the root fd is open (Q26). */
  if (cfg->chroot && *cfg->chroot) {
    if (net_chroot(cfg->chroot) != 0) {
      log_error("chroot failed");
      net_stop(srv);
      pb_shutdown();
      log_shutdown();
      cfg_destroy(cfg);
      return 1;
    }
  }

  log_info("nrhd %s listening", NRHD_VERSION);

  rc = net_run(srv);

  net_stop(srv);
  pb_shutdown();
  log_shutdown();
  cfg_destroy(cfg);
  return rc;
}
