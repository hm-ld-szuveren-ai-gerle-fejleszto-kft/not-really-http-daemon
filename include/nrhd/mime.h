/*
 * nrhd — include/nrhd/mime.h
 * Step 11 MIME table + compression decisions.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef NRHD_MIME_H
#define NRHD_MIME_H

#include <stddef.h>

#include <nrhd/config.h>

/*
 * mime_lookup maps a path (or its extension) to a Content-Type.
 * Returns a static string; never NULL. Falls back to
 * "application/octet-stream". Honours the optional mime.types override
 * file when cfg->mime.types_file is set (Q63).
 */
const char *mime_lookup(const cfg_t *cfg, const char *path);

/* Load the override file if configured. Returns 0 on success, -1 on a
 * missing/unreadable file (logged as a warning, then builtin table used). */
int mime_init(const cfg_t *cfg);

void mime_shutdown(void);

/* True for types the plan considers compressible (text, application/json,
 * application/javascript, application/xml, image/svg+xml — Q117). When
 * cfg->compression.types is non-empty that list is authoritative. */
int mime_compressible(const cfg_t *cfg, const char *content_type);

/* True for types that are already compressed (images except svg, zip,
 * gzip, brotli, video). Never re-compressed (Q117). */
int mime_already_compressed(const char *content_type);

#endif /* NRHD_MIME_H */
