/* File: report_openssl_version.c
 *
 * This file dynamically loads the OpenSSL shared image to report the
 * version string.
 *
 * It will optionally place that version string in a DCL symbol.
 *
 * Usage:  report_openssl_version <shared_image> [<dcl_symbol>]
 *
 * Copyright (C) John Malmberg
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * SPDX-License-Identifier: ISC
 *
 */

#include <dlfcn.h>
#include <openssl/opensslv.h>
#include <openssl/crypto.h>

#include <string.h>
#include <descrip.h>
#include <libclidef.h>
#include <stsdef.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
#include <limits.h>

unsigned long LIB$SET_SYMBOL(
  const struct dsc$descriptor_s * symbol,
  const struct dsc$descriptor_s * value,
  const unsigned long *table_type);

/*
 * Validate that the library path is from a trusted location.
 * This helps prevent loading malicious shared libraries.
 * Returns 0 if valid, non-zero otherwise.
 */
static int validate_library_path(const char *path)
{
  char resolved_path[PATH_MAX];
  struct stat st;
  const char *trusted_prefixes[] = {
    "/usr/lib",
    "/usr/local/lib",
    "/opt/",
    "/sys$common/",
    "/sys$share/",
    "/ssl$",
    NULL
  };
  int i;

  if(!path || path[0] == '\0') {
    fprintf(stderr, "Error: Empty library path\n");
    return 1;
  }

  /* Resolve the full path to prevent directory traversal attacks */
  if(realpath(path, resolved_path) == NULL) {
    /* If realpath fails, use the original path for validation */
    strncpy(resolved_path, path, PATH_MAX - 1);
    resolved_path[PATH_MAX - 1] = '\0';
  }

  /* Check if file exists and get its status */
  if(stat(resolved_path, &st) != 0) {
    fprintf(stderr, "Error: Cannot access library file: %s\n", resolved_path);
    return 1;
  }

  /* Verify it's a regular file */
  if(!S_ISREG(st.st_mode)) {
    fprintf(stderr, "Error: Library path is not a regular file: %s\n",
            resolved_path);
    return 1;
  }

  /* Check that the file is not world-writable (security check) */
  if(st.st_mode & S_IWOTH) {
    fprintf(stderr, "Error: Library file is world-writable: %s\n",
            resolved_path);
    return 1;
  }

  /* Validate path starts with a trusted prefix */
  for(i = 0; trusted_prefixes[i] != NULL; i++) {
    if(strncmp(resolved_path, trusted_prefixes[i],
               strlen(trusted_prefixes[i])) == 0) {
      return 0; /* Valid trusted path */
    }
  }

  /* Also allow paths in current directory if it contains expected patterns */
  if(strstr(resolved_path, "ssl") != NULL ||
     strstr(resolved_path, "crypto") != NULL ||
     strstr(resolved_path, "openssl") != NULL) {
    /* Additional check: warn but allow */
    fprintf(stderr, "Warning: Loading library from non-standard location: "
            "%s\n", resolved_path);
    return 0;
  }

  fprintf(stderr, "Error: Library path is not in a trusted location: %s\n",
          resolved_path);
  fprintf(stderr, "Trusted prefixes are: /usr/lib, /usr/local/lib, /opt/, "
          "/sys$common/, /sys$share/, /ssl$\n");
  return 1;
}

int main(int argc, char **argv)
{
  void *libptr;
  const char * (*ssl_version)(int t);
  const char *version;

  if(argc < 2) {
    fprintf(stderr, "Usage: report_openssl_version <shared_image> "
            "[<dcl_symbol>]\n");
    return 1;
  }

  /* Validate library path before loading for security */
  if(validate_library_path(argv[1]) != 0) {
    fprintf(stderr, "Error: Library path validation failed\n");
    return 1;
  }

  libptr = dlopen(argv[1], 0);
  
  /* Check if library loading succeeded */
  if(!libptr) {
    fprintf(stderr, "Error: Failed to load library '%s': %s\n",
            argv[1], dlerror());
    return 1;
  }

  ssl_version = (const char * (*)(int))dlsym(libptr, "SSLeay_version");
  if(!ssl_version) {
    ssl_version = (const char * (*)(int))dlsym(libptr, "ssleay_version");
    if(!ssl_version) {
      ssl_version = (const char * (*)(int))dlsym(libptr, "SSLEAY_VERSION");
    }
  }

  dlclose(libptr);

  if(!ssl_version) {
    puts("Unable to lookup version of OpenSSL");
    return 1;
  }

  version = ssl_version(SSLEAY_VERSION);

  puts(version);

  /* Was a symbol argument given? */
  if(argc > 2) {
    int status;
    struct dsc$descriptor_s symbol_dsc;
    struct dsc$descriptor_s value_dsc;
    const unsigned long table_type = LIB$K_CLI_LOCAL_SYM;

    symbol_dsc.dsc$a_pointer = argv[2];
    symbol_dsc.dsc$w_length = strlen(argv[2]);
    symbol_dsc.dsc$b_dtype = DSC$K_DTYPE_T;
    symbol_dsc.dsc$b_class = DSC$K_CLASS_S;

    value_dsc.dsc$a_pointer = (char *)version; /* Cast ok */
    value_dsc.dsc$w_length = strlen(version);
    value_dsc.dsc$b_dtype = DSC$K_DTYPE_T;
    value_dsc.dsc$b_class = DSC$K_CLASS_S;

    status = LIB$SET_SYMBOL(&symbol_dsc, &value_dsc, &table_type);
    if(!$VMS_STATUS_SUCCESS(status)) {
      return status;
    }
  }

  return 0;
}
