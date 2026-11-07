/*
 * Thin printf/variadic edge for the Rust error implementation.
 * Compiled only with --enable-rust (instead of error.c).
 */
#define _GNU_SOURCE
#include <config.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "error.h"

/* Rust entry points (crates/libcrun/src/error.rs).  */
int crun_rs_make_error_str (libcrun_error_t *err, int status, char *msg);
int crun_rs_error_wrap_str (libcrun_error_t *err, char *prefix);
void crun_rs_write_log_str (int errno_, int verbosity, char *msg);
void crun_rs_fail_with_error_str (int errno_, char *msg) __attribute__ ((noreturn));

int
libcrun_make_error (libcrun_error_t *err, int status, const char *msg, ...)
{
  char *formatted = NULL;
  va_list args_list;

  va_start (args_list, msg);
  if (vasprintf (&formatted, msg, args_list) < 0)
    OOM ();
  va_end (args_list);
  return crun_rs_make_error_str (err, status, formatted);
}

int
crun_error_wrap (libcrun_error_t *err, const char *fmt, ...)
{
  char *formatted = NULL;
  va_list args_list;

  if (err == NULL || *err == NULL)
    return 0;

  va_start (args_list, fmt);
  if (vasprintf (&formatted, fmt, args_list) < 0)
    {
      va_end (args_list);
      return -(*err)->status - 1;
    }
  va_end (args_list);
  return crun_rs_error_wrap_str (err, formatted);
}

void
libcrun_debug (const char *msg, ...)
{
  char *formatted = NULL;
  va_list args_list;

  va_start (args_list, msg);
  if (vasprintf (&formatted, msg, args_list) < 0)
    OOM ();
  va_end (args_list);
  crun_rs_write_log_str (0, LIBCRUN_VERBOSITY_DEBUG, formatted);
}

void
libcrun_warning (const char *msg, ...)
{
  char *formatted = NULL;
  va_list args_list;

  va_start (args_list, msg);
  if (vasprintf (&formatted, msg, args_list) < 0)
    OOM ();
  va_end (args_list);
  crun_rs_write_log_str (0, LIBCRUN_VERBOSITY_WARNING, formatted);
}

void
libcrun_error (int errno_, const char *msg, ...)
{
  char *formatted = NULL;
  va_list args_list;

  va_start (args_list, msg);
  if (vasprintf (&formatted, msg, args_list) < 0)
    OOM ();
  va_end (args_list);
  crun_rs_write_log_str (errno_, LIBCRUN_VERBOSITY_ERROR, formatted);
}

void
libcrun_fail_with_error (int errno_, const char *msg, ...)
{
  char *formatted = NULL;
  va_list args_list;

  va_start (args_list, msg);
  if (vasprintf (&formatted, msg, args_list) < 0)
    OOM ();
  va_end (args_list);
  crun_rs_fail_with_error_str (errno_, formatted);
}
