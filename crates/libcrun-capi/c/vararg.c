/*
 * Variadic trampolines for libcrun.h logging / make_error.
 * Stable Rust lacks c_variadic; these format then call Rust helpers.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum
{
  LIBCRUN_VERBOSITY_ERROR = 0,
  LIBCRUN_VERBOSITY_WARNING = 1,
  LIBCRUN_VERBOSITY_DEBUG = 2,
};

struct libcrun_error_s;
typedef struct libcrun_error_s *libcrun_error_t;

int crun_capi_make_error_str (libcrun_error_t *err, int status, char *msg);
int crun_capi_error_wrap_str (libcrun_error_t *err, char *prefix);
void crun_capi_write_log_str (int errno_, int verbosity, char *msg);
void crun_capi_fail_with_error_str (int errno_, char *msg) __attribute__ ((noreturn));

static char *
format_msg (const char *fmt, va_list ap)
{
  char *formatted = NULL;
  if (vasprintf (&formatted, fmt, ap) < 0)
    {
      formatted = strdup (fmt ? fmt : "error");
      if (formatted == NULL)
        abort ();
    }
  return formatted;
}

int
libcrun_make_error (libcrun_error_t *err, int status, const char *fmt, ...)
{
  char *formatted;
  va_list ap;
  int ret;

  va_start (ap, fmt);
  formatted = format_msg (fmt, ap);
  va_end (ap);
  ret = crun_capi_make_error_str (err, status, formatted);
  free (formatted);
  return ret;
}

int
crun_error_wrap (libcrun_error_t *err, const char *fmt, ...)
{
  char *formatted;
  va_list ap;
  int ret;

  if (err == NULL || *err == NULL)
    return 0;

  va_start (ap, fmt);
  formatted = format_msg (fmt, ap);
  va_end (ap);
  ret = crun_capi_error_wrap_str (err, formatted);
  free (formatted);
  return ret;
}

void
libcrun_debug (const char *fmt, ...)
{
  char *formatted;
  va_list ap;

  va_start (ap, fmt);
  formatted = format_msg (fmt, ap);
  va_end (ap);
  crun_capi_write_log_str (0, LIBCRUN_VERBOSITY_DEBUG, formatted);
  free (formatted);
}

void
libcrun_warning (const char *fmt, ...)
{
  char *formatted;
  va_list ap;

  va_start (ap, fmt);
  formatted = format_msg (fmt, ap);
  va_end (ap);
  crun_capi_write_log_str (0, LIBCRUN_VERBOSITY_WARNING, formatted);
  free (formatted);
}

void
libcrun_error (int errno_, const char *fmt, ...)
{
  char *formatted;
  va_list ap;

  va_start (ap, fmt);
  formatted = format_msg (fmt, ap);
  va_end (ap);
  crun_capi_write_log_str (errno_, LIBCRUN_VERBOSITY_ERROR, formatted);
  free (formatted);
}

void
libcrun_fail_with_error (int errno_, const char *fmt, ...)
{
  char *formatted;
  va_list ap;

  va_start (ap, fmt);
  formatted = format_msg (fmt, ap);
  va_end (ap);
  crun_capi_fail_with_error_str (errno_, formatted);
}
