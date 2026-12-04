/*
 * Thin libocispec helpers for the Rust container load path (--enable-rust).
 */
#define _GNU_SOURCE

#include <config.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <stdio.h>

#include "container.h"
#include "utils.h"

#ifdef HAVE_CAP
#  include <sys/capability.h>
#endif

bool
crun_rs_host_has_cap_sys_ptrace (void)
{
#ifdef HAVE_CAP
  struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
  struct __user_cap_data_struct data[2] = { { 0 } };

  if (UNLIKELY (capget (&hdr, data) < 0))
    return true;

  return (data[0].effective & (1U << CAP_SYS_PTRACE)) != 0;
#else
  return geteuid () == 0;
#endif
}

runtime_spec_schema_config_schema *
crun_rs_oci_parse (const char *json, char **err_out)
{
  return runtime_spec_schema_config_schema_parse_data (json, NULL, err_out);
}

void
crun_rs_oci_free (runtime_spec_schema_config_schema *def)
{
  if (def)
    free_runtime_spec_schema_config_schema (def);
}

void
crun_rs_oci_normalize_empty_ns_paths (runtime_spec_schema_config_schema *def)
{
  size_t i;

  if (def == NULL || def->linux == NULL)
    return;

  for (i = 0; i < def->linux->namespaces_len; i++)
    if (def->linux->namespaces[i]->path && def->linux->namespaces[i]->path[0] == '\0')
      {
        free (def->linux->namespaces[i]->path);
        def->linux->namespaces[i]->path = NULL;
      }
}

string_map *
crun_rs_oci_make_annotations (runtime_spec_schema_config_schema *def)
{
  if (def == NULL)
    return make_string_map_from_json (NULL);
  return make_string_map_from_json (def->annotations);
}

char *
crun_rs_oci_generate_json (runtime_spec_schema_config_schema *def, char **err_out)
{
  struct parser_context ctx = { 0, stderr };
  parser_error gen_err = NULL;
  char *out;

  if (err_out)
    *err_out = NULL;

  if (def == NULL)
    {
      if (err_out)
        *err_out = xstrdup ("no container definition");
      return NULL;
    }

  out = runtime_spec_schema_config_schema_generate_json (def, &ctx, &gen_err);
  if (out == NULL)
    {
      if (err_out)
        *err_out = gen_err ? gen_err : xstrdup ("unknown error");
      else
        free (gen_err);
      return NULL;
    }
  free (gen_err);
  return out;
}
