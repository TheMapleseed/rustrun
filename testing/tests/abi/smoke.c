/*
 * Smoke-check that the Rust conversion staticlib participated in the link.
 * Built only when ENABLE_RUST.
 */
#include <stdio.h>
#include <stdlib.h>

#include "libcrun.h"

int
main (void)
{
  unsigned int v;

  v = crun_rs_scaffold_version ();
  /* 0 = C stub only; >=3 = pure-Rust libcrun-capi (error+context+load).  */
  if (v < 3)
    {
      fprintf (stderr, "crun_rs_scaffold_version is %u (want >= 3)\n", v);
      return 1;
    }
  return 0;
}
