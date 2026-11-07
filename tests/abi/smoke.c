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
  /* 0 = C stub only; >=1 = Rust archive (1 = error/logging moved).  */
  if (v == 0)
    {
      fprintf (stderr, "crun_rs_scaffold_version is 0 (Rust archive not linked?)\n");
      return 1;
    }
  return 0;
}
