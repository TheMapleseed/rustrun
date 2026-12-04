/*
 * crun - OCI runtime written in C
 *
 * Fallback when the Rust conversion staticlib is not linked.  When
 * --enable-rust is active this file is not compiled; libcrun_rs.a provides
 * crun_rs_scaffold_version instead.
 */
#include <config.h>

#ifndef HAVE_CRUN_RUST
unsigned int
crun_rs_scaffold_version (void)
{
  return 0;
}
#endif
