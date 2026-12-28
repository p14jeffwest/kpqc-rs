#!/bin/sh
# Checks that the value barrier functions copied into each crate's ct.rs are the same
# (ADR-0022 decision 2). A crate may lack a barrier for a type it does not use, but every
# copy must have the common form, with only the type name different.
# usage: tools/check-ct-sync.sh   (from the repository root)
fail=0
total=0
for f in crates/*/src/ct.rs; do
  body=$(tr -d '\r' < "$f")
  imports=$(printf '%s\n' "$body" | grep -c '^use core::hint::black_box;$')
  if [ "$imports" -ne 1 ]; then
    echo "$f: black_box import missing or changed"; fail=1
  fi
  types=$(printf '%s\n' "$body" | sed -n 's/.*fn value_barrier_\([a-z0-9]*\).*/\1/p')
  if [ -z "$types" ]; then
    echo "$f: no value barrier found"; fail=1
  fi
  for t in $types; do
    total=$((total + 1))
    want="#[inline(always)]
pub(crate) fn value_barrier_$t(x: $t) -> $t {
    black_box(x)
}"
    got=$(printf '%s\n' "$body" | grep -B1 -A2 "fn value_barrier_$t(")
    if [ "$got" != "$want" ]; then
      echo "$f: value_barrier_$t differs from the common form:"
      printf '%s\n' "$got"; fail=1
    fi
  done
done
if [ "$total" -eq 0 ]; then
  echo "no value barriers checked"; fail=1
fi
[ "$fail" -eq 0 ] && echo "ct barriers in sync: $total functions"
exit "$fail"
