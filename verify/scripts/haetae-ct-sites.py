#!/usr/bin/env python3
"""Places in a Valgrind memcheck log of `haetae-verify ct` (docs/haetae/5-conversion-certificate.md).

usage: haetae-ct-sites.py LOG [SOURCE_PART]    (default: haetae-sig/src or a C file)

One line per place: kind (branch or address), innermost frame inside the implementation, the
frame below it if that is library code, and the number of different call stacks."""
import collections
import re
import sys

log = open(sys.argv[1], encoding="utf-8", errors="replace").read().split("\n")
sites = collections.Counter()
kind, frames = None, []


def flush():
    if kind is None:
        return
    if any("self_test" in f for f in frames):
        return
    own = None
    inner = frames[0] if frames else "?"
    for f in frames:
        m = re.search(r"(?:0x[0-9A-F]+: )?(.*) \((?:src/|[^ ()]*/)?([\w.-]+\.(?:rs|c|h)):(\d+)\)", f)
        if m and m.group(2) in OWN:
            own = (m.group(2) + ":" + m.group(3), re.sub(r"<.*", "", m.group(1)).rstrip(":").split("::")[-1])
            break
        # an instruction of the crate whose line information names line 0 of a library file
        z = re.search(r"haetae_sig::(\w+)::.*\([^()]*:0\)$", f)
        if z:
            own = (z.group(1) + ".rs:0", re.sub(r"::<.*", "", f.split(" (")[0]).split("::")[-1])
            break
    sites[(kind, own or ("?", re.sub(r"^0x[0-9A-F]+: ", "", inner)[:90]))] += 1


OWN = set(
    "ct.rs decompose.rs encoding.rs fixpoint.rs hash.rs hazmat.rs hyperball.rs keyrej.rs keys.rs ntt.rs pack.rs "
    "poly.rs rans.rs reduce.rs sampler.rs sign.rs sampler.c poly.c polyvec.c polyfix.c polymat.c sign.c packing.c "
    "encoding.c fft.c ntt.c reduce.c decompose.c fixpoint.c fixpoint.h ct.h rans_byte.h shim_mode.c fips202.c".split()
)
for line in log:
    t = re.sub(r"^==\d+== ?", "", line)
    if t.startswith("Conditional jump"):
        flush()
        kind, frames = "branch", []
    elif t.startswith("Use of uninit"):
        flush()
        kind, frames = "address", []
    elif t.startswith("Syscall param"):
        flush()
        kind, frames = "syscall", []
    elif re.match(r"\s+(at|by) ", t) and kind:
        frames.append(re.sub(r"^\s+(at|by) ", "", t))
    elif not t.strip():
        flush()
        kind, frames = None, []
flush()
for (k, (where, fn)), n in sorted(sites.items(), key=lambda x: (x[0][1], x[0][0])):
    print(f"{k:8} {where:22} {fn:40} stacks {n}")
