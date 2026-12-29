#!/usr/bin/env python3
"""Places in a Valgrind memcheck log of `aimer-verify ct` (docs/aimer/5-verification-certificate.md).

usage: aimer-ct-sites.py LOG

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
    for i, f in enumerate(frames):
        m = re.search(FRAME, f)
        if m and m.group(2) in OWN:
            where = m.group(2) + ":" + m.group(3)
            # a helper of gf.rs is inlined everywhere: name the caller too (gf.rs:50@tree.rs:104)
            if m.group(2) == "gf.rs":
                for g in frames[i + 1:]:
                    n = re.search(FRAME, g)
                    if n and n.group(2) in OWN and n.group(2) != "gf.rs":
                        where += "@" + n.group(2) + ":" + n.group(3)
                        break
            own = (where, re.sub(r"<.*", "", m.group(1)).rstrip(":").split("::")[-1])
            break
        # an instruction of the crate whose line information names line 0 of a library file
        z = re.search(r"aimer_sig::(\w+)::.*\([^()]*:0\)$", f)
        if z:
            own = (z.group(1) + ".rs:0", re.sub(r"::<.*", "", f.split(" (")[0]).split("::")[-1])
            break
    # no crate frame, and the stack goes through the harness's own check of the output
    # (vg::depends_on_secret, after the report count of the function is taken): a report of the
    # tool, e.g. musl's calloc testing reused heap memory that still holds marked bytes
    if own is None and any(re.search(r"depends_on_secret.* \(([^ ()]*/)?vg\.rs:", f) for f in frames):
        m = re.search(FRAME, inner)
        own = ("tool:" + (m.group(2) + ":" + m.group(3) if m else "?"), "via vg::depends_on_secret")
    sites[(kind, own or ("?", re.sub(r"^0x[0-9A-F]+: ", "", inner)[:90]))] += 1


FRAME = r"(?:0x[0-9A-F]+: )?(.*) \((?:src/|[^ ()]*/)?([\w.-]+\.(?:rs|c|h)):(\d+)\)"
OWN = set("aim3.rs gf.rs hash.rs hazmat.rs keys.rs lib.rs matrix.rs params.rs sign.rs tree.rs".split())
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
