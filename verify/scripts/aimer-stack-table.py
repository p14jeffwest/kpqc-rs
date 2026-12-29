#!/usr/bin/env python3
"""Table of aimer-stack.sh results: per set, the largest value over the three toolchains, for
opt-level 3 / s / z; direct call and through a function pointer (-np).
usage: aimer-stack-table.py DIR"""
import collections, glob, os, re, sys

d = collections.defaultdict(int)
for f in glob.glob(os.path.join(sys.argv[1], "rust-*.txt")):
    o = f[:-4].split("-")[-1]
    for m in re.finditer(r"^\| (\d{3}[fs]) \| (\S+) \| (\d+) \|", open(f).read(), re.M):
        s, op, v = m.group(1), m.group(2), int(m.group(3))
        np, b = op.endswith("-np"), op.replace("-np", "")
        g = "key" if b in ("keygen", "load") else "sign" if b.startswith(("sign", "try")) else "verify" if b.startswith("verify") else None
        if g:
            d[(s, g, np, o)] = max(d[(s, g, np, o)], v)
print("| set | key | key -np | sign | sign -np | verify | verify -np |")
print("|---|---|---|---|---|---|---|")
for s in ["128f", "128s", "192f", "192s", "256f", "256s"]:
    cells = [" / ".join(f"{d[(s, g, np, o)]:,}" for o in "3sz") for g in ("key", "sign", "verify") for np in (False, True)]
    print(f"| {s} | " + " | ".join(cells) + " |")
