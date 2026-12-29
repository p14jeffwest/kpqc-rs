#!/usr/bin/env python3
"""Table over the results of aimer-ct-matrix.sh (docs/aimer/5-verification-certificate.md).

usage: aimer-ct-summary.py OUT_DIR [PREFIX]

For each condition: sets run, positive controls, functions whose reports or secret outputs are not
as expected, and every place that is not in PUBLIC (2-conversion-design.md 5; lines of
crates/aimer-sig at commit 1be01cd). Line 0 (no line in the debug information) is always listed:
look at it by hand."""
import collections
import os
import re
import subprocess
import sys

PUBLIC = {
    # key generation: the one decision after all S-boxes (rejected candidate)
    "aim3.rs": [("branch", 140, 140), ("branch", 237, 238)],
    "hazmat.rs": [("branch", 188, 188)],
    # from_bytes: whether the key is valid (272: try_generate, 292: from_bytes)
    "keys.rs": [("branch", 272, 272), ("branch", 292, 292)],
    # the hidden party of each repetition comes from h2 (public): its path, whether it is the last
    "sign.rs": [("branch", 346, 354), ("address", 346, 354)],
    "tree.rs": [("branch", 100, 106), ("address", 100, 106)],
    # gf.rs helpers are inlined everywhere: allowed only inside open_path (the sibling of the hidden
    # leaf); the place is then written gf.rs:LINE@tree.rs:LINE
    "gf.rs": [("address", 49, 52, "tree.rs", 100, 106), ("branch", 49, 52, "tree.rs", 100, 106)],
}


def public(kind, where):
    place, _, via = where.partition("@")
    file, _, no = place.partition(":")
    vfile, _, vno = via.partition(":")
    for k, a, b, *v in PUBLIC.get(file, []):
        if k == kind and a <= int(no) <= b and (not v or (vfile == v[0] and v[1] <= int(vno) <= v[2])):
            return True
    return False
# whole operations; every other function must have no report at all
OPERATIONS = "keypair_internal sk_from_bytes sign_internal".split()
NO_SECRET_OUTPUT = {"sk_from_bytes"}  # its output, the verification key, is public
SETS = "128f 128s 192f 192s 256f 256s".split()
out, prefix = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
sites_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aimer-ct-sites.py")
runs = collections.defaultdict(dict)
for f in sorted(os.listdir(out)):
    m = re.match(r"(.*)-(\d{3}[fs])\.txt$", f)
    if m and f.startswith(prefix) and not f.startswith("asm-"):
        runs[m.group(1)][m.group(2)] = os.path.join(out, f)
bad = 0
for c, sets in runs.items():
    notes, new, zero, places, tool = [], collections.Counter(), collections.Counter(), set(), collections.Counter()
    for s, path in sets.items():
        text = open(path, errors="replace").read()
        log = open(path[:-3] + "log", errors="replace").read()
        control = [re.search(k + r"[^\n]*\n==\d+==    at [^\n]*self_test", log) for k in ("Conditional jump", "Use of uninit")]
        if f"{s} valgrind true" not in text or not all(control):
            notes.append(f"{s}: NO POSITIVE CONTROL")
        rows = re.findall(r"^ct \S+ \S+ (\S+) +calls (\d+) secret-outputs (\d+) reports (\d+)", text, re.M)
        if len(rows) < (20 if s == "128f" else 18) or rows[-1][0] != "sign_internal":
            notes.append(f"{s}: INCOMPLETE ({len(rows)} functions)")
        for f, calls, flow, n in rows:
            if f in OPERATIONS:
                if n == "0" and f != "keypair_internal":
                    notes.append(f"{s}: {f} without reports")
            elif n != "0":
                notes.append(f"{s}: {f} REPORTS {n}")
            if flow == "0" and f not in NO_SECRET_OUTPUT:
                notes.append(f"{s}: {f} NO SECRET OUTPUT")
            if flow != "0" and f in NO_SECRET_OUTPUT:
                notes.append(f"{s}: {f} SECRET IN THE OUTPUT")
        for line in subprocess.run([sys.executable, sites_py, path[:-3] + "log"], capture_output=True, text=True).stdout.splitlines():
            kind, where = line.split()[:2]
            no = where.partition("@")[0].partition(":")[2]
            if where.startswith("tool:"):
                tool[f"{kind} {where[5:]}"] += 1
            elif no == "0":
                zero[f"{kind} {' '.join(line.split()[1:-2])}"] += 1
            elif no and public(kind, where):
                places.add(where)
            else:
                new[" ".join(line.split()[:-2])] += 1
    info = os.path.join(out, c + ".info")
    syms = re.search(r"symbol: (\d+)", open(info).read()).group(1) if os.path.exists(info) else "-"
    kat = os.path.join(out, c + ".kat")
    k = "KAT " + ("ok" if open(kat).read().count("KAT 100/100") == 6 else "FAILED") if os.path.exists(kat) else "KAT -"
    print(f"{c}: sets {','.join(sets)}  {k}  crate symbols {syms}  public places {len(places)}  new {len(new)}  line-0 {len(zero)}  tool {len(tool)}")
    for n in notes:
        print("    " + n)
    for w in new:
        print("    NEW " + w)
    for w in zero:
        print("    line 0: " + w)
    for w, n in tool.items():
        print(f"    tool: {w} (sets {n})")
    bad += bool(notes or new)
print(f"conditions {len(runs)}, with something to look at {bad}")
