#!/usr/bin/env python3
"""Table over the results of haetae-ct-matrix.sh (docs/haetae/5-conversion-certificate.md section 6).

usage: haetae-ct-summary.py OUT_DIR [PREFIX]

For each condition: modes run, positive controls, functions whose reports or secret outputs are not
as expected, and every place that is not in PUBLIC (the list of 2-conversion-design.md 3.2, lines of
commit ada78ef). Line 0 (no line in the debug information) is always listed: look at it by hand."""
import collections
import os
import re
import subprocess
import sys

PUBLIC = {
    # rej_uniform (public seed), rej_eta (rejected candidates), second block of the challenge
    "poly.rs": [("branch", 124, 125), ("branch", 154, 154), ("branch", 245, 245)],
    # order of accepted Gaussian candidates: number of accepted ones and the place r[count]
    "sampler.rs": [("address", 126, 126), ("address", 137, 137), ("branch", 160, 168), ("branch", 200, 200), ("branch", 208, 208)],
    "hyperball.rs": [("branch", 94, 94)],
    "sign.rs": [("branch", 111, 111), ("branch", 145, 145), ("branch", 311, 311)],
    "keys.rs": [("branch", 243, 243)],
    # encoding of the public signature
    "encoding.rs": [("branch", 15, 46), ("address", 15, 46)],
    "rans.rs": [("branch", 118, 124), ("address", 118, 128)],
}
# whole operations and samplers; every other function must have no report at all
OPERATIONS = "poly_uniform_eta sample_gauss_n sample_hyperball keypair_internal sk_from_expanded sign_internal".split()
out, prefix = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
sites_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "haetae-ct-sites.py")
runs = collections.defaultdict(dict)
for f in sorted(os.listdir(out)):
    m = re.match(r"(.*)-([235])\.txt$", f)
    if m and f.startswith(prefix) and not f.startswith("asm-"):
        runs[m.group(1)][m.group(2)] = os.path.join(out, f)
bad = 0
for c, modes in runs.items():
    notes, new, zero, places = [], collections.Counter(), collections.Counter(), set()
    for mode, path in modes.items():
        text = open(path, errors="replace").read()
        log = open(path[:-3] + "log", errors="replace").read()
        control = [re.search(k + r"[^\n]*\n==\d+==    at [^\n]*self_test", log) for k in ("Conditional jump", "Use of uninit")]
        if f"mode {mode} valgrind true" not in text or not all(control):
            notes.append(f"mode {mode}: NO POSITIVE CONTROL")
        rows = re.findall(r"^ct \S+ \S+ (\S+) +calls (\d+) secret-outputs (\d+) reports (\d+)", text, re.M)
        if len(rows) < (48 if mode == "2" else 16) or rows[-1][0] != "sign_internal":
            notes.append(f"mode {mode}: INCOMPLETE ({len(rows)} functions)")
        for f, calls, flow, n in rows:
            if f in OPERATIONS:
                if n == "0":
                    notes.append(f"mode {mode}: {f} without reports")
            elif n != "0" and not (f == "poly_challenge" and int(n) <= int(calls)):
                notes.append(f"mode {mode}: {f} REPORTS {n}")
            if flow == "0" and f != "sk_from_expanded":
                notes.append(f"mode {mode}: {f} NO SECRET OUTPUT")
        for line in subprocess.run([sys.executable, sites_py, path[:-3] + "log"], capture_output=True, text=True).stdout.splitlines():
            kind, where = line.split()[:2]
            file, _, no = where.partition(":")
            if no == "0":
                zero[f"{kind} {' '.join(line.split()[1:-2])}"] += 1
            elif no and any(k == kind and a <= int(no) <= b for k, a, b in PUBLIC.get(file, [])):
                places.add(where)
            else:
                new[" ".join(line.split()[:-2])] += 1
    info = os.path.join(out, c + ".info")
    syms = re.search(r"symbol: (\d+)", open(info).read()).group(1) if os.path.exists(info) else "-"
    kat = os.path.join(out, c + ".kat")
    k = "KAT " + ("ok" if open(kat).read().count("KAT 100/100") == 3 else "FAILED") if os.path.exists(kat) else "KAT -"
    print(f"{c}: modes {','.join(modes)}  {k}  crate symbols {syms}  public places {len(places)}  new {len(new)}  line-0 {len(zero)}")
    for n in notes:
        print("    " + n)
    for w in new:
        print("    NEW " + w)
    for w in zero:
        print("    line 0: " + w)
    bad += bool(notes or new)
print(f"conditions {len(runs)}, with something to look at {bad}")
