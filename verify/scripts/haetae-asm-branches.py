#!/usr/bin/env python3
"""Every conditional branch and every call of a runtime helper in an ELF archive, by source line.

usage: haetae-asm-branches.py LIB.a OBJDUMP ADDR2LINE

For each symbol that belongs to haetae-sig or haetae-asm: the innermost haetae-sig source line of
each conditional branch, of each conditional (IT block) load or store, of each divide instruction and of each call of a
compiler helper (__aeabi_*, __udivdi3, ...). The reader compares the lines with the public loops
and the exceptions of 2-conversion-design.md 3.2."""
import collections
import re
import subprocess
import sys
import tempfile
import os

lib, objdump, addr2line = sys.argv[1:4]
out = collections.defaultdict(collections.Counter)
tmp = tempfile.mkdtemp()
subprocess.run(["ar", "x", os.path.abspath(lib)], cwd=tmp, check=True)
COND_ARM = re.compile(r"^(b(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(\.[nw])?|cbn?z)$")
IT_MEM = re.compile(r"^(ldr|str)[a-z]*?(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(\.[nw])?$")
COND_X86 = re.compile(r"^j(?!mp)[a-z]+$")
COND_A64 = re.compile(r"^(b\.(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|any|none|first|n?last|nfrst|pmore|plast|tcont|tstop)|tbn?z)$")
DIV = re.compile(r"^([us]div|i?div[lq]?)$")
total = 0
for o in sorted(os.listdir(tmp)):
    if "haetae" not in o:
        continue
    path = os.path.join(tmp, o)
    d = subprocess.run([objdump, "-dr", "--no-show-raw-insn", path], capture_output=True, text=True).stdout
    sec, todo = None, collections.defaultdict(list)
    for line in d.split("\n"):
        if line.startswith("Disassembly of section"):
            sec = line.split()[-1].rstrip(":")
        m = re.match(r"\s*([0-9a-f]+):\s+(\S+)\s*(.*)", line)
        if not m or not sec:
            continue
        a, op, rest = m.groups()
        total += 1
        if op.startswith("R_") or "R_" in line:
            h = re.search(r"\s(__\w+|mem\w+)", line)
            if h and not re.search(r"__aeabi_mem|memcpy|memset|memmove|__aeabi_unwind", h.group(1)):
                todo[sec].append((a, "call " + h.group(1)))
        elif COND_ARM.match(op) or COND_X86.match(op) or COND_A64.match(op):
            todo[sec].append((a, "branch"))
        elif DIV.match(op):
            todo[sec].append((a, "divide"))
        elif IT_MEM.match(op):
            todo[sec].append((a, "conditional " + op[:3]))
    for sec, items in todo.items():
        r = subprocess.run([addr2line, "-j", sec, "-aif", "-e", path] + ["0x" + a for a, _ in items], capture_output=True, text=True).stdout
        blocks = re.split(r"^0x[0-9a-f]+\n", r, flags=re.M)[1:]
        for (a, kind), b in zip(items, blocks):
            places = b.strip().split("\n")[1::2]
            own = [p for p in places if "/haetae-sig/src/" in p]
            lib_ = places[0].split("/")[-1] if places else "?"
            where = own[0].split("/haetae-sig/src/")[1].split(" ")[0] if own else "other: " + "/".join(places[0].split("/")[-3:]).split(" ")[0]
            out[where][kind + ("" if own and own[0] == places[0] else " via " + lib_.split(" ")[0] if own else "")] += 1
print(f"instructions {total}")
key = lambda w: (w.split(":")[0], int(re.search(r":(\d+)", w).group(1)) if re.search(r":(\d+)", w) else 0)
for w in sorted(out, key=key):
    print(f"{w:26} " + ", ".join(f"{k} x{n}" for k, n in sorted(out[w].items())))
