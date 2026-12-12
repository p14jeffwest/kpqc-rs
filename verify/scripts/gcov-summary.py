#!/usr/bin/env python3
"""gcov -b -c -p 결과(.gcov)를 원본 파일별로 모아 줄·분기 커버리지를 낸다.

모드마다 같은 원본 파일이 따로 컴파일되므로, 한 줄(분기)이 어느 모드에서든 실행되면
실행된 것으로 센다 (모드에 없는 #if 블록은 실행 가능한 줄이 아니다).
사용: gcov-summary.py <gcov 폴더> [원본 경로 필터]
필터를 주면 (NTRU+: "Reference_Implementation/") 필터 뒤의 상대 경로로 모은다 (매개변수마다 poly.c가 다르다).
"""
import os
import re
import sys
from collections import defaultdict

root = sys.argv[1]
filt = sys.argv[2] if len(sys.argv) > 2 else None
lines = defaultdict(dict)     # 파일 -> 줄 -> 실행됨
branches = defaultdict(dict)  # 파일 -> (줄, 번호) -> 실행됨

for dirpath, _, files in os.walk(root):
    for fn in files:
        if not fn.endswith(".gcov"):
            continue
        src = None
        cur = None
        bidx = 0
        with open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace") as f:
            for raw in f:
                if src is None:
                    m = re.match(r"\s*-:\s*0:Source:(.*)", raw)
                    if m:
                        path = m.group(1).strip()
                        if filt is not None:
                            src = path.split(filt, 1)[1] if filt in path else None
                        else:
                            src = os.path.basename(path) if "reference_implementation/src" in path else None
                        if src is None:
                            break
                    continue
                m = re.match(r"\s*([^:]+):\s*(\d+):", raw)
                if m:
                    cnt, no = m.group(1).strip(), int(m.group(2))
                    cur, bidx = no, 0
                    if cnt == "-":
                        continue
                    hit = not cnt.startswith("#") and not cnt.startswith("=")
                    lines[src][no] = lines[src].get(no, False) or hit
                    continue
                m = re.match(r"branch\s+(\d+)\s+(taken|never executed)\s*(\d*)", raw)
                if m and cur is not None:
                    hit = m.group(2) == "taken" and m.group(3) not in ("", "0")
                    key = (cur, bidx)
                    bidx += 1
                    branches[src][key] = branches[src].get(key, False) or hit

tl = th = tb = tbh = 0
print(f"{'파일':<16}{'줄':>14}{'분기':>16}")
for src in sorted(lines):
    l = lines[src]
    b = branches.get(src, {})
    lh, bh = sum(l.values()), sum(b.values())
    tl += len(l); th += lh; tb += len(b); tbh += bh
    lp = 100 * lh / len(l) if l else 100
    bp = 100 * bh / len(b) if b else 100
    print(f"{src:<16}{lh:>5}/{len(l):<5}{lp:5.1f}%{bh:>5}/{len(b):<5}{bp:5.1f}%")
print(f"{'합계':<16}{th:>5}/{tl:<5}{100*th/max(tl,1):5.1f}%{tbh:>5}/{tb:<5}{100*tbh/max(tb,1):5.1f}%")
