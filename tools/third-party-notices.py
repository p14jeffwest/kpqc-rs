"""Write THIRD-PARTY-NOTICES.txt for the calculator's Windows zip.

Lists every crate built into kpqc-gui.exe and kpqc-calc.exe for the target, with its
licence expression and the licence and notice files the crate ships, plus the
licences of the fonts and icons built into the GUI.

    python tools/third-party-notices.py THIRD-PARTY-NOTICES.txt [target]

Run it from the repository root after the crates are fetched (cargo build does that).
It needs nothing but Python 3 and cargo.
"""

import json
import pathlib
import subprocess
import sys

ROOTS = ["kpqc-gui", "kpqc-cli"]
LICENSE_PREFIXES = ("license", "licence", "copying", "notice", "unlicense", "copyright")
# Font and icon licences that crates keep outside their top folder.
EXTRA = {
    "epaint_default_fonts": ["fonts/OFL.txt", "fonts/UFL.txt", "fonts/Hack-Regular.txt",
                             "fonts/emoji-icon-font-mit-license.txt", "fonts/egui-icons.txt"],
}
VENDORED = {
    "egui-phosphor": ["apps/kpqc-gui/third-party/phosphor-icons-LICENSE.txt"],
}


def main() -> None:
    out = pathlib.Path(sys.argv[1])
    target = sys.argv[2] if len(sys.argv) > 2 else "x86_64-pc-windows-msvc"
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        check=True, capture_output=True, text=True).stdout)
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])

    # Crates reached through normal dependencies (not build or dev) from the two programs.
    todo = [i for i in members if pkgs[i]["name"] in ROOTS]
    if len(todo) != len(ROOTS):
        sys.exit("programs not found in the workspace")
    seen = set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if any(k["kind"] is None for k in d["dep_kinds"]):
                todo.append(d["pkg"])

    third = sorted((pkgs[i] for i in seen if i not in members), key=lambda p: (p["name"], p["version"]))
    ours = sorted(pkgs[i]["name"] for i in seen if i in members)
    lines = [
        "Third-party software in the KpqC PQC calculator (kpqc-gui.exe, kpqc-calc.exe)",
        "",
        "The calculator itself is licensed under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).",
        "Crates of this repository built in: " + ", ".join(ours) + ".",
        f"Target: {target}. {len(third)} third-party crates follow, each with its licence",
        "expression from Cargo.toml and the licence and notice files it ships.",
        "",
    ]
    for p in third:
        lines.append(f"  {p['name']} {p['version']}  {p.get('license') or 'see files'}")
    missing = []
    for p in third:
        d = pathlib.Path(p["manifest_path"]).parent
        files = sorted(f for f in d.iterdir() if f.is_file() and f.name.lower().startswith(LICENSE_PREFIXES))
        files += [d / f for f in EXTRA.get(p["name"], [])]
        files += [pathlib.Path(f) for f in VENDORED.get(p["name"], [])]
        if p.get("license_file"):
            files.append(d / p["license_file"])
        files = list(dict.fromkeys(files))
        lines += ["", "=" * 78, f"{p['name']} {p['version']}", f"License: {p.get('license') or ''}"]
        if p.get("authors"):
            lines.append("Authors: " + ", ".join(p["authors"]))
        if p.get("repository"):
            lines.append(f"Source: {p['repository']}")
        if not files:
            missing.append(p["name"])
            lines.append("(The crate ships no licence file. Its licence is the expression above;")
            lines.append(" the MIT and Apache-2.0 texts are LICENSE-MIT and LICENSE-APACHE in this zip.)")
        for f in files:
            name = f.relative_to(d).as_posix() if f.is_relative_to(d) else f.name
            lines += ["", f"--- {name} ---", ""]
            lines.append(f.read_text(encoding="utf-8", errors="replace").rstrip())
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{out}: {len(third)} crates, {len(missing)} without a licence file: {', '.join(missing)}")


if __name__ == "__main__":
    main()
