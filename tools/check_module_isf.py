# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement

"""Check a module ISF against the kernel ISF of the same kernel build.

A module ISF (from make_module_isf.sh) is built from a relocatable .ko, whose DWARF
only comes out right if its relocations are applied. Kernel types that the module
uses (list_head, task_struct, module, ...) appear in both ISFs, so their sizes and
field offsets must be identical. Any difference means the module ISF is broken or
belongs to another kernel build. A type that shares fewer than half of its field names
with the kernel type of the same name is a different struct: the module defines its
own struct with a name the kernel also uses (ksmbd's `struct channel`, for example).
Such name clashes are listed but are not errors; plugins address module types
through their own table (`table!type`).

Usage: python3 check_module_isf.py <module ISF .json[.xz]> <kernel ISF .json[.xz]>
Exit status: 0 if every shared type matches, 1 if not, 2 on bad input.
"""

import json
import lzma
import re
import sys


def load(path):
    opener = lzma.open if path.endswith(".xz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def module_release(isf):
    """Kernel release from the input file name that make_module_isf.sh gives dwarf2json."""
    for entry in isf.get("metadata", {}).get("linux", {}).get("types", []):
        m = re.match(
            r"^(?P<mod>[A-Za-z0-9_-]+?)-(?P<rel>\d+\.\d+\S*?)(?:\.debug)?\.ko$",
            entry.get("name", ""),
        )
        if m:
            return m.group("mod"), m.group("rel")
    return None, None


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip())
        return 2
    mod_isf, kern_isf = load(argv[1]), load(argv[2])
    mod_name, release = module_release(mod_isf)
    print(
        f"module ISF : {argv[1]} (module {mod_name or '?'}, release {release or '?'})"
    )
    print(f"kernel ISF : {argv[2]}")
    banners = kern_isf.get("symbols", {}).get("linux_banner", {}).get("constant_data")
    if release and banners:
        import base64

        banner = base64.b64decode(banners).decode("latin-1", "replace")
        verdict = "found" if release in banner else "NOT found"
        print(f"release {release} {verdict} in the kernel ISF's linux_banner")
        release_ok = release in banner
    else:
        release_ok = True  # nothing to compare

    mod, kern = mod_isf["user_types"], kern_isf["user_types"]
    common = sorted(set(mod) & set(kern))
    fields = offset_diffs = size_diffs = 0
    problems, clashes = [], []
    for name in common:
        a, b = mod[name], kern[name]
        fa_names, fb_names = set(a.get("fields", {})), set(b.get("fields", {}))
        if (
            fa_names
            and fb_names
            and len(fa_names & fb_names) < 0.5 * min(len(fa_names), len(fb_names))
        ):
            clashes.append(
                f"{name} ({a.get('size')} bytes in the module, {b.get('size')} in the kernel)"
            )
            continue
        if fa_names != fb_names:
            problems.append(
                f"fields {name}: {len(fa_names - fb_names)} only in the module, "
                f"{len(fb_names - fa_names)} only in the kernel"
            )
        if a.get("size") != b.get("size"):
            size_diffs += 1
            problems.append(
                f"size   {name}: {a.get('size')} (module) != {b.get('size')} (kernel)"
            )
        for fname, fa in a.get("fields", {}).items():
            fb = b.get("fields", {}).get(fname)
            if fb is None:
                continue
            fields += 1
            if fa.get("offset") != fb.get("offset"):
                offset_diffs += 1
                problems.append(
                    f"offset {name}.{fname}: {fa.get('offset')} (module) != {fb.get('offset')} (kernel)"
                )
    print(
        f"shared types {len(common) - len(clashes)}, field offsets compared {fields}, "
        f"offset differences {offset_diffs}, size differences {size_diffs}"
    )
    if clashes:
        print(f"name clashes (different struct, same name; not errors): {len(clashes)}")
        for line in clashes[:10]:
            print("  " + line)
    for name in ("list_head", "module", "task_struct"):
        if name in common:
            print(
                f"  {name}: {mod[name].get('size')} bytes in both"
                if mod[name].get("size") == kern[name].get("size")
                else f"  {name}: sizes differ"
            )
    for line in problems[:20]:
        print("  " + line)
    if not common:
        print("no shared types: are these ISFs of the same kernel?")
        return 1
    if not release_ok:
        problems.append("release mismatch")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
