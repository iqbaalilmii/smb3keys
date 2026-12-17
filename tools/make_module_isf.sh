#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# Build an ISF (Volatility 3 symbol table) with the types of one Linux kernel module.
# The kernel ISF does not contain the structs that a loadable module defines; this gives a
# plugin a second symbol table for them (linux.smb3keys uses one for cifs.ko).
#
# Usage: make_module_isf.sh <module> <kernel release> <path/to/dwarf2json> <out_dir> [<debug package or debug .ko>]
#
#   <module>          module file name without .ko, e.g. cifs or ksmbd.
#   <kernel release>  `uname -r` of the machine the memory image comes from, e.g. 6.8.0-149-generic.
#   5th argument      Ubuntu (*-generic): optional, the dbgsym package is downloaded from Launchpad.
#                     If one release has several Ubuntu builds (e.g. 6.8.0-149.149 for 24.04 and
#                     6.8.0-149.149~22.04.1 for 22.04), set UBUNTU_VERSION=<version> as shown in the
#                     image's banner, "(Ubuntu <version>-generic ...)".
#                     Other distributions: required. Either
#                       - the kernel debug package (.deb / .ddeb), e.g. on Debian:
#                           apt-get download linux-image-<release>-dbg
#                       - or the module with its DWARF debug info (.ko, .ko.xz, .ko.zst, .ko.gz).
#
# Output: <out_dir>/<module>-<kernel release>.json.xz. The script refuses a module whose vermagic
# does not match <kernel release>, and names the dwarf2json input <module>-<kernel release>.ko, a
# name dwarf2json records in the ISF metadata, so a plugin can check the release later.
# Check the result against the kernel ISF with tools/check_module_isf.py.
# Needs: ar, tar, xz, grep, sed; curl for the Ubuntu download; for .zst files `zstd` or python3 >= 3.14.
set -euo pipefail
if [ $# -lt 4 ] || [ $# -gt 5 ]; then sed -n '6,27p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
MOD="$1"; KVER="$2"; D2J="$3"; OUT="$4"; SRC="${5:-}"
if ! [[ "$MOD" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "error: module name '$MOD' must be a file name without .ko (letters, digits, _ and -)" >&2; exit 2
fi
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"

decompress() {  # decompress <in> <out>, chosen by the file name suffix
  case "$1" in
    *.zst)
      if command -v zstd >/dev/null; then zstd -d -q -c "$1" > "$2"
      else python3 -I -c "import sys; from compression import zstd; open(sys.argv[2],'wb').write(zstd.decompress(open(sys.argv[1],'rb').read()))" "$1" "$2"
      fi ;;
    *.xz) xz -dc "$1" > "$2" ;;
    *.gz) gzip -dc "$1" > "$2" ;;
    *)    cp "$1" "$2" ;;
  esac
}

extract_from_package() {  # extract_from_package <.deb/.ddeb>: unpack only <module>.ko* into $WORK/pkg
  local pkg="$1" member flag
  member="$(ar t "$pkg" | grep '^data\.tar' || true)"
  case "$member" in
    data.tar.xz)  flag=-J ;;
    data.tar.gz)  flag=-z ;;
    data.tar.zst) flag=--zstd ;;
    data.tar)     flag= ;;
    *) echo "error: $pkg is not a .deb/.ddeb package (no data.tar member)" >&2; exit 1 ;;
  esac
  mkdir -p "$WORK/pkg"
  # Streams the package; only the module is written to disk (a Debian -dbg package unpacks to ~5.6 GB).
  # One pattern only: GNU tar fails if any listed pattern matches nothing.
  if ! ar p "$pkg" "$member" | tar -x $flag -C "$WORK/pkg" --wildcards "*/${MOD}.ko*"; then
    echo "error: no ${MOD}.ko in $pkg" >&2; exit 1
  fi
}

if [ -z "$SRC" ]; then
  case "$KVER" in
    *-generic)
      VERSION="${UBUNTU_VERSION:-}"
      if [ -z "$VERSION" ]; then
        # The package version cannot be derived from the release: 5.15.0-204-generic is 5.15.0-204.214,
        # and 6.8.0-149-generic exists as 6.8.0-149.149 (24.04) and 6.8.0-149.149~22.04.1 (22.04).
        # Ask Launchpad which amd64 builds of this kernel were published.
        VERSION="$(curl -fsS "https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedBinaries&ws.size=300&exact_match=true&binary_name=linux-image-unsigned-${KVER}" \
          | python3 -I -c 'import json, sys; print("\n".join(sorted({e["binary_package_version"] for e in json.load(sys.stdin)["entries"] if e["distro_arch_series_link"].endswith("/amd64")})))')"
        case "$(printf '%s' "$VERSION" | grep -c .)" in
          0) echo "error: Launchpad lists no amd64 package linux-image-unsigned-${KVER}" >&2; exit 1 ;;
          1) ;;
          *) echo "error: kernel $KVER has several Ubuntu builds:" >&2
             printf '         %s\n' $VERSION >&2
             echo "       Run again with UBUNTU_VERSION=<version> from the image's banner, \"(Ubuntu <version>-generic ...)\"." >&2
             exit 2 ;;
        esac
      fi
      if ! [[ "$VERSION" =~ ^[0-9][0-9A-Za-z.~+-]*$ ]]; then
        echo "error: '$VERSION' is not a Debian package version" >&2; exit 2
      fi
      PKG="linux-image-unsigned-${KVER}-dbgsym_${VERSION}_amd64.ddeb"
      echo "Ubuntu package version $VERSION"
      # ddebs.ubuntu.com often answers 503 for big files; the Launchpad librarian serves the same package.
      # Note: the librarian does not support resume, so a broken download restarts from zero.
      curl -fL --retry 5 -o "$WORK/dbgsym.ddeb" "https://launchpad.net/ubuntu/+archive/primary/+files/${PKG}"
      SRC="$WORK/dbgsym.ddeb" ;;
    *)
      echo "error: for kernel $KVER pass the kernel debug package or a debug ${MOD}.ko as 5th argument" >&2
      echo "       (Debian: apt-get download linux-image-${KVER}-dbg)" >&2
      exit 2 ;;
  esac
fi

case "$SRC" in
  *.deb|*.ddeb)
    extract_from_package "$SRC"
    KO="$(find "$WORK/pkg" -type f \( -name "${MOD}.ko" -o -name "${MOD}.ko.*" \) -path "*/${KVER}/*" | head -1)"
    [ -n "$KO" ] || { echo "error: no ${MOD}.ko for kernel $KVER in $SRC" >&2; exit 1; } ;;
  *.ko|*.ko.xz|*.ko.zst|*.ko.gz)
    KO="$SRC" ;;
  *)
    echo "error: $SRC is neither a .deb/.ddeb package nor a .ko file" >&2; exit 2 ;;
esac

# The input is named <module>-<kernel release>.ko on purpose: dwarf2json stores that name in
# metadata.linux.types[].name, so a plugin can refuse an ISF built for a different kernel.
IN="$WORK/${MOD}-${KVER}.ko"
decompress "$KO" "$IN"

# .modinfo holds "name=<module>" and "vermagic=<release> SMP preempt ..."; the module only loads
# into that exact release.
# .modinfo fields are NUL-separated: match whole fields, not "filename=..." and the like.
NAME="$(tr '\0' '\n' < "$IN" | grep -a -m1 -E '^name=[A-Za-z0-9_-]+$' | sed 's/^name=//' || true)"
if [ -n "$NAME" ] && [ "${NAME//-/_}" != "${MOD//-/_}" ]; then
  echo "error: this file is module '$NAME', not '$MOD'" >&2; exit 1
fi
VERMAGIC="$(grep -a -o -m1 'vermagic=[^[:space:]]*' "$IN" | sed -n '1s/^vermagic=//p')"
if [ "$VERMAGIC" != "$KVER" ]; then
  echo "error: this ${MOD}.ko was built for kernel '${VERMAGIC:-unknown}', not '$KVER'" >&2; exit 1
fi
if ! grep -a -q -m1 '\.debug_info' "$IN"; then
  echo "error: this ${MOD}.ko has no DWARF debug info (.debug_info); use the copy from the debug package" >&2; exit 1
fi

# Types only: symbol addresses come from the module's symbol table in the memory image.
"$D2J" linux --elf-types "$IN" | xz > "$OUT/${MOD}-${KVER}.json.xz"
echo "ISF written to $OUT/${MOD}-${KVER}.json.xz (module ${NAME:-$MOD}, vermagic $VERMAGIC)"
