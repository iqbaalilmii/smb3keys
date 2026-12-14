#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
#
# Build an ISF (Volatility 3 symbol table) for the cifs.ko kernel module.
#
# Usage: make_cifs_isf.sh <kernel release> <path/to/dwarf2json> <out_dir> [<debug package or debug cifs.ko>]
#
#   <kernel release>  `uname -r` of the machine the memory image comes from. linux.smb3keys prints it
#                     when the ISF is missing or does not match, e.g. 6.8.0-149-generic or 6.1.0-50-amd64.
#   4th argument      Ubuntu (*-generic): optional, the dbgsym package is downloaded from Launchpad.
#                     Other distributions: required. Either
#                       - the kernel debug package (.deb / .ddeb), e.g. on Debian:
#                           apt-get download linux-image-<release>-dbg
#                       - or a cifs.ko that still has its DWARF debug info (.ko, .ko.xz, .ko.zst, .ko.gz).
#
# The script refuses a module whose vermagic does not match <kernel release>, so the release recorded
# in the ISF always comes from the module itself.
# Needs: ar, tar, xz, grep, sed; curl for the Ubuntu download; for .zst files `zstd` or python3 >= 3.14.
set -euo pipefail
if [ $# -lt 3 ] || [ $# -gt 4 ]; then sed -n '5,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
KVER="$1"; D2J="$2"; OUT="$3"; SRC="${4:-}"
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

extract_from_package() {  # extract_from_package <.deb/.ddeb>: unpack only cifs.ko* into $WORK/pkg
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
  # Streams the package; only cifs.ko is written to disk (a Debian -dbg package unpacks to ~5.6 GB).
  # One pattern only: GNU tar fails if any listed pattern matches nothing.
  ar p "$pkg" "$member" | tar -x $flag -C "$WORK/pkg" --wildcards '*/cifs.ko*'
}

if [ -z "$SRC" ]; then
  case "$KVER" in
    *-generic)
      ABI="${KVER%-generic}"                                                  # 6.8.0-149
      PKG="linux-image-unsigned-${KVER}-dbgsym_${ABI}.${ABI##*-}_amd64.ddeb"  # ..._6.8.0-149.149_amd64.ddeb
      # ddebs.ubuntu.com often answers 503 for big files; the Launchpad librarian serves the same package.
      # Note: the librarian does not support resume, so a broken download restarts from zero.
      curl -fL --retry 5 -o "$WORK/dbgsym.ddeb" "https://launchpad.net/ubuntu/+archive/primary/+files/${PKG}"
      SRC="$WORK/dbgsym.ddeb" ;;
    *)
      echo "error: for kernel $KVER pass the kernel debug package or a debug cifs.ko as 4th argument" >&2
      echo "       (Debian: apt-get download linux-image-${KVER}-dbg)" >&2
      exit 2 ;;
  esac
fi

case "$SRC" in
  *.deb|*.ddeb)
    extract_from_package "$SRC"
    KO="$(find "$WORK/pkg" -type f \( -name 'cifs.ko' -o -name 'cifs.ko.*' \) -path "*/${KVER}/*" | head -1)"
    [ -n "$KO" ] || { echo "error: no cifs.ko for kernel $KVER in $SRC" >&2; exit 1; } ;;
  *.ko|*.ko.xz|*.ko.zst|*.ko.gz)
    KO="$SRC" ;;
  *)
    echo "error: $SRC is neither a .deb/.ddeb package nor a cifs.ko file" >&2; exit 2 ;;
esac

# The input is named cifs-<kernel release>.ko on purpose: dwarf2json stores that name in
# metadata.linux.types[].name, and linux.smb3keys reads the release from it to refuse an
# ISF that was built for a different kernel than the memory image.
decompress "$KO" "$WORK/cifs-${KVER}.ko"

# .modinfo holds "vermagic=<release> SMP preempt ..."; the module only loads into that exact release.
VERMAGIC="$(grep -a -o -m1 'vermagic=[^[:space:]]*' "$WORK/cifs-${KVER}.ko" | sed -n '1s/^vermagic=//p')"
if [ "$VERMAGIC" != "$KVER" ]; then
  echo "error: this cifs.ko was built for kernel '${VERMAGIC:-unknown}', not '$KVER'" >&2; exit 1
fi
if ! grep -a -q -m1 '\.debug_info' "$WORK/cifs-${KVER}.ko"; then
  echo "error: this cifs.ko has no DWARF debug info (.debug_info); use the copy from the debug package" >&2; exit 1
fi

# Types only: symbol addresses come from the module's symbol table in the memory image.
"$D2J" linux --elf-types "$WORK/cifs-${KVER}.ko" | xz > "$OUT/cifs-${KVER}.json.xz"
echo "ISF written to $OUT/cifs-${KVER}.json.xz (module vermagic $VERMAGIC)"
