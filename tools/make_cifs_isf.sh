#!/usr/bin/env bash
# Build an ISF (Volatility 3 symbol table) for the cifs.ko kernel module of an Ubuntu kernel.
# Usage: make_cifs_isf.sh <kernel-version, e.g. 6.8.0-149-generic> <path/to/dwarf2json> <out_dir>
# Needs: curl, ar, tar, xz, python3 >= 3.14 (for compression.zstd) or the `zstd` tool.
set -euo pipefail
KVER="$1"; D2J="$2"; OUT="$3"
ABI="${KVER%-generic}"                                   # 6.8.0-149
PKG="linux-image-unsigned-${KVER}-dbgsym_${ABI}.${ABI##*-}_amd64.ddeb"   # ..._6.8.0-149.149_amd64.ddeb
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"

# ddebs.ubuntu.com often answers 503 for big files; the Launchpad librarian serves the same package.
# Note: the librarian does not support resume, so a broken download restarts from zero.
curl -fL --retry 5 -o "$WORK/dbgsym.ddeb" "https://launchpad.net/ubuntu/+archive/primary/+files/${PKG}"

# Extract only the debug copy of cifs.ko (compressed with zstd inside the package).
ar p "$WORK/dbgsym.ddeb" data.tar.xz | tar -xJ -C "$WORK" --wildcards '*/fs/smb/client/cifs.ko*'
KO_ZST="$(find "$WORK" -name 'cifs.ko.zst' | head -1)"
if command -v zstd >/dev/null; then
  zstd -d -q "$KO_ZST" -o "$WORK/cifs-${KVER}.ko"
else
  python3 -I -c "import sys; from compression import zstd; open(sys.argv[2],'wb').write(zstd.decompress(open(sys.argv[1],'rb').read()))" "$KO_ZST" "$WORK/cifs-${KVER}.ko"
fi

# Types only: symbol addresses come from the module's symbol table in the memory image.
# The input is named cifs-<kernel release>.ko on purpose: dwarf2json stores that name in
# metadata.linux.types[].name, and linux.smb3keys reads the release from it to refuse an
# ISF that was built for a different kernel than the memory image.
"$D2J" linux --elf-types "$WORK/cifs-${KVER}.ko" | xz > "$OUT/cifs-${KVER}.json.xz"
echo "ISF written to $OUT/cifs-${KVER}.json.xz"
