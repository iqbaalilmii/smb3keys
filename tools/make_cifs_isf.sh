#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# Build an ISF (Volatility 3 symbol table) for the cifs.ko kernel module (wrapper around
# make_module_isf.sh, which does the same for any module).
#
# Usage: make_cifs_isf.sh <kernel release> <path/to/dwarf2json> <out_dir> [<debug package or debug cifs.ko>]
#
#   <kernel release>  `uname -r` of the machine the memory image comes from. linux.smb3keys prints it
#                     when the ISF is missing or does not match, e.g. 6.8.0-149-generic or 6.1.0-50-amd64.
#   4th argument      Ubuntu (*-generic): optional, the dbgsym package is downloaded from Launchpad.
#                     If one release has several Ubuntu builds, set UBUNTU_VERSION=<version> as shown
#                     in the image's banner, "(Ubuntu <version>-generic ...)".
#                     Other distributions: required. Either
#                       - the kernel debug package (.deb / .ddeb), e.g. on Debian:
#                           apt-get download linux-image-<release>-dbg
#                       - or a cifs.ko that still has its DWARF debug info (.ko, .ko.xz, .ko.zst, .ko.gz).
#
# The script refuses a module whose vermagic does not match <kernel release>, so the release recorded
# in the ISF always comes from the module itself.
# Needs: ar, tar, xz, grep, sed; curl for the Ubuntu download; for .zst files `zstd` or python3 >= 3.14.
set -euo pipefail
if [ $# -lt 3 ] || [ $# -gt 4 ]; then sed -n '6,23p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
exec "$(dirname "$0")/make_module_isf.sh" cifs "$@"
