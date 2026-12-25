#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# End-to-end demo of linux.smb3keys on the public sample: the SMB3 traffic in smb3.pcap is
# encrypted, and the keys recovered from the client's memory image make it readable again.
#
# Usage: demo/demo.sh <sample dir> [<symbols dir>]
#   <sample dir>   directory with smb3-client.lime and smb3.pcap
#   <symbols dir>  directory that contains linux/<kernel ISF>, passed to vol -s
#                  (leave it out if the kernel ISF is already in Volatility's symbols/linux/)
# Environment:
#   VOL="..."      command that runs Volatility 3 (default: vol), e.g. VOL="python3 /opt/volatility3/vol.py"
#   DEMO_PAUSE=1   wait for Enter before each step (useful when recording)
# Needs: tshark. Uses column, if it is installed, to align the table. Everything the demo writes goes to a new directory under ${TMPDIR:-/tmp}.
set -euo pipefail
if [ $# -lt 1 ] || [ $# -gt 2 ]; then sed -n '6,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
SAMPLE="$1"; SYMBOLS="${2:-}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
read -r -a VOLCMD <<< "${VOL:-vol}"
IMAGE="$SAMPLE/smb3-client.lime"; PCAP="$SAMPLE/smb3.pcap"
CIFS_ISF="$REPO/isf/cifs-6.8.0-149-generic.json.xz"
for f in "$IMAGE" "$PCAP" "$CIFS_ISF"; do [ -f "$f" ] || { echo "missing: $f" >&2; exit 1; }; done
command -v tshark > /dev/null || { echo "tshark not found" >&2; exit 1; }
command -v column > /dev/null || column() { cat; }   # without it, the table is only separated by tabs
OUT="$(mktemp -d "${TMPDIR:-/tmp}/smb3keys-demo.XXXXXX")"

step() {
  printf '\n\033[1;36m== %s\033[0m\n' "$1"
  if [ "${DEMO_PAUSE:-0}" = 1 ]; then read -r -p "   (Enter)" _ < /dev/tty; fi
}
show() { printf '\033[2m$ %s\033[0m\n' "$*"; }
frames() { tshark -r "$PCAP" "$@" 2> /dev/null | wc -l; }

step "1/5  The capture: two SMB3 sessions, and almost everything is encrypted"
show "tshark -r smb3.pcap -Y smb2 | head -14"
# Written to a file first: with pipefail, "tshark | head" can fail when head exits early (SIGPIPE).
tshark -r "$PCAP" -Y smb2 > "$OUT/capture_without_keys.txt" 2> /dev/null
head -14 "$OUT/capture_without_keys.txt"
total=$(frames)
encrypted=$(frames -Y smb2.header.transform.nonce)
names=$(frames -Y smb2.filename)
echo "   $encrypted of $total frames are 'Encrypted SMB3'. Frames with a visible file name: $names"

step "2/5  Recover the keys from the client's memory image (about two minutes)"
vol_args=(-q -o "$OUT" -f "$IMAGE" -p "$REPO/plugins")
if [ -n "$SYMBOLS" ]; then vol_args=(-s "$SYMBOLS" "${vol_args[@]}"); fi
show "vol ${vol_args[*]} linux.smb3keys.Smb3Keys --cifs-isf isf/cifs-6.8.0-149-generic.json.xz --dump"
"${VOLCMD[@]}" "${vol_args[@]}" linux.smb3keys.Smb3Keys --cifs-isf "$CIFS_ISF" --dump > "$OUT/smb3keys.txt"
# Only the columns needed to follow the story, keys shortened to fit a screen;
# the full output is in $OUT/smb3keys.txt and the full keys in $OUT/smb2_seskey_list.
grep $'\t' "$OUT/smb3keys.txt" | cut -f 1,2,3,7,9,11,12 |
  awk -F'\t' -v OFS='\t' 'NR > 1 { for (i = 6; i <= 7; i++) if (length($i) > 16) $i = substr($i, 1, 16) "..." } 1' |
  column -t -s $'\t'
[ -s "$OUT/smb2_seskey_list" ] || { echo "no keys recovered, stopping" >&2; exit 1; }
key_args=()
while IFS= read -r line; do
  if [ -n "$line" ]; then key_args+=(-o "uat:smb2_seskey_list:$line"); fi
done < "$OUT/smb2_seskey_list"

step "3/5  Decrypt the capture with those keys: what was read and written"
show "tshark -r smb3.pcap \$(cat tshark_args.txt) -Y 'smb2.cmd in {8,9} && smb2.flags.response == 0'"
tshark -r "$PCAP" "${key_args[@]}" -Y 'smb2.cmd in {8,9} && smb2.flags.response == 0' 2> /dev/null
decrypted=$(frames "${key_args[@]}" -Y 'smb2.header.transform.nonce && smb2.cmd')
echo "   With the keys, $decrypted of $encrypted encrypted frames decrypt."

step "4/5  Recover the files that moved over the encrypted shares"
show "tshark -r smb3.pcap \$(cat tshark_args.txt) -q --export-objects smb,files"
tshark -r "$PCAP" "${key_args[@]}" -q --export-objects "smb,$OUT/files" 2> /dev/null
shopt -s nullglob
for f in "$OUT"/files/*; do
  name="$(basename "$f")"
  printf '   %-15s %s\n' "${name#%5c}" "$(head -c 200 "$f")"
done

step "5/5  Each session's keys decrypt only that session's TCP stream"
while IFS=, read -r session_id _; do
  record="$(grep "^$session_id," "$OUT/smb2_seskey_list")"
  streams="$(tshark -r "$PCAP" -o "uat:smb2_seskey_list:$record" -Y 'smb2.header.transform.nonce && smb2.cmd' \
    -T fields -e tcp.stream 2> /dev/null | sort | uniq -c | awk '{printf "%s frames in TCP stream %s; ", $1, $2}')"
  echo "   session $session_id: ${streams%; }"
done < "$OUT/smb2_seskey_list"

printf '\nPlugin output, key files and recovered files: %s\n' "$OUT"
