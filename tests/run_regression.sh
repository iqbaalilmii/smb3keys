#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# Small regression test of linux.smb3keys on the public sample.
#
# Usage: tests/run_regression.sh <sample dir> <volatility command> [<symbols dir>]
#   <sample dir>          directory with smb3-client.lime and expected_output.txt
#   <volatility command>  one argument, e.g. vol or "python3 /opt/volatility3/vol.py"
#   <symbols dir>         directory that contains linux/<kernel ISF>, passed to vol -s
#                         (leave it out if the kernel ISF is already in Volatility's symbols/linux/)
# Checks:
#   1. the output equals expected_output.txt (the Volatility version line is not compared);
#   2. a cifs ISF of another kernel release is refused and no key is printed;
#   3. the --dump files do not contain the password, even with --show-secrets.
# Exit status: 0 if all three pass, 1 if one fails, 2 for wrong usage or missing files.
set -uo pipefail
if [ $# -lt 2 ] || [ $# -gt 3 ]; then sed -n '8,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="$1/smb3-client.lime"; EXPECTED="$1/expected_output.txt"
read -r -a VOL <<< "$2"
GOOD="$REPO/isf/cifs-6.8.0-149-generic.json.xz"; WRONG="$REPO/isf/cifs-6.1.0-50-amd64.json.xz"
for f in "$IMAGE" "$EXPECTED" "$GOOD" "$WRONG"; do [ -f "$f" ] || { echo "missing: $f" >&2; exit 2; }; done
command -v "${VOL[0]}" > /dev/null || { echo "not found: ${VOL[0]}" >&2; exit 2; }
SYMBOLS=(); if [ $# -eq 3 ]; then
  [ -d "$3/linux" ] || { echo "missing: $3/linux" >&2; exit 2; }; SYMBOLS=(-s "$3"); fi
OUT="$(mktemp -d)" || exit 2
trap 'rm -rf "$OUT"' EXIT
mkdir "$OUT/dump"
FAILED=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=1; }
# run <name> <cifs ISF> [plugin options]: output in $OUT/<name>.txt, messages in $OUT/<name>.err
run() {
  local name="$1" isf="$2"; shift 2
  "${VOL[@]}" -q ${SYMBOLS[@]+"${SYMBOLS[@]}"} -p "$REPO/plugins" -o "$OUT/dump" -f "$IMAGE" \
    linux.smb3keys.Smb3Keys --cifs-isf "$isf" "$@" > "$OUT/$name.txt" 2> "$OUT/$name.err"
}

run normal "$GOOD"; status=$?
if [ $status -eq 0 ] && diff <(tail -n +2 "$EXPECTED") <(tail -n +2 "$OUT/normal.txt") > "$OUT/diff.txt"; then
  pass "1. output equals expected_output.txt"
else
  fail "1. output differs from expected_output.txt (Volatility exit status $status)"
  head -20 "$OUT/diff.txt" 2> /dev/null; tail -5 "$OUT/normal.err"
fi

# The first run has filled Volatility's symbol cache; the other two do not depend on each other.
run wrong "$WRONG" &
run secrets "$GOOD" --show-secrets --dump &
wait

if ! grep -q "The cifs ISF was built for kernel 6.1.0-50-amd64" "$OUT/wrong.txt" "$OUT/wrong.err"; then
  fail "2. no refusal message for the ISF of another kernel release"; tail -5 "$OUT/wrong.err"
elif grep -qE '[0-9a-f]{16}' "$OUT/wrong.txt"; then
  fail "2. session ids or keys printed with the ISF of another kernel release"
else
  pass "2. ISF of another kernel release refused, no key printed"
fi

# The password is taken from the plugin's own output, so the check cannot pass because nothing was read.
PASSWORDS="$(awk -F'\t' '$1 ~ /^[0-9a-f]{16}$/ {print $4}' "$OUT/secrets.txt" | sort -u)"
if [ -z "$PASSWORDS" ] || grep -qxE 'hidden|-|N/A' <<< "$PASSWORDS"; then
  fail "3. --show-secrets printed no password, so the files cannot be checked"
elif [ ! -s "$OUT/dump/smb2_seskey_list" ] || [ ! -s "$OUT/dump/tshark_args.txt" ]; then
  fail "3. --dump did not write both key files"
elif grep -qF -f <(printf '%s\n' "$PASSWORDS"; while read -r p; do printf '%s' "$p" | od -An -v -tx1 | tr -d ' \n'; echo; done <<< "$PASSWORDS") \
    "$OUT/dump/smb2_seskey_list" "$OUT/dump/tshark_args.txt"; then
  fail "3. a --dump file contains the password"
else
  pass "3. --dump files do not contain the password (as text or hex)"
fi
exit $FAILED
