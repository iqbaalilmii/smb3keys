#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Check the direction of the keys in a smb2_seskey_list file against a capture.

Decrypting a capture with Wireshark or tshark shows that both keys are right, but not
which one is C2S: if a key does not fit, Wireshark also tries the key of the other
direction, so a file with the two swapped decrypts just as well.

This tool does not try the other key. It puts the TCP streams to and from port 445
together, takes every encrypted SMB3 message (TRANSFORM_HEADER, MS-SMB2 2.2.41), and
checks its AES-GCM or AES-CCM tag with the C2S key, with the S2C key, and with a random
key. The direction is right if every message from the client verifies with C2S only, and
every message from the server with S2C only.

Usage: check_key_direction.py <capture> <smb2_seskey_list>

Needs tshark and the Python package "cryptography". Prints counts, never keys.
Exit status: 0 if every message verifies as described, 1 if not, 2 if there is nothing
to check.
"""

import collections
import os
import subprocess
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM


def streams(capture):
    """The bytes of every TCP connection side: {(stream, from the server): bytes}."""
    fields = ("tcp.stream", "tcp.srcport", "tcp.seq_raw", "tcp.payload")
    command = ["tshark", "-r", capture, "-Y", "tcp.port == 445 && tcp.len > 0"]
    command += ["-T", "fields"] + [a for f in fields for a in ("-e", f)]
    output = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    sides = collections.defaultdict(dict)
    for line in output.splitlines():
        stream, port, seq, payload = line.split("\t")
        data = bytes.fromhex(payload)
        known = sides[int(stream), port == "445"]
        if len(data) > len(known.get(int(seq), b"")):
            known[int(seq)] = data
    for side, segments in sides.items():
        data, position = b"", min(segments)
        for seq in sorted(segments):
            if seq > position:
                print(f"warning: gap in TCP stream {side[0]}; the rest is not checked")
                break
            data += segments[seq][position - seq :]
            position = max(position, seq + len(segments[seq]))
        yield side, data


def encrypted_messages(data):
    """Every message with a TRANSFORM_HEADER in one side of a connection."""
    while len(data) >= 4:
        length = int.from_bytes(data[1:4], "big")
        message, data = data[4 : 4 + length], data[4 + length :]
        if message[:4] == b"\xfdSMB" and len(message) == length:
            yield message


def verifies(key, message):
    tag, nonce, header, body = (
        message[4:20],
        message[20:36],
        message[20:52],
        message[52:],
    )
    for cipher, size in ((AESGCM, 12), (AESCCM, 11)):
        try:
            cipher(key).decrypt(nonce[:size], body + tag, header)
            return cipher.__name__[3:]
        except InvalidTag:
            continue
    return None


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    sessions = {}
    with open(sys.argv[2], encoding="ascii") as handle:
        for line in handle.read().split():
            session, _, s2c, c2s = line.split(",")
            sessions[session] = {"C2S": bytes.fromhex(c2s), "S2C": bytes.fromhex(s2c)}
    counts = collections.defaultdict(collections.Counter)
    other = 0
    for (_, from_server), data in streams(sys.argv[1]):
        for message in encrypted_messages(data):
            session = message[44:52].hex()
            keys = sessions.get(session)
            if not keys or not all(keys.values()):
                other += 1
                continue
            count = counts[session, from_server]
            count["messages"] += 1
            for name, key in (*keys.items(), ("random", os.urandom(len(keys["C2S"])))):
                mode = verifies(key, message)
                if mode:
                    count[name] += 1
                    count["mode", f"AES-{8 * len(key)}-{mode}"] += 1
    good = bool(counts)
    for (session, from_server), count in sorted(counts.items()):
        right, wrong = ("S2C", "C2S") if from_server else ("C2S", "S2C")
        total = count["messages"]
        good &= count[right] == total and not count[wrong] and not count["random"]
        modes = ",".join(key[1] for key in count if isinstance(key, tuple)) or "none"
        print(
            f"{session} {'server->client' if from_server else 'client->server'} {modes}: "
            f"{total} messages; tag verifies with C2S {count['C2S']}, "
            f"S2C {count['S2C']}, random {count['random']}"
        )
    if other:
        print(f"{other} encrypted messages of sessions without keys in the file")
    if not counts:
        return 2
    print("direction correct" if good else "DIRECTION NOT CONFIRMED")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
