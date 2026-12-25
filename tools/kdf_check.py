# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement

"""Re-derive the SMB 3.x keys of one session from its session key and a capture, independently of the plugin.

What it does, for the session given with --session-id:
  1. Reads the capture with tshark and finds the TCP stream in which that session was set up.
     Dialect and cipher come from the NEGOTIATE response in the capture, not from the plugin.
  2. SMB 3.1.1: computes the pre-authentication hash, a SHA-512 chain that starts with 64 zero
     bytes and takes in the NEGOTIATE request and response, then every SESSION_SETUP request and
     every SESSION_SETUP response except the final successful one
     (MS-SMB2 3.2.5.2 and 3.2.5.3.1, Connection/Session.PreauthIntegrityHashValue).
  3. Derives the keys with the KDF of MS-SMB2 3.1.4.2 (SP800-108 counter mode, HMAC-SHA256),
     using the inputs that MS-SMB2 3.2.5.3.1 names:
       SMB 3.1.1  C2S key   = KDF(Ki, "SMBC2SCipherKey\\0", preauth hash, L)
                  S2C key   = KDF(Ki, "SMBS2CCipherKey\\0", preauth hash, L)
                  signing   = KDF(SessionKey, "SMBSigningKey\\0", preauth hash, L), first 16 bytes
                  Ki is the FullSessionKey for AES-256 ciphers, the 16-byte SessionKey otherwise;
                  L is 256 for AES-256 ciphers, 128 otherwise (3.1.4.2 sets L from the cipher alone)
       SMB 3.0,   C2S key   = KDF(SessionKey, "SMB2AESCCM\\0",  "ServerIn \\0", 128)
       3.0.2      S2C key   = KDF(SessionKey, "SMB2AESCCM\\0",  "ServerOut\\0", 128)
                  signing   = KDF(SessionKey, "SMB2AESCMAC\\0", "SmbSign\\0",   128)
     SessionKey is the first 16 bytes of the given session key.
  4. Compares the derived keys with the keys given by --c2s, --s2c and --signing (for example
     the plugin's output), and checks the AES-CMAC signature of the final SESSION_SETUP response
     with the derived signing key and, for AES-256 sessions, also with the L = 128 variant
     (docs/VALIDATION.md, "Signing key of AES-256 sessions"). The CMAC check needs the Python package
     "cryptography"; without it, that step is skipped.

Exit status: 0 if every key given with --c2s/--s2c/--signing equals the derived one, 1 if one
differs, 2 if the capture does not contain what is needed (or tshark failed).

Example: docs/VALIDATION.md, section "Repeating the KDF and signing check", runs it on the client-only
sample with the keys from that sample's expected_output.txt, and shows the expected output.
"""

import argparse
import hashlib
import hmac
import subprocess
import sys

CIPHERS = {1: "AES-128-CCM", 2: "AES-128-GCM", 3: "AES-256-CCM", 4: "AES-256-GCM"}
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
FIELDS = [
    "tcp.stream",
    "frame.number",
    "smb2.cmd",
    "smb2.flags.response",
    "smb2.nt_status",
    "smb2.sesid",
    "smb2.dialect",
    "smb2.negotiate_context.cipher_id",
    "tcp.payload",
    "tcp.reassembled.data",
]


def kdf(key: bytes, label: bytes, context: bytes, bits: int) -> bytes:
    """SP800-108 KDF in counter mode with HMAC-SHA256, one iteration (MS-SMB2 3.1.4.2)."""
    data = (1).to_bytes(4, "big") + label + b"\x00" + context + bits.to_bytes(4, "big")
    return hmac.new(key, data, hashlib.sha256).digest()[: bits // 8]


def cmac_verifies(pdu: bytes, key: bytes):
    """True/False: does AES-CMAC with key reproduce the PDU's signature? None without 'cryptography'."""
    try:
        from cryptography.hazmat.primitives.ciphers import algorithms
        from cryptography.hazmat.primitives.cmac import CMAC
    except ImportError:
        return None
    signed = bytearray(pdu)
    on_wire = bytes(signed[48:64])  # SMB2 header Signature field
    signed[48:64] = bytes(16)
    mac = CMAC(algorithms.AES(key))
    mac.update(bytes(signed))
    return mac.finalize() == on_wire


def hex_arg(text: str) -> bytes:
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a hex string: {text!r}")


def read_messages(pcap: str):
    """NEGOTIATE and SESSION_SETUP messages per TCP stream, in capture order."""
    cmd = [
        "tshark",
        "-r",
        pcap,
        "-Y",
        "smb2.cmd == 0 || smb2.cmd == 1",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
    ]
    for field in FIELDS:
        cmd += ["-e", field]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"error: tshark failed: {result.stderr.strip()}")
    streams = {}
    for line in result.stdout.splitlines():
        (
            stream,
            frame,
            command,
            response,
            status,
            sesid,
            dialect,
            cipher,
            payload,
            reassembled,
        ) = line.split("\t")
        # a PDU larger than one TCP segment (for example a Kerberos AP-REQ) is in tcp.reassembled.data
        raw = bytes.fromhex(reassembled or payload)
        length = int.from_bytes(raw[1:4], "big")  # NetBIOS session service header
        pdu = raw[4 : 4 + length]
        if len(pdu) != length or pdu[:4] != b"\xfeSMB":
            sys.exit(
                f"error: frame {frame}: no complete SMB2 message (one message per frame expected)"
            )
        streams.setdefault(int(stream), []).append(
            {
                "frame": int(frame),
                "cmd": int(command),
                "response": response == "True",
                "status": int(status, 16) if status else 0,  # empty on requests
                "sesid": int(sesid, 16) if sesid else 0,
                "dialect": int(dialect, 16) if dialect else None,
                "cipher": int(cipher, 0) if cipher else None,
                "pdu": pdu,
            }
        )
    return streams


def find_session(streams, session_id: int):
    """(stream, dialect, cipher id, preauth hash, final SESSION_SETUP response) of one session."""
    for stream, msgs in sorted(streams.items()):
        connection_hash = bytes(64)
        dialect = cipher = None
        for m in msgs:
            if m["cmd"] == 0:
                connection_hash = hashlib.sha512(connection_hash + m["pdu"]).digest()
                if m["response"]:
                    dialect = m["dialect"]
                    cipher = m["cipher"]
        # SESSION_SETUP exchanges of this stream, one after the other; each ends with a successful response
        session_hash = connection_hash
        for m in msgs:
            if m["cmd"] != 1:
                continue
            if m["response"] and m["status"] == 0:
                if m["sesid"] == session_id:
                    return stream, dialect, cipher, session_hash, m
                session_hash = connection_hash  # the next session starts again from the connection hash
            elif not m["response"] or m["status"] == STATUS_MORE_PROCESSING_REQUIRED:
                session_hash = hashlib.sha512(session_hash + m["pdu"]).digest()
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        epilog=__doc__.split("\n\n", 1)[1],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "pcap",
        help="capture that contains the NEGOTIATE and SESSION_SETUP of the session",
    )
    parser.add_argument(
        "--session-id",
        required=True,
        type=hex_arg,
        help="SessionId as the 8 on-wire bytes, the plugin's SessionId(LE) column",
    )
    parser.add_argument(
        "--session-key",
        required=True,
        type=hex_arg,
        help="session key: 16 bytes, or the 32-byte FullSessionKey of a Kerberos session",
    )
    parser.add_argument(
        "--c2s", type=hex_arg, help="client-to-server key to compare with"
    )
    parser.add_argument(
        "--s2c", type=hex_arg, help="server-to-client key to compare with"
    )
    parser.add_argument("--signing", type=hex_arg, help="signing key to compare with")
    args = parser.parse_args()

    if len(args.session_id) != 8:
        parser.error("--session-id must be 8 bytes (16 hex digits)")
    if len(args.session_key) < 16:
        parser.error("--session-key must be at least 16 bytes")
    session_id = int.from_bytes(args.session_id, "little")

    found = find_session(read_messages(args.pcap), session_id)
    if found is None:
        print(
            f"error: no successful SESSION_SETUP for session {args.session_id.hex()} in {args.pcap}",
            file=sys.stderr,
        )
        return 2
    stream, dialect, cipher_id, preauth, final = found
    if dialect is None:
        print(f"error: TCP stream {stream} has no NEGOTIATE response", file=sys.stderr)
        return 2

    session_key = args.session_key[:16]
    if dialect == 0x0311:
        if cipher_id not in CIPHERS:
            print(
                f"error: no known cipher in the NEGOTIATE response of TCP stream {stream}",
                file=sys.stderr,
            )
            return 2
        bits = 256 if cipher_id in (3, 4) else 128
        ki = args.session_key if bits == 256 else session_key
        derived = {
            "C2S key": kdf(ki, b"SMBC2SCipherKey\x00", preauth, bits),
            "S2C key": kdf(ki, b"SMBS2CCipherKey\x00", preauth, bits),
            "Signing key": kdf(session_key, b"SMBSigningKey\x00", preauth, bits)[:16],
        }
        signing_l128 = kdf(session_key, b"SMBSigningKey\x00", preauth, 128)
        how = f"L={bits}, pre-authentication hash"
    elif dialect in (0x0300, 0x0302):
        cipher_id, bits = 1, 128  # SMB 3.0 and 3.0.2 only have AES-128-CCM
        derived = {
            "C2S key": kdf(session_key, b"SMB2AESCCM\x00", b"ServerIn \x00", 128),
            "S2C key": kdf(session_key, b"SMB2AESCCM\x00", b"ServerOut\x00", 128),
            "Signing key": kdf(session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00", 128),
        }
        signing_l128 = derived["Signing key"]
        how = "L=128, fixed labels"
    else:
        print(
            f"error: dialect 0x{dialect:04x} has no SMB 3.x encryption keys",
            file=sys.stderr,
        )
        return 2

    print(
        f"session {args.session_id.hex()}: TCP stream {stream}, dialect 0x{dialect:04x}, "
        f"cipher {CIPHERS[cipher_id]} (from the capture)"
    )
    if dialect == 0x0311:
        print(f"pre-authentication hash: {preauth.hex()}")
    ok = True
    for name, value, given in (
        ("C2S key", derived["C2S key"], args.c2s),
        ("S2C key", derived["S2C key"], args.s2c),
        ("Signing key", derived["Signing key"], args.signing),
    ):
        verdict = (
            "(not compared)"
            if given is None
            else ("== given" if value == given else "!= given")
        )
        ok &= given is None or value == given
        print(f"  {name:12} {value.hex()}  {verdict}")
    print(f"  ({how})")

    frame = final["frame"]
    checks = [("derived signing key", derived["Signing key"])]
    if bits == 256:
        checks.append(("L=128 signing key " + signing_l128.hex(), signing_l128))
    for label, key in checks:
        verified = cmac_verifies(final["pdu"], key)
        result = (
            "skipped (install 'cryptography')"
            if verified is None
            else ("verified" if verified else "NOT verified")
        )
        print(
            f"signature of the final SESSION_SETUP response, frame {frame}, with the {label}: {result}"
        )

    print("RESULT: every given key matches" if ok else "RESULT: MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
