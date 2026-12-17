# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement

"""Verify an SMB 3.x signing key against a signed SMB2 PDU (AES-128-CMAC, dialect 3.0-3.1.1).

Usage: python3 verify_signing_key.py <smb2_pdu_hex> <signing_key_hex>
The PDU is the SMB2 message without the 4-byte NetBIOS length (e.g. tshark -e tcp.payload, minus 8 hex chars).
"""

import sys

from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.cmac import CMAC

pdu = bytearray(bytes.fromhex(sys.argv[1]))
key = bytes.fromhex(sys.argv[2])
assert pdu[:4] == b"\xfeSMB", "not an SMB2 header"
on_wire = bytes(pdu[48:64])  # Signature field: offset 48, 16 bytes
pdu[48:64] = b"\x00" * 16  # zeroed while computing
mac = CMAC(algorithms.AES(key))
mac.update(bytes(pdu))
calc = mac.finalize()
print("signature on wire :", on_wire.hex())
print("AES-CMAC with key :", calc.hex())
print("MATCH" if calc == on_wire else "NO MATCH")
