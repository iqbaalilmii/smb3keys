# linux.smb3keys

> Draft. Only the **Validation** section is written so far; the rest follows after the code is complete.

Volatility 3 plugin that recovers SMB3 session keys of the Linux kernel SMB client (`cifs.ko`) from a memory image, so encrypted SMB3 traffic in a matching capture can be decrypted in Wireshark.

## Validation

### Ground truth on the live client: run `smbinfo keys` on a FILE, not a directory
`smbinfo keys` (cifs-utils) first tries the ioctl `CIFS_DUMP_FULL_KEY`, which returns keys of any length, and silently falls back to the old `CIFS_DUMP_KEY`, whose key fields are fixed at 16 bytes.

On Linux 6.8, `CIFS_DUMP_FULL_KEY` only works on an open **file**. On a directory (for example the mount point), `cifs_ioctl()` leaves at `if (pSMBFile == NULL) break;` and returns `ENOTTY` (`fs/smb/client/ioctl.c`). `smbinfo` then falls back to the old ioctl. The result:

- the output labels change from `ServerIn Key` / `ServerOut key` to `Encryption key` / `Decryption key`;
- for **AES-256** sessions the keys are **truncated to their first 16 bytes**, with no error.

So always run, for example, `smbinfo keys /mnt/share/somefile`, and check the key length: 16 bytes for AES-128-CCM/GCM, **32 bytes for AES-256-CCM/GCM**. If you see `Encryption key:` instead of `ServerIn Key:`, you got the truncated legacy output.

### Signing key of AES-256 sessions: what is in memory is not what is on the wire
`linux.smb3keys` reports the `smb3signingkey` field exactly as stored in `cifs_ses`.

For sessions whose cipher is **AES-128**, that key reproduces the AES-CMAC signature of the final SESSION_SETUP response on the wire.

For sessions whose cipher is **AES-256**, it does **not**. The kernel's `generate_key()` (`fs/smb/client/smb2transport.c`, v6.8 and current mainline) picks the KDF length field `L` from the session's cipher for *every* derived key. For an AES-256 session it therefore derives the 16-byte signing key with `L = 256` and keeps the first 16 bytes. The server (Samba 4.19 in our lab) derives it with `L = 128`.

The client never verifies the SESSION_SETUP response signature (`smb2_verify_signature()` returns early for that command), and on a sealed mount every later message is encrypted rather than signed. So the mismatch has no visible effect on the mount.

Evidence from the public sample (`2026-12-13_samba-final-2sessions`), session `2744ee4b00000000` (AES-256-GCM):

| Key | How it was obtained | Value | Matches |
|---|---|---|---|
| `smb3signingkey` in memory | `linux.smb3keys` | `0fb4ee3af02e80d5d5a0a6c8c3f3667e` | SP800-108 KDF with **L = 256**, truncated to 16 bytes |
| spec signing key | SP800-108 KDF (session key from `smbinfo`, preauth hash from the pcap) with **L = 128** | `bf14e76dc4e9c10f2836a0ce469ae303` | AES-CMAC of frame 53 = `f1863c72…72cc` on the wire |

The encryption and decryption keys of the same session match the KDF, `smbinfo keys` and the wire: tshark decrypts the session's TCP stream with them. Wireshark decryption only needs those two keys.

> TODO: decide whether the plugin should also derive the on-the-wire signing key itself (the session key and the preauth hash are both in `cifs_ses`) or only flag AES-256 signing keys.
