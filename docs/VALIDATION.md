# Validation

The evidence behind the summary in the [README](../README.md#what-was-tested). The client plugin `linux.smb3keys` comes first, then the [server plugins](#the-in-kernel-server-ksmbd).

In the commands on this page, `sample/` is the client-only sample (see [`DEMO.md`](DEMO.md#running-it)), and `out/` holds the key files that `--dump` wrote for it.

## What was checked

Every session recorded for the client plugin was checked against its output:

| Check | How |
|---|---|
| Ground truth (`smbinfo`) | `smbinfo keys` on the live client, just before acquisition: session key, C2S key and S2C key. Run on a file, except for the Windows 11 sample, where it was run on the mount point; that does not affect AES-128 keys (see below) |
| Independent derivation (KDF) | SP800-108 KDF (HMAC-SHA256) of the session key (`tools/kdf_check.py`, see below). SMB 3.1.1: with the pre-authentication hash, computed from the capture (NEGOTIATE and SESSION_SETUP messages). SMB 3.0 and 3.0.2: with the fixed labels of MS-SMB2 3.2.5.3.1 (`SMB2AESCCM` with `ServerIn ` / `ServerOut`, `SMB2AESCMAC` with `SmbSign`) |
| The keys decrypt | tshark decrypts each session's TCP stream with only that session's keys. This does not show which key is C2S: tshark 4.6.10 also decrypts when the two are swapped |
| Direction of the keys | The AES-GCM or AES-CCM tag of every encrypted message, checked with each key (`tools/check_key_direction.py`, see [below](#direction-of-the-keys)) |
| Server signature | AES-CMAC of the final SESSION_SETUP response, the one signed message of a sealed session (`tools/verify_signing_key.py`) |

| Sample | Availability | Session | `smbinfo` | KDF | Frames decrypted | Server signature |
|---|---|---|---|---|---|---|
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | publicly reproducible | AES-128-GCM | PASS | PASS | PASS, 51 of 51 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | publicly reproducible | AES-256-GCM | PASS | PASS | PASS, 51 of 51 | **MISMATCH** ([why](#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree)) |
| Ubuntu 6.8.0-149-generic, Windows 11 build 26100 | internally verified | AES-128-GCM | PASS | PASS | PASS, 78 of 78 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (one session) | internally verified | AES-128-GCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (two sessions) | internally verified | AES-128-GCM | PASS | PASS | PASS, 51 of 51 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (two sessions) | internally verified | AES-256-GCM | PASS | PASS | PASS, 51 of 51 | **MISMATCH** ([why](#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree)) |
| Ubuntu 5.15.0-204-generic (22.04), Samba 4.19.5 | internally verified | AES-128-GCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Ubuntu 5.15.0-204-generic (22.04), Samba 4.19.5 | internally verified | AES-256-GCM | PASS | PASS | PASS, 57 of 57 | **MISMATCH** ([why](#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree)) |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.0, AES-128-CCM | PASS | PASS | PASS, 62 of 62 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.0.2, AES-128-CCM | PASS | PASS | PASS, 62 of 62 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.1.1, AES-128-CCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 AD DC | internally verified | Kerberos, AES-128-GCM | PASS | PASS | PASS, 60 of 60 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 AD DC | internally verified | Kerberos, AES-256-GCM | PASS | PASS | PASS, 60 of 60 | **MISMATCH** ([why](#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree)) |

- **MISMATCH is not a pass.** In the four AES-256 sessions the signing key was read correctly from memory and equals the KDF with `L = 256`, but the Samba server signs with `L = 128`, so the key does not verify the server's signature (see [below](#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree)). The other nine sessions pass.
- **N/A:** `smbinfo` does not print the signing key, so that column covers the session key and the two encryption keys only.
- **Publicly reproducible** means that the sample can be downloaded and the checks repeated. **Internally verified** means that the sample is not published.

The private and internal samples are not published: the private one contains data of the host machine, and the internal ones were only made for testing (other kernels, dialects and ciphers, Kerberos).

## Direction of the keys

If a key does not fit, Wireshark also tries the key of the other direction, so successful decryption does not prove that C2S and S2C are not swapped. `smbinfo keys` and the KDF labels name the direction; `tools/check_key_direction.py` shows it on the wire. It checks the authentication tag of every encrypted message in the capture with the C2S key, the S2C key and a random key. On the client-only sample, with the key file from `--dump`:

```
$ python3 smb3keys/tools/check_key_direction.py sample/smb3.pcap out/smb2_seskey_list
2744ee4b00000000 client->server AES-256-GCM: 25 messages; tag verifies with C2S 25, S2C 0, random 0
2744ee4b00000000 server->client AES-256-GCM: 26 messages; tag verifies with C2S 0, S2C 26, random 0
8e3747fa00000000 client->server AES-128-GCM: 25 messages; tag verifies with C2S 25, S2C 0, random 0
8e3747fa00000000 server->client AES-128-GCM: 26 messages; tag verifies with C2S 0, S2C 26, random 0
direction correct
```

The result is the same for all thirteen sessions, including the three with AES-128-CCM: every message verifies with the key of its own direction and with no other.

## Repeating the KDF and signing check

`tools/kdf_check.py` re-derives the keys of one session from its session key and the capture, and compares them with the keys you give it. Dialect and cipher come from the capture, not from the plugin. It needs `tshark`, and the Python package `cryptography` for the signature check. On the client-only sample, with the values of the AES-256-GCM session from `sample/expected_output.txt` (run from the directory that holds `smb3keys/` and `sample/`):

```bash
python3 smb3keys/tools/kdf_check.py sample/smb3.pcap --session-id 2744ee4b00000000 \
  --session-key d8cdd632920043c7d25c031edd471a73 \
  --c2s 68bcb8dc7caea1dcbf9065f3e40eef8ec6ca0acd5f9f00d6981f08ff393a5ab8 \
  --s2c 7893dcd7056f2144d8e2015d0509534f5253b46da4cedb2268f9f49b24c960c8 \
  --signing 0fb4ee3af02e80d5d5a0a6c8c3f3667e
```

```
session 2744ee4b00000000: TCP stream 1, dialect 0x0311, cipher AES-256-GCM (from the capture)
pre-authentication hash: a7793278185a33270dfdc520045a1e2acfdf1af8c6086860692a5a7ce3f7b18703432978f0902b5f5addc6c6e1185ddeecc46d99697c635ff886a5f8524b97ca
  C2S key      68bcb8dc7caea1dcbf9065f3e40eef8ec6ca0acd5f9f00d6981f08ff393a5ab8  == given
  S2C key      7893dcd7056f2144d8e2015d0509534f5253b46da4cedb2268f9f49b24c960c8  == given
  Signing key  0fb4ee3af02e80d5d5a0a6c8c3f3667e  == given
  (L=256, pre-authentication hash)
signature of the final SESSION_SETUP response, frame 53, with the derived signing key: NOT verified
signature of the final SESSION_SETUP response, frame 53, with the L=128 signing key bf14e76dc4e9c10f2836a0ce469ae303: verified
RESULT: every given key matches
```

All three keys of the plugin equal the KDF (exit status 0). The last two lines are the AES-256 signing-key finding described below. For the AES-128-GCM session (`8e3747fa00000000`) the derived signing key verifies frame 11. A differing key prints `!= given` and `RESULT: MISMATCH`, with exit status 1. The formulas, with their MS-SMB2 sections, are in `python3 smb3keys/tools/kdf_check.py --help`.

## Ground truth on the live client: run `smbinfo keys` on a FILE, not a directory

`smbinfo keys` (cifs-utils) first tries the ioctl `CIFS_DUMP_FULL_KEY`, which returns keys of any length, and silently falls back to the old `CIFS_DUMP_KEY`, whose key fields are fixed at 16 bytes.

On Linux 6.8, `CIFS_DUMP_FULL_KEY` only works on an open **file**. On a directory (for example the mount point), `cifs_ioctl()` leaves at `if (pSMBFile == NULL) break;` and returns `ENOTTY` (`fs/smb/client/ioctl.c`). `smbinfo` then falls back to the old ioctl. The result:

- the output labels change from `ServerIn Key` / `ServerOut key` to `Encryption key` / `Decryption key`;
- for **AES-256** sessions the keys are **truncated to their first 16 bytes**, with no error.

So always run, for example, `smbinfo keys /mnt/share/somefile`, and check the key length: 16 bytes for AES-128-CCM/GCM, **32 bytes for AES-256-CCM/GCM**. If you see `Encryption key:` instead of `ServerIn Key:`, you got the truncated legacy output.

## Signing key of AES-256 sessions: the kernel and Samba disagree

`linux.smb3keys` reports the `smb3signingkey` field exactly as stored in `cifs_ses`.

For sessions whose cipher is **AES-128**, that key reproduces the AES-CMAC signature of the final SESSION_SETUP response on the wire.

For sessions whose cipher is **AES-256**, it does **not**. The kernel's `generate_key()` (`fs/smb/client/smb2transport.c`, `fs/cifs/smb2transport.c` before 6.4; v6.8 and current mainline source, and observed on v6.1 and v5.15) picks the KDF length field `L` from the session's cipher for *every* derived key. For an AES-256 session it therefore derives the 16-byte signing key with `L = 256` and keeps the first 16 bytes. The server (Samba 4.19.5 in our lab) derives it with `L = 128`.

Which side follows the specification is not clear-cut. MS-SMB2 section 3.1.4.2 (Generating Cryptographic Keys) sets `L` from `Connection.CipherId` alone: *"If Connection.CipherId is AES-256-CCM or AES-256-GCM, 'L' value is initialized to 256."* It makes no exception for the signing key, although `Session.SigningKey` is a 128-bit key. So the kernel follows the literal text, and Samba uses `L = 128`. The current mainline source (v7.4-rc7, December 2026) still behaves like v6.8. A Windows server with an AES-256 cipher was not tested, so which variant Windows uses is open.

The client never verifies the SESSION_SETUP response signature (`smb2_verify_signature()` returns early for that command), and on a sealed mount every later message is encrypted rather than signed. So the mismatch has no visible effect on the mount.

Evidence from the client-only sample (`2026-12-13_samba-final-2sessions`), session `2744ee4b00000000` (AES-256-GCM):

| Key | How it was obtained | Value | Matches |
|---|---|---|---|
| `smb3signingkey` in memory | `linux.smb3keys` | `0fb4ee3af02e80d5d5a0a6c8c3f3667e` | SP800-108 KDF with **L = 256**, truncated to 16 bytes |
| key that verifies Samba's signature | SP800-108 KDF (session key from `smbinfo`, preauth hash from the pcap) with **L = 128** | `bf14e76dc4e9c10f2836a0ce469ae303` | AES-CMAC of frame 53 = `f1863c72…72cc` on the wire |

The same happens on Debian 12 (kernel 6.1.0-50-amd64, internal sample, session `822620ed00000000`, AES-256-GCM): the in-memory signing key `20f2a90d323d32bab8fb8652e7c56b6d` equals the KDF with L = 256 and does not verify frame 54; the L = 128 key `fc4a0c477075c2b2db337b40e0ed9ccc` does.

Ubuntu 22.04 with kernel 5.15.0-204-generic (internal sample, session `7cb14f5e00000000`, AES-256-GCM) shows the same: the in-memory signing key `686bd6e595e3f306773a1c30fa5b9b6a` equals the KDF with L = 256 and does not verify frame 52; the L = 128 key `aac9861b6ccc7930157324d42f0accbc` does. So does a Kerberos session with AES-256-GCM (internal sample, session `c33e81c200000000`): the in-memory signing key `1c764d2b64cd8903d26fd13089110802` is the KDF with L = 256 of the first 16 bytes of the session key and does not verify frame 67; the L = 128 key `987f5c357d0ed0c604ef1a815514bc51` does.

The encryption and decryption keys of the same session match the KDF, `smbinfo keys` and the wire: tshark decrypts the session's TCP stream with them, and every message verifies with the key of its direction. Wireshark decryption only needs those two keys.

The plugin flags this in the `Note` column for every AES-256 session. It does not compute the on-wire signing key. Decryption does not need it: use one of the two paths in [Decrypting a capture](../README.md#decrypting-a-capture).

## The in-kernel server ksmbd

`linux.ksmbd_sessions` and `linux.ksmbd_files` were checked on the two-machine sample of 24 December 2026: ksmbd on Ubuntu 6.8.0-149-generic (ksmbd-tools 3.5.3), a Debian 12 client (6.1.0-50-amd64) on another machine, NTLMSSP, and an image of both. The results on Volatility 2.29.0 (develop) and 2.28.2 are the same.

| Session | Keys equal `smbinfo` on the client | Keys equal `linux.smb3keys` on the client's image | KDF | Messages that verify with the key of their direction only | Server's signing key verifies its signature |
|---|---|---|---|---|---|
| SMB 3.1.1, AES-128-GCM | PASS | PASS | PASS | 44 of 44 | PASS |
| SMB 3.1.1, AES-256-GCM | PASS | PASS | PASS | 44 of 44 | PASS (`L = 128`) |
| SMB 3.0, AES-128-CCM | PASS | PASS | PASS | 48 of 48 | PASS |
| SMB 3.1.1, AES-128-GCM, over IPv6 | PASS | PASS | PASS | 44 of 44 | PASS |

The open files that `linux.ksmbd_files` lists are the four in `/proc/fs/cifs/open_files` on the client (`ground_truth.txt` in the two-machine sample). The four files that had been closed are not listed. `linux.lsof` lists none of the eight: ksmbd opens files with `dentry_open()` and does not put them in a process's file descriptor table.

To check the direction of the keys and one session's key derivation on the two-machine sample, after the Quick start:

```bash
python3 smb3keys/tools/check_key_direction.py two-machines/smb3.pcap out/smb2_seskey_list
python3 smb3keys/tools/kdf_check.py two-machines/smb3.pcap --session-id 0200000000000000 --session-key <Session key> --c2s <C2S key> --s2c <S2C key> --signing <Signing key>
```

For the AES-256 session, `kdf_check.py` prints `MISMATCH` for the server's signing key, because it derives that key with `L = 256`; it then shows that the `L = 128` key verifies the signature.

**Other real images**, not published:

- An earlier recording of the same two machines, with three sessions and no IPv6, gave the same results.
- Two images with client and server on one machine: one with a session and an open file, and one with a session but no open file.
- One image of a Debian 12 server (6.1.0-50-amd64), taken after the server had stopped responding. The plugins find one session and one file, on both Volatility versions. There is nothing to compare its keys with. It is the only real image with the linked-list form of `conn_list`; its ksmbd ISF is not in this repository.

**Simulated structures.** `tests/test_ksmbd.py` writes more ksmbd structures into the one-machine image, as copies of the real ones: three connections in one hash chain, a multichannel session with two connections, and durable handles. It also overwrites or removes fields, pages and pointers. This shows how the plugins walk such structures, not that a kernel lays them out exactly this way. All 60 checks pass on both Volatility versions.

The columns with "keys" cover the session, C2S and S2C keys. In the AES-256-GCM session the signing keys of the two sides differ. ksmbd uses `L = 256` for the encryption keys only (`generate_key()` in `fs/smb/server/auth.c`, v6.8), so its signing key is the `L = 128` one and verifies the signature of frame 56. The client's key (`L = 256`) does not. ksmbd therefore agrees with Samba, and the two SMB implementations of the same kernel disagree with each other.

## Regression test and damaged images

`tests/run_regression.sh` checks on the client-only sample that the output equals `expected_output.txt`, that the ISF of another kernel release is refused without printing a key, and that the `--dump` files never contain the password. All three checks pass on 2.29.0 (develop) and 2.28.2:

```bash
smb3keys/tests/run_regression.sh sample vol symbols     # exit status 0 if all three pass
```

`tests/test_unreadable.py` makes single fields, whole pages and list pointers of the client-only sample unreadable or wrong, also at random. It checks that no session is lost without a warning, that no false session appears as a real one, that broken or circular lists end, and that no incomplete key is shown or written. All 60 checks pass on both versions:

```bash
PYTHONPATH=<volatility3 dir> python3 smb3keys/tests/test_unreadable.py sample symbols
```

## Verification rounds

Iqbal Ilmi ran every round in this table. Rounds 1 to 13 cover `linux.smb3keys`, round 14 all three plugins. The tests with damaged images and simulated structures (`tests/test_unreadable.py`, `tests/test_ksmbd.py`) are not part of these rounds; the AI assistant ran them. The AI assistant also prepared the commands and the expected results of the rounds, and helped to compare the output of round 14. "develop" is a Volatility 3 develop checkout (framework 2.29.0). Rounds 1 to 5 used plugin versions before 0.8.0.

| Round | What was checked | Date (2026) | Result |
|---|---|---|---|
| 1 | Client-only sample: keys of the AES-128-GCM and the AES-256-GCM session (develop) | 13 Dec | Passed: two rows, equal to the ground truth |
| 2 | Same sample: server, user, authentication, status, shares, session key and note columns (develop) | 13 Dec | Passed: all columns as expected, session keys equal to `smbinfo` |
| 3 | `--dump` together with `--show-secrets`, then decryption with tshark | 13 Dec | Passed: two sessions in the key file, no password in either file, the file reads and writes decrypted |
| 4 | A cifs ISF of another kernel release (develop) | 13 Dec | Passed: refused with an error, no rows |
| 5, first attempt | Debian 12 sample, two sessions | 14 Dec | **Failed:** `Unsatisfied requirement` for the kernel layer and symbols. The Volatility installation did not have the Debian kernel ISF; the plugin had not started. The README now says where that file goes |
| 5, second attempt | The same, with the kernel ISF copied into the installation (develop) | 14 Dec | Passed: two rows, equal to the ground truth |
| 6 | Quick start of the README at that time (client-only sample) in a new directory (develop, tshark 4.6.10) | 22 Dec | Passed: output equal to `expected_output.txt`, four files exported. The repository was cloned from a local folder, and the client-only sample was a link to the local copy |
| 7 | Client-only sample with Volatility 3 release 2.28.2 | 22 Dec | Passed: output equal to `expected_output.txt`, except for the version line |
| 8 | `tools/check_module_isf.py` on the Ubuntu 6.8 cifs ISF and kernel ISF | 22 Dec | Passed: 1016 shared types and 7020 field offsets, no differences |
| 9 | SMB 3.0, 3.0.2 and 3.1.1 sample with AES-128-CCM (develop) | 22 Dec | Passed: three sessions, 9 of 9 keys equal to `smbinfo` |
| 10 | Kerberos sample with `--dump` (develop, tshark 4.6.10) | 22 Dec | Passed: two sessions, 6 of 6 keys equal to `smbinfo`, 120 frames decrypted |
| 11 | `tools/make_cifs_isf.sh` for a kernel release with two Ubuntu builds | 22 Dec | Passed: both builds listed, exit status 2, nothing downloaded |
| 12 | Ubuntu 22.04 sample, kernel 5.15 (develop) | 22 Dec | Passed: two sessions, 6 of 6 keys equal to `smbinfo` |
| 13 | `tools/kdf_check.py` on the AES-256 session of the client-only sample | 22 Dec | Passed: every key matches, exit status 0. With one digit of the C2S key changed: `MISMATCH`, exit status 1 |
| 6, repeated | The quick start of that day again (client-only sample), after the README was rewritten (develop), and `tests/run_regression.sh` | 22 Dec | Passed: same results, with the repository cloned from GitHub; all three regression checks pass. The client-only sample was again a link to the local copy |
| 14 | All three plugins on the two-machine sample (develop), and decryption with tshark | 25 Dec | Passed: `SHA256SUMS` 8 of 8; `linux.ksmbd_files` lists the four open files and none of the closed ones; `linux.ksmbd_sessions --dump` and `linux.smb3keys` show four sessions with the same session, C2S and S2C keys, and only the signing key of the AES-256 session differs; 180 frames are `Encrypted SMB3` without the keys, 0 with them. The sample came from the local copy of the archive and the plugins from the local repository. Not covered: the download from Google Drive, a clone from GitHub, and release 2.28.2 |
| 14, repeated | `linux.ksmbd_files` 0.1.2 on the two-machine sample (develop), and the samples on Google Drive | 25 Dec | Passed: output equal to `expected/ksmbd_files.txt`. Both samples are visible without a login; the archive of the two-machine sample was downloaded in a private browser window, and its SHA256 matches. Not covered: a clone from GitHub |

The assistant had already run the commands of rounds 12 and 13 earlier on 22 December, with the same results.
