# linux.smb3keys

> Draft. Only the **Validation** section is written so far; the rest follows after the code is complete.

Volatility 3 plugin that recovers SMB3 session keys of the Linux kernel SMB client (`cifs.ko`) from a memory image, so encrypted SMB3 traffic in a matching capture can be decrypted in Wireshark.

## Credentials are hidden unless you pass `--show-secrets`

For sessions authenticated with a password (NTLMSSP), `cifs.ko` keeps the mount password in cleartext in `cifs_ses.password` so it can re-authenticate after a reconnect. The plugin can read it, but by default the `Password` column only shows `hidden`:

```
vol ... linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz                  # Password: hidden
vol ... linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz --show-secrets   # Password: cleartext
```

Why a separate flag? Plugin output is routinely pasted into incident reports, tickets and chat. Session keys only unlock traffic that was already captured. A cleartext password is a **live credential**: it often still works on the file server and elsewhere (password reuse) after the incident. Revealing it should be a deliberate decision, not a side effect of running the plugin.

## Two ways to decrypt a capture in Wireshark

`linux.smb3keys` prints both the **derived keys** and the **session key** of every session. Wireshark accepts either. Use *Edit → Preferences → Protocols → SMB2 → Secret session keys for decryption*, or `tshark -o "uat:smb2_seskey_list:<SessionId>,<SessionKey>,<S2C>,<C2S>"`.

| Path | What you enter | When it works |
|---|---|---|
| **Derived keys** | `SessionId`, empty session key, `S2C key`, `C2S key` | Always, even if the capture starts **after** the login: no handshake needed. |
| **Session key** | `SessionId`, `Session key`, empty S2C/C2S | Only if the capture contains the **NEGOTIATE and SESSION_SETUP** exchange of that session. For SMB 3.1.1, Wireshark needs those packets to compute the pre-authentication hash and derive the keys itself. |

Both paths were tested on all three recorded sessions (AES-128-GCM and AES-256-GCM against Samba 4.19, AES-128-GCM against Windows 11 build 26100). Each path decrypted the same packets, and each session's keys decrypt only that session's TCP stream.

## `--dump`: key files for Wireshark and tshark

With `--dump` the plugin also writes two files to the Volatility output directory (`-o <dir>`):

| File | Content | Use |
|---|---|---|
| `smb2_seskey_list` | one line per session: `SessionId,SessionKey,S2C,C2S` (bare hex, no quotes) | copy into your Wireshark profile directory (Linux: `~/.config/wireshark/`), or import it in *Preferences → Protocols → SMB2 → Secret session keys* |
| `tshark_args.txt` | one `-o "uat:smb2_seskey_list:…"` per session | `eval tshark -r capture.pcap $(cat tshark_args.txt)` |

Each line carries both the session key and the derived keys, so the same file works for both decryption paths above. **Passwords are never written to these files**, even with `--show-secrets`.

```
vol -o out/ -f memory.lime linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz --dump
eval tshark -r smb3.pcap $(cat out/tshark_args.txt) -Y smb2
```

## Troubleshooting: what the messages mean

The plugin checks the `--cifs-isf` file before reading any session, and checks every session for plausible values. It refuses rather than print wrong keys.

| Message | Meaning | What to do |
|---|---|---|
| `ERROR: --cifs-isf is not a usable cifs.ko ISF: missing …` | The file is not an ISF of `cifs.ko` (for example the vmlinux ISF was passed). | Build the cifs ISF with `tools/make_cifs_isf.sh`. |
| `ERROR: The cifs ISF was built for kernel X, but this memory image runs kernel Y …` | The ISF comes from another kernel build. Struct offsets differ between builds, so the keys would be wrong. | Build the ISF for kernel `Y` (the message prints the exact command). |
| `WARNING: The cifs ISF does not record which kernel it was built for …` | The ISF was not made by the current `make_cifs_isf.sh`, so the plugin cannot compare kernel releases. It still runs, with plausibility checks only. | Rebuild with `tools/make_cifs_isf.sh` to get the release check. |
| `WARNING: Session at … has implausible values …` and `Note: implausible values …` | A session has an unknown dialect, an unknown cipher id, or SessionId 0. This usually means the ISF layout does not match the kernel. | Do not use those keys. Check the ISF. |
| `WARNING: cifs.ko is not loaded in this memory image …` | No kernel SMB client in this image. | Nothing to recover. Userland SMB clients (`smbclient`, `smbd`) are out of scope (see FKIE `linux.smbkeys`). |
| `WARNING: cifs.ko is loaded but has no SMB sessions …` | The module is loaded, but there was no active kernel SMB mount when memory was acquired. | Nothing to recover. Keys are freed when the last mount of a session is unmounted. |
| `WARNING: cifs.ko is loaded, but cifs_tcp_ses_list was not found …` | The module's symbol table in memory is missing or unreadable. | Check that the module's memory was acquired (smear, paged-out data). |
| `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` and `…kernel.symbol_table_name` | Volatility found no kernel ISF whose banner matches the image. This happens before the plugin runs. | Put the kernel ISF in `symbols/linux/` or pass its directory with `-s` (see *Tested kernels*). |
| `FileNotFoundError: Non-existent file … passed to URIRequirement` (traceback) | The `--cifs-isf` path does not exist. This message comes from the Volatility command line itself, before the plugin runs. | Fix the path. |

How the release check works: `tools/make_cifs_isf.sh` names its input `cifs-<kernel release>.ko`, and dwarf2json stores that file name in the ISF (`metadata.linux.types[].name`). The plugin compares that release with `init_uts_ns.name.release` (`uname -r`) of the memory image. The ISF stays a standard, schema-valid ISF.

## Tested kernels, and building the ISF for another kernel

`cifs.ko` is a module, so its structs are not in the kernel ISF. The plugin needs a second ISF for `cifs.ko`, built for the **exact** kernel build of the memory image. Offsets of the same fields move a lot between builds:

| Field | Ubuntu 24.04, 6.8.0-149-generic | Debian 12, 6.1.0-50-amd64 |
|---|---|---|
| `sizeof(TCP_Server_Info)` | 1312 | 1712 |
| `TCP_Server_Info.cipher_type` | 916 | 1432 |
| `sizeof(cifs_ses)` | 1256 | 1208 |
| `cifs_ses.Suid` | 160 | 144 |
| `cifs_ses.auth_key` | 336 | 312 |
| `cifs_ses.smb3encryptionkey` | 394 | 360 |

Tested so far:

| Distribution | Kernel | Kernel ISF | Result |
|---|---|---|---|
| Ubuntu 24.04.5 | 6.8.0-149-generic | Abyss-W4tcher/volatility3-symbols | public sample, 2 sessions (AES-128-GCM, AES-256-GCM) |
| Debian 12.15 | 6.1.0-50-amd64 | Abyss-W4tcher/volatility3-symbols | internal samples, 1 and 2 sessions (AES-128-GCM, AES-256-GCM) |

No plugin code had to change for Debian 6.1; only the cifs ISF differs. In both kernels every key matched `smbinfo keys` and an independent KDF computed from the capture.

The **kernel** ISF is found by Volatility itself, by banner: put it in Volatility's `symbols/linux/` directory, or pass its directory with `-s` (for example `vol -s lab/symbols …`; `-s` adds to the default symbol directories). If it is missing, Volatility stops before the plugin runs with `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` / `…symbol_table_name`. The **cifs** ISF is always passed explicitly with `--cifs-isf`.

Build the cifs ISF with `tools/make_cifs_isf.sh <kernel release> <dwarf2json> <out_dir> [<debug package or debug cifs.ko>]`:

```bash
# Ubuntu: the dbgsym package is downloaded from Launchpad
tools/make_cifs_isf.sh 6.8.0-149-generic ./dwarf2json isf/

# Debian: get the kernel debug package first (apt checks its signature), then pass it
apt-get download linux-image-6.1.0-50-amd64-dbg
tools/make_cifs_isf.sh 6.1.0-50-amd64 ./dwarf2json isf/ linux-image-6.1.0-50-amd64-dbg_6.1.176-1_amd64.deb

# Any other distribution: pass a cifs.ko that still has DWARF debug info
tools/make_cifs_isf.sh <release> ./dwarf2json isf/ /path/to/cifs.ko
```

The script reads `vermagic` from the module's `.modinfo` and refuses a module built for another kernel, so the release recorded in the ISF always comes from the module itself, not from what was typed. Only `cifs.ko` is unpacked from the package (a Debian `-dbg` package unpacks to about 5.6 GB). The same `cifs.ko` always gives a byte-identical ISF.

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

For sessions whose cipher is **AES-256**, it does **not**. The kernel's `generate_key()` (`fs/smb/client/smb2transport.c`; v6.8 and current mainline source, and observed on v6.1) picks the KDF length field `L` from the session's cipher for *every* derived key. For an AES-256 session it therefore derives the 16-byte signing key with `L = 256` and keeps the first 16 bytes. The server (Samba 4.19 in our lab) derives it with `L = 128`.

The client never verifies the SESSION_SETUP response signature (`smb2_verify_signature()` returns early for that command), and on a sealed mount every later message is encrypted rather than signed. So the mismatch has no visible effect on the mount.

Evidence from the public sample (`2026-12-13_samba-final-2sessions`), session `2744ee4b00000000` (AES-256-GCM):

| Key | How it was obtained | Value | Matches |
|---|---|---|---|
| `smb3signingkey` in memory | `linux.smb3keys` | `0fb4ee3af02e80d5d5a0a6c8c3f3667e` | SP800-108 KDF with **L = 256**, truncated to 16 bytes |
| spec signing key | SP800-108 KDF (session key from `smbinfo`, preauth hash from the pcap) with **L = 128** | `bf14e76dc4e9c10f2836a0ce469ae303` | AES-CMAC of frame 53 = `f1863c72…72cc` on the wire |

The same happens on Debian 12 (kernel 6.1.0-50-amd64, internal sample, session `822620ed00000000`, AES-256-GCM): the in-memory signing key `20f2a90d323d32bab8fb8652e7c56b6d` equals the KDF with L = 256 and does not verify frame 54; the L = 128 key `fc4a0c477075c2b2db337b40e0ed9ccc` does.

The encryption and decryption keys of the same session match the KDF, `smbinfo keys` and the wire: tshark decrypts the session's TCP stream with them. Wireshark decryption only needs those two keys.

The plugin flags this in the `Note` column for every AES-256 session. It does not compute the on-wire signing key. Decryption does not need it: use one of the two paths above.

## License

BSD-2-Clause-Patent; see [`LICENSE`](LICENSE). Copyright (c) 2026 Iqbal Ilmi (4Better).

This is the license that the Volatility Software License 1.0 (section *Contributing*) applies to code contributed to the Volatility Foundation.
