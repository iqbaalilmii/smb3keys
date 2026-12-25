# smb3keys: both ends of SMB3 in the Linux kernel, from a memory image

*Submission to the 2026 Volatility Plugin Contest. Author: Iqbal Ilmi (4Better), Indonesia.*

## Summary

Linux has an SMB3 client (`cifs.ko`) and an SMB3 server (`ksmbd.ko`) in the kernel. This entry reads both from a memory image, with three Volatility 3 plugins:

- `linux.ksmbd_files` lists the server's file objects in memory, one per row, with client address, user, share and path; `Status` and `Note` say whether that file was open;
- `linux.ksmbd_sessions` lists the server's SMB sessions with their keys;
- `linux.smb3keys` lists the client's SMB sessions with their keys.

With the keys from either end, Wireshark decrypts a matching capture. I found no public tool that read either of them from a memory image before. The closest work, by Fraunhofer FKIE (IMF 2026), covers userland Samba and Windows LSASS and states that `cifs.ko` is out of its scope.

The two-machine sample holds images of both machines, taken while four sessions were open, and the capture between them. The session and encryption keys are the same in both images and on the live client, and they decrypt all 180 encrypted frames. `linux.smb3keys` was also checked with 13 sessions against Samba and Windows 11, on three kernels. Section 4 says what was tested on real images, what only with simulated structures, and what not at all.

## 1. Motivation

A Linux file server shares files over SMB3 with encryption, and an account that uses it is suspected. The responders have a memory image of the server and a packet capture. Two questions matter: which files does each client have open, and what went over the network?

The capture shows the connections, the login and the amount of data. Every SMB message after the login is an `Encrypted SMB3` blob.

The image holds the answers, but the usual plugins do not show them if the server is ksmbd. It opens files inside the kernel, so they are in no process's file descriptor table, and `linux.lsof` lists none of them. The keys are in ksmbd's own structures, which Volatility has no types for.

The other end has the same gap. When a Linux machine mounts the share, `cifs.ko` keeps the keys in its session structure for as long as the share is mounted. This matters when the server is out of reach, for example a NAS or a Windows machine, and only the Linux client was imaged. For the client, I found these ways to get the keys, and none of them works on an image:

- **Live-only tools.** `smbinfo keys` (cifs-utils) asks the running kernel for the keys through an ioctl. It needs root on the live system, and the share must still be mounted. Aurélien Aptel's 2017 gdb script reads them through `/proc/kcore`, again on the live system and with hard-coded offsets. The kernel option `CONFIG_CIFS_DEBUG_DUMP_KEYS` logs the keys, but it is a debugging option and is not set in the tested Ubuntu kernel.
- **Capture-only approaches.** Without the keys, the usual way is to recover the user's password, typically by cracking the NTLMv2 response in the capture, and to derive the keys from it (Maveris Labs). That works only when the password can be guessed. For Kerberos, it needs the server's keytab instead.
- **Offline, but not for this client.** FKIE's `encrypted-smb-forensics` (Gadde & Hilgert, IMF 2026) recovers SMB keys from Samba's userland processes and from Windows LSASS. Its documentation says the kernel client is not in scope and points to `smbinfo`.

For ksmbd I found no memory-forensics tool at all (last searched on 24 December 2026). The three plugins fill both gaps.

## 2. What the plugins do

**Which files were open on the server?** From the two-machine sample:

```
$ vol -s symbols -p smb3keys/plugins -f two-machines/server.elf linux.ksmbd_files \
      --ksmbd-isf smb3keys/isf/ksmbd-6.8.0-149-generic.json.xz
Client                User     Share     Path                                Status     SessionId(LE)
[fd00:56::30]:52862   dahlia   laporan   /srv/laporan/terbuka-laporan.txt    FP_INITED  0400000000000000
192.168.100.30:54026  cempaka  gudang    /srv/gudang/terbuka-gudang.txt      FP_INITED  0300000000000000
192.168.100.30:54018  melati   keuangan  /srv/keuangan/terbuka-keuangan.txt  FP_INITED  0100000000000000
192.168.100.30:54020  kenanga  desain    /srv/desain/terbuka-desain.txt      FP_INITED  0200000000000000
```

These are the four files the client itself reported as open. Each session had also opened and closed a second file, and those are correctly absent.

**What went over the network?** `linux.ksmbd_sessions` prints the client, user, status, dialect, cipher and keys of every session. With `--dump` it writes a Wireshark key file and ready-to-use tshark arguments, so the decryption is one command:

```
$ tshark -r two-machines/smb3.pcap -Y smb2 | grep -c "Encrypted SMB3"
180
$ eval tshark -r two-machines/smb3.pcap $(cat out/tshark_args.txt) -Y smb2 | grep -c "Encrypted SMB3"
0
```

`tshark --export-objects smb` then recovers all eight files, including the four that were closed before the image was taken. The two sources complete each other: the image shows the state at one moment, the capture what happened before it.

**What if only the client was imaged?** `linux.smb3keys` prints the same kind of row for every session of `cifs.ko`: server, user, the authentication actually used, status, mounted shares, dialect, cipher and keys, with the same `--dump`. With `--show-secrets` only, it also shows the cleartext password that `cifs.ko` keeps for reconnects. Passwords never go into the key files.

The README has a quick start for all three plugins on the two-machine sample.

### Interpreting the output

A row shows that a session or an open file was in the kernel's lists when the image was taken. What was read or written comes from the decrypted capture, not from the plugins.

| Output | Supports | Does not support |
|---|---|---|
| A row of `linux.ksmbd_files` | Only with `FP_INITED` and no problem in `Note`: a client had this file or directory open at acquisition time, over this session | That it was read, copied or changed, or when it was opened. An open handle alone is not evidence of theft |
| A session row | The kernel had this SMB session at acquisition time | That any particular file was accessed, or when the session began |
| No rows | No session, or no open file, was found in the lists at acquisition time | That there was never any SMB activity: ended sessions and closed files are no longer in the lists, and userland programs such as `smbclient` and Samba's `smbd` are not covered |
| `SessionId(LE)` | Matching the row to the frames with the same session id in a capture | Which person or process caused the traffic |
| `Server`, `Client` | The address of the other end | The identity of the machine behind that address |
| `User` | On the server: the account of the session. On the client, with NTLMSSP: the account name given for the mount | Which person used the account. On the client, with Kerberos: the principal; the column can hold the local user (for example `root`) |
| `Password` (`--show-secrets`) | The password the kernel kept for reconnects | That it is still valid |
| `Auth`, `Status` | The authentication type the client selects for the session, and the state at acquisition | Earlier states |
| `Shares` | The shares connected over the session at acquisition | That files on them were opened; shares unmounted earlier |
| `Dialect`, `Cipher` | What client and server negotiated | That the traffic was encrypted: a cipher can be negotiated without sealing |
| `Session key`, `C2S key`, `S2C key` | Decrypting this session's frames in a matching capture | Any content without that capture |
| `Signing key` | The value stored in memory | On the client, for AES-256 sessions: verifying the server's signature (5.1) |

## 3. How it works, and what made it hard

The client's data path is short. `linux.smb3keys` finds the `cifs` module in the kernel's module list, looks up the module's static list head `cifs_tcp_ses_list`, and walks `TCP_Server_Info` (one per TCP connection) → `cifs_ses` (one per SMB session) → `cifs_tcon` (one per share). Getting there reliably took five pieces of work (3.1 to 3.5). The server plugins build on them and needed a sixth (3.6).

![Path in memory: module list, cifs, cifs_tcp_ses_list, then two TCP_Server_Info, each with a cifs_ses that holds the keys and a cifs_tcon with the share name](img/06-memory-walk.png)

*From the module list to the keys of both sessions in the client-only sample. Simplified: the kernel's lists are circular, and `auth_key` points to a separate buffer.*

**3.1 The structs live in a loadable module.** `cifs.ko`'s types are not in the kernel ISF that Volatility uses. The plugin takes a second ISF with `--cifs-isf`, and `tools/make_cifs_isf.sh` builds it from the distribution's kernel debug package with dwarf2json's `--elf-types`. Because a `.ko` is a relocatable object, it was not obvious that its DWARF would come out right. This was checked by comparing every type that exists in both the cifs ISF and the kernel ISF: 1016 types and 7020 field offsets on Ubuntu 6.8, 963 and 6703 on Debian 6.1, 1087 and 7715 on Ubuntu 5.15, with zero differences. Both steps are separate tools in the repository, demonstrated on `cifs.ko` and `ksmbd.ko`: `tools/make_module_isf.sh` builds the ISF of a given module (it refuses a file whose `.modinfo` names another module or another kernel, and `make_cifs_isf.sh` is this script with the module fixed to `cifs`), and `tools/check_module_isf.py` runs the comparison. On `ksmbd.ko` of the Ubuntu kernel it compares 1354 types and 9390 field offsets with zero differences, and it reports one name clash: ksmbd defines its own 24-byte `struct channel`, unrelated to a 248-byte kernel struct of the same name. As a negative control, the Ubuntu cifs ISF checked against the Debian kernel ISF fails with 1377 offset differences.

![Two ISFs: the kernel ISF from the debug vmlinux has no cifs structs, so the plugin also needs a cifs ISF from the debug cifs.ko; if its release differs from the memory image, it is refused](img/07-two-isf.png)

*Struct offsets change between kernel builds, so the plugin refuses a cifs ISF from another release. If the ISF does not record its release, the plugin only warns.*

**3.2 The list head is hidden behind a limit in Volatility.** `cifs_tcp_ses_list` is a static variable, so its address comes from the module's own symbol table in memory. Volatility's `module.get_symbol()` stops after 4096 symbols and logs that only at debug level. In the client-only sample, `cifs.ko` has 6950 symbols at runtime and `cifs_tcp_ses_list` is at index 5286, so `get_symbol()` silently returns nothing. The plugin walks `module.get_symbols()` itself. The kernel source also explains why the symbol is there at all: a module keeps data symbols in its runtime table only when the kernel is built with `CONFIG_KALLSYMS_ALL=y` (`is_core_symbol()` in `kernel/module/kallsyms.c`). The tested Ubuntu and Debian kernels are built that way, and the README lists it as a requirement.

**3.3 A wrong ISF must not produce wrong keys.** Field offsets move a lot between kernel builds (for example `cifs_ses.Suid` is at 160 on Ubuntu 6.8 and 144 on Debian 6.1), and a mismatched ISF would print plausible-looking garbage. So the plugin refuses it, in three ways:

- `make_cifs_isf.sh` reads the module's `vermagic` and refuses a module from another kernel, then names its input `cifs-<release>.ko`, a name dwarf2json records in the ISF;
- the plugin compares that release with `init_uts_ns` of the image and stops on a mismatch;
- it also checks that every type and member it reads exists (accepting the older names of two renamed members, as on kernel 5.15), and flags sessions with an unknown dialect, an unknown cipher or a zero session id.

A nine-case test matrix (wrong ISF, old ISF, vmlinux passed as cifs ISF, shifted offsets, image without `cifs.ko`, image without sessions, …) gives the expected error or warning in every case.

**3.4 The output has to work in Wireshark as is.** Wireshark's key table wants the session id as on-wire bytes and the fields as bare hex; the quoted form is rejected by tshark 4.2 and 4.6.6 (`Session ID must be 8 bytes long and in hexadecimal`). The plugin prints the session id in that byte order and writes both the derived keys and the session key, so both of Wireshark's decryption paths work: the derived keys even when the capture starts after the login, and the session key when the login is in the capture. Each path was tested, and each session's keys decrypt only that session's TCP stream. Kerberos sessions with AES-256 are the exception, where the key file must leave the session key out (section 5.4).

**3.5 Secrets are handled deliberately.** `cifs.ko` keeps the cleartext password of NTLMSSP mounts. A password is a live credential that often works elsewhere, while the session keys only unlock traffic that was already captured. So the password column shows `hidden` unless the analyst passes `--show-secrets`, and the key files never contain it.

**3.6 The server keeps its sessions and open files in two places, and that is useful.** ksmbd's sessions hang off its connections (`conn_list` → `ksmbd_conn` → `ksmbd_session`), and the open files off the sessions (`ksmbd_file_table`). ksmbd also has a global table of sessions (`sessions_table`) and of files (`global_ft`). The plugins read both paths. This came out of the tests with damaged images: in a hash chain, a pointer overwritten with zeros looks like the regular end, so a session could disappear without a word. The second path shows it. `conn_list` itself has two forms, a linked list up to Linux 6.17 and a hash table since 6.18 and in Ubuntu's 6.8.0-149; the plugins take the form from the ISF. ksmbd stores only a hash of a user's password (`ksmbd_user.passkey`), which is still a credential, so the plugins never read it.

## 4. Validation

| Evidence | What |
|---|---|
| **Real images, compared with the live system** | Both ends: four sessions between a ksmbd server (Ubuntu, 6.8.0-149) and a client (Debian, 6.1.0-50), both imaged (4.1). Client: thirteen sessions in seven images, on three kernels, against Samba and Windows 11 (4.2) |
| **Real image, nothing to compare the keys with** | One Debian 12 server (6.1.0-50), taken after the server had stopped responding: one session and one file are found (4.1) |
| **Only simulated structures** | Multichannel on the server, durable handles, several connections in one hash chain, and damaged images |
| **Not tested** | ksmbd with Kerberos and on other kernels; `linux.smb3keys` with multichannel and with Kerberos against Windows; production systems |

### 4.1 Both ends

The two-machine sample has four sessions between two machines. `smbinfo keys` was run on the live client before both machines were imaged.

| Session | Keys: server image = client image = `smbinfo` | KDF | Messages that verify with the key of their direction only | Server's signing key verifies its signature |
|---|---|---|---|---|
| SMB 3.1.1, AES-128-GCM | PASS | PASS | 44 of 44 | PASS |
| SMB 3.1.1, AES-256-GCM | PASS | PASS | 44 of 44 | PASS (`L = 128`, see 5.1) |
| SMB 3.0, AES-128-CCM | PASS | PASS | 48 of 48 | PASS |
| SMB 3.1.1, AES-128-GCM, over IPv6 | PASS | PASS | 44 of 44 | PASS |

"Keys" are the session, C2S and S2C keys. `linux.ksmbd_files` lists the four files in the client's `/proc/fs/cifs/open_files` and not the four that had been closed. The output is the same on Volatility 2.29.0 (develop) and 2.28.2.

I also wanted Debian 12 as a second server kernel. The server stopped responding during the recording, so there is no complete one. The image taken after that still shows one session and one file, and it is the only real image with the linked-list form of `conn_list`. Nothing confirms its keys.

`tests/test_ksmbd.py` covers the simulated structures and damaged images: 60 checks, with 100 random changes among them.

### 4.2 The client

Each of the thirteen sessions, in seven memory images, was checked in five ways:

1. **Ground truth:** `smbinfo keys` on the live client, just before the memory image was taken: the session key and the two encryption keys. It was run on a file, except for the Windows 11 sample, where it was run on the mount point; that does not affect AES-128 keys (5.2).
2. **Independent derivation:** a separate implementation of the SMB 3.x key derivation (SP800-108 KDF with HMAC-SHA256), fed with the session key and, for SMB 3.1.1, with the pre-authentication hash recomputed from the captured NEGOTIATE and SESSION_SETUP messages (SMB 3.0 and 3.0.2 use fixed labels instead). Its output is compared with the plugin's (`tools/kdf_check.py`; `docs/VALIDATION.md` shows a run on the client-only sample).
3. **Decryption:** tshark decrypts each session's TCP stream with only that session's keys.
4. **Direction:** decryption alone does not show it, because Wireshark also tries the key of the other direction. So `tools/check_key_direction.py` checks the authentication tag of every encrypted message: all messages from the client verify with the C2S key only, all from the server with the S2C key only, in all thirteen sessions.
5. **Signing:** an AES-CMAC over the final SESSION_SETUP response, the one signed message of a sealed session (`tools/verify_signing_key.py`).

| Sample | Availability | Session | `smbinfo` | KDF | Frames decrypted | Server signature |
|---|---|---|---|---|---|---|
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | publicly reproducible | AES-128-GCM | PASS | PASS | PASS, 51 of 51 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | publicly reproducible | AES-256-GCM | PASS | PASS | PASS, 51 of 51 | **MISMATCH** (5.1) |
| Ubuntu 6.8.0-149-generic, Windows 11 build 26100 | internally verified | AES-128-GCM | PASS | PASS | PASS, 78 of 78 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (one session) | internally verified | AES-128-GCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (two sessions) | internally verified | AES-128-GCM | PASS | PASS | PASS, 51 of 51 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (two sessions) | internally verified | AES-256-GCM | PASS | PASS | PASS, 51 of 51 | **MISMATCH** (5.1) |
| Ubuntu 5.15.0-204-generic (22.04), Samba 4.19.5 | internally verified | AES-128-GCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Ubuntu 5.15.0-204-generic (22.04), Samba 4.19.5 | internally verified | AES-256-GCM | PASS | PASS | PASS, 57 of 57 | **MISMATCH** (5.1) |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.0, AES-128-CCM | PASS | PASS | PASS, 62 of 62 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.0.2, AES-128-CCM | PASS | PASS | PASS, 62 of 62 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.1.1, AES-128-CCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 AD DC | internally verified | Kerberos, AES-128-GCM | PASS | PASS | PASS, 60 of 60 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 AD DC | internally verified | Kerberos, AES-256-GCM | PASS | PASS | PASS, 60 of 60 | **MISMATCH** (5.1) |

- **MISMATCH is not a pass.** In the four AES-256 sessions the signing key was read correctly from memory and equals the KDF with `L = 256`, but the Samba server signs with `L = 128`, so the key does not verify the server's signature (5.1). The other nine sessions pass.
- **N/A:** `smbinfo` does not print the signing key, so that column covers the session key and the two encryption keys only.
- **Publicly reproducible** means that the sample can be downloaded and the checks repeated. **Internally verified** means that the sample is not published.

No code of `linux.smb3keys` had to change for Debian 6.1 (only the cifs ISF differs), nor for SMB 3.0, 3.0.2 and AES-128-CCM. Kernel 5.15 still uses older names for two members (`cifs_ses.status`, `cifs_tcon.treeName`); the previous version refused its ISF with a clear error instead of printing anything wrong, and the plugin now accepts both names. Kerberos needed one fix, in the key file for Wireshark (5.4). The plugin was run on Volatility 3 framework 2.29.0 (develop branch) and on the latest release, 2.28.2; the output was identical on the client-only, the Kerberos and the 5.15 samples. In addition, I checked each feature of `linux.smb3keys` on my own Volatility installation (section 8).

For comparison, FKIE's `linux.smbkeys` was run on the kernel-client image of the private sample. It reports no session, in both its default and its physical-scan mode, as its documentation says it should for `cifs.ko`. The key bytes are in the image, but not inside the userland talloc structures that plugin looks for. The two plugins cover different SMB implementations and complement each other.

## 5. Findings along the way

| | Observed | Evidence | Status |
|---|---|---|---|
| 5.1 | For AES-256 sessions, the kernel's client and server derive different signing keys | Four sessions against Samba on three kernels, two against ksmbd; `generate_key()` source of both; text of MS-SMB2 3.1.4.2 | Not yet confirmed upstream. Which reading of the specification is intended is open |
| 5.2 | `smbinfo keys` on a directory prints only 16 bytes of an AES-256 key | Seen on Linux 6.8; `cifs_ioctl()` source (`ENOTTY`, then the old ioctl) | Not yet confirmed upstream |
| 5.3 | `module.get_symbol()` does not find symbols after the first 4096 | Client-only sample: `cifs_tcp_ses_list` is at index 5286 of 6950; Volatility source | Not yet confirmed upstream. The limit may be deliberate |
| 5.4 | Wireshark does not decrypt an AES-256 session when given a 32-byte session key or its first 16 bytes | tshark 4.6.6: 0 of 60 frames with the first 16 bytes, 60 of 60 without a session key; Wireshark source | Not yet confirmed upstream |

**5.1 For AES-256 sessions, the kernel's client and server do not agree on the signing key.** `cifs.ko` derives it with a KDF output length of `L = 256`, `ksmbd.ko` with `L = 128`, as Samba does. With images of both ends the difference is directly visible: in the AES-256 session of the two-machine sample, every other key is equal, and only the server's signing key verifies the signature in the capture.

It was first seen against Samba. For sessions with an AES-128 cipher, the `smb3signingkey` in memory verifies the signature of the Samba server on the wire. For AES-256 sessions it does not. The client's `generate_key()` takes `L` from the session's cipher for every derived key, so it derives the 16-byte signing key with `L = 256` and keeps the first 16 bytes, while Samba 4.19.5 derives it with `L = 128`. This was confirmed on Ubuntu 6.8, Ubuntu 5.15 and Debian 6.1, and in a Kerberos session: the in-memory key equals the KDF with `L = 256` and fails the CMAC check, and the `L = 128` key passes it. ksmbd's own `generate_key()` uses `L = 256` for the encryption keys only. Which side is right is open: MS-SMB2 section 3.1.4.2 sets `L` from the cipher alone ("If Connection.CipherId is AES-256-CCM or AES-256-GCM, 'L' value is initialized to 256"), with no exception for the 128-bit signing key, so the client follows the literal text. Current mainline (v7.4-rc7) behaves the same. A Windows server with AES-256 was not tested, so it is open which reading Windows follows. The mount still works, because the client never verifies the signature of the SESSION_SETUP response and a sealed session encrypts everything else. The plugins report the field as it is, and `linux.smb3keys` says so in the `Note` column. Decryption is not affected.

**5.2 `smbinfo keys` silently truncates AES-256 keys when run on a directory.** On a directory, such as the mount point, the full-key ioctl fails with `ENOTTY`, and `smbinfo` falls back to the old ioctl, whose fields are 16 bytes. Anyone validating AES-256 keys must run it on a file. This came up while building the ground truth, and `docs/VALIDATION.md` documents it so that others building test data avoid it.

**5.3 Volatility's `module.get_symbol()` gives up after 4096 symbols, with only a debug-level log message** (section 3.2; `get_symbols_names_and_addresses(max_symbols=4096)` in the Linux symbol extensions, unchanged in release 2.28.2 and in the develop branch as of December 2026). Any plugin that looks up a symbol in a large module, `cifs.ko` among them, gets `None` back. I plan to report this upstream after the contest.

**5.4 A 32-byte Kerberos session key does not fit Wireshark's key table.** With NTLMSSP the session key is always 16 bytes. With Kerberos it is the GSS key, 32 bytes for `aes256-cts-hmac-sha1-96` tickets. For an AES-256 session, SMB 3.1.1 derives the encryption keys from all of it (MS-SMB2 3.2.5.3.1, `Session.FullSessionKey`), and the kernel's `smbinfo keys` prints all 32 bytes. The Linux client itself only does this since mainline commit `5be7a0cef322` (May 2026, marked for stable). Its message says that before it, `sec=krb5` mounts with AES-256 failed. The tested Ubuntu 6.8 kernel behaves like the fixed code.

The first Kerberos run of the plugin showed two problems on the Wireshark side, both in the AES-256 session:
- Wireshark's `smb2_seskey_list` accepts at most 16 bytes as the session key (4.6.6 and the current source), and tshark stops when a line is longer, so even the other session was not decrypted.
- Given only the first 16 bytes, Wireshark decrypted none of the AES-256 session's 60 encrypted frames. Its `smb2_generate_decryption_keys()` treats a given key as present only if its 16-byte slot is filled; a 32-byte key sits in the other slot, so Wireshark re-derives the keys from the 16-byte session key and overwrites the correct ones.

Since version 0.8.0, the plugin leaves the session key out of the key file for such sessions. Wireshark then uses the C2S and S2C keys as given, and all 120 encrypted frames of both sessions decrypt. The `Session key` column now shows what `smbinfo keys` shows: the whole key for SMB 3.1.1 with AES-256, the first 16 bytes otherwise. The `Note` column says which. On the NTLMSSP samples the keys and the key files are the same as before the change (the client-only and the CCM sample: byte-identical output).

## 6. Why this entry deserves to win

- **Creativity.** It reads both ends of the same protocol from kernel memory, so each end confirms the other. The client was left out by the closest published work, and I found nothing for the server (section 1). Both live in loadable modules that the kernel ISF does not describe, so the plugins use a second, checked ISF (3.1).
- **Usefulness.** It answers two concrete questions: which files did clients have open, and what went over the encrypted connection? `linux.lsof` cannot answer the first for ksmbd. For the second, an image of either end is enough.
- **Effort.** Seventeen sessions were compared with the live system: thirteen of the client on three kernels, and four with both ends imaged. The tests with damaged images changed the design (3.6). Section 5 traces four findings to source code.
- **Completeness.** Three plugins, ISFs for the kernels of the two-machine and the client-only sample and for Ubuntu's 5.15, tools to build and check others, key files for Wireshark and tshark, automated tests, and both samples for download, with captures and ground truth.
- **Clarity of documentation.** The quick start runs all three plugins on the two-machine sample. The documentation separates what was tested on real images from what was simulated or not tested, and says for every column what it does not prove.

## 7. Limitations and threats to validity

- **ksmbd is not the usual SMB server on Linux.** Most Linux file servers run Samba in userland, which these plugins do not read. The client side applies to every `mount -t cifs`.
- **An open file is not proof of reading or theft.** The plugins show state, not actions (section 2).
- **One server kernel with ground truth.** ksmbd was compared with the live system on Ubuntu 6.8.0-149 only.
- **One architecture.** x86-64 only; the plugins require an Intel64 kernel layer.
- **Lab images only.** All images come from small, mostly idle virtual machines. Those of the client in 4.2 were taken with AVML, those with ksmbd with VirtualBox. The plugins have not been run on an image of a production system, where memory changes more during acquisition.
- **Few samples.** Seventeen sessions compared in detail, three kernels, two distributions. The Windows server was tested with one AES-128-GCM session on Ubuntu 6.8 only.
- **Partly not public.** The four sessions of 4.1 and two of the thirteen of 4.2 can be checked by others. The other samples are not published.
- **Checks by the same project.** The KDF and signature checks are separate code, but they were written for this project. `smbinfo` and tshark are independent of it.
- **A matching ISF is required**, for the exact kernel build, and the kernel must be built with `CONFIG_KALLSYMS_ALL=y`. The plugin compares release strings. Two builds can share one (6.8.0-149 exists for Ubuntu 24.04 and 22.04), and an ISF that does not record its release only gives a warning.
- **Live sessions only.** The client frees and zeroes a session after its last unmount, and the plugins do not search for ended sessions of the server.

### Open points and future work

- **Not tested yet:** see the table in section 4. AES-256-CCM cannot occur with the kernel client, which never offers it.
- **The Kerberos principal is not in the image's `cifs_ses`.** For a Kerberos mount the `User` column shows the mount's `username` (for example `root`), and the principal stays in the user's credential cache. `cifs_ses.cred_uid` says whose cache was used; showing it would be a small addition.
- **Multichannel signing keys.** All channels of a session share the encryption and decryption keys, so decryption is not affected, but each extra channel has its own signing key (`cifs_ses.chans[i].signkey`). `linux.smb3keys` reports only the session's primary signing key, and `linux.ksmbd_sessions` shows only one connection of such a session.
- **On-wire signing key for AES-256 sessions.** `cifs_ses` also stores the pre-authentication hash (`preauth_sha_hash`, present in the cifs ISF). From it and the session key, `linux.smb3keys` could also compute the `L = 128` signing key that the server uses. Decryption does not need it.
- **Automatic choice of the module ISF.** The plugins already read the kernel release from the image, so they could pick the matching ISF from a directory of them.
- **More ksmbd kernels**, with ground truth.
- **Windows kernel SMB** (the client and server drivers) is a longer-term goal.
- **Upstream reports after the contest:** the 4096-symbol limit in Volatility, the different AES-256 signing keys of `cifs.ko` and `ksmbd.ko` (with the question which reading of MS-SMB2 3.1.4.2 is intended), and Wireshark's handling of 32-byte session keys (5.4).

## 8. Development process

I developed these plugins with AI assistants. I chose the problem, set the scope and the acceptance criteria, and made the final decisions. The assistants did much of the background research, operated the lab under my direction, wrote the code and drafted the documentation.

Because of that, results had to be backed by evidence, not by the assistant's word:

- **Feasibility first.** Before any feature was built, a prototype had to load the `cifs.ko` types, find a live session in a real memory image, and decrypt a real capture with the recovered keys.
- **Cross-checks.** In all sessions of 4.1 and 4.2, the encryption keys match the live kernel's own answer and decrypt the capture. Section 4 also lists what did not match.
- **My own runs.** I ran fourteen verification rounds on my own Volatility installation: thirteen of `linux.smb3keys` and one of all three plugins, on the two-machine sample. The tests with damaged images and simulated structures were run by the assistants. The results are in [`docs/VALIDATION.md`](VALIDATION.md#verification-rounds).
- **Corrected claims.** The first prior-art search missed FKIE's work. I found it, and the novelty claim was narrowed. An early version of finding 5.1 blamed the kernel, and was corrected after checking the MS-SMB2 specification.

## 9. The memory samples

**Two-machine sample** (`smb3-two-machines-2026-12-24.tar.xz`, 173 MB, 3.3 GB unpacked): an Ubuntu 24.04 server with ksmbd and a Debian 12 client in an isolated lab, with four sessions of four fictitious users. It holds:

- the images of both machines, taken while the sessions were open;
- the capture from before the first mount;
- the ground truth from the client (`smbinfo keys`, open files, ports);
- the expected output of the three plugins, SHA256 hashes and a short guide.

**Client-only sample** (`2026-12-13_samba-final-2sessions`, 2 GB): an Ubuntu 24.04 client with two sessions (AES-128-GCM and AES-256-GCM) to a Samba 4.19.5 server, with the capture, the ground truth and the expected output.

Both are in the [Google Drive folder](https://drive.google.com/drive/folders/1yfDQa8pd71SSisoO48EjI6pAgJ7pcsDs). The files in both samples are fictitious.

## Related work

Section 1 describes the existing ways to get SMB3 keys. For another protocol, XFRM Inspector (D. Baier) takes the same memory-to-network approach: it extracts IPsec keys from the kernel's XFRM subsystem so that captured ESP traffic can be decrypted.

## References

- Volatility 3: https://github.com/volatilityfoundation/volatility3
- Carl Gadde and Jan-Niclas Hilgert: *Forensic Analysis of Encrypted SMB Traffic: Decryption, Client Identification and Event Reconstruction*, IMF 2026, DOI 10.1145/3848131; code: https://github.com/fkie-cad/encrypted-smb-forensics
- A. Aptel, "wireshark decryption", samba-technical, 24 May 2017: https://lists.samba.org/archive/samba-technical/2017-May/120755.html
- Samba wiki, Wireshark Decryption: https://wiki.samba.org/index.php/Wireshark_Decryption
- Maveris Labs, on decrypting SMB3 traffic from a capture alone (Medium): https://medium.com/maverislabs/decrypting-smb3-traffic-with-just-a-pcap-absolutely-maybe-712ed23ff6a2
- D. Baier, XFRM Inspector: https://github.com/monkeywave/XFRM-Inspector/
- Microsoft, [MS-SMB2] Server Message Block (SMB) Protocol Versions 2 and 3, sections 2.2.41, 3.1.4.2, 3.2.5.3.1: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
- Linux v6.8 source: `fs/smb/client/` (`cifsglob.h`, `smb2transport.c`, `smb2pdu.c`, `misc.c`, `ioctl.c`), `fs/smb/server/` (`connection.c`, `auth.c`, `smb2pdu.c`, `vfs_cache.c`, `mgmt/user_session.c`) and `kernel/module/kallsyms.c`, https://github.com/torvalds/linux/tree/v6.8; v5.15: `fs/cifs/`
- Linux commit 5be7a0cef322 (Kerberos with AES-256, May 2026): https://github.com/torvalds/linux/commit/5be7a0cef322
- Abyss-W4tcher, Volatility 3 Linux symbols: https://github.com/Abyss-W4tcher/volatility3-symbols
- dwarf2json: https://github.com/volatilityfoundation/dwarf2json
