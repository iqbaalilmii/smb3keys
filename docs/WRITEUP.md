# linux.smb3keys: decrypting the SMB3 traffic of Linux kernel mounts from a memory image

*Submission to the 2026 Volatility Plugin Contest. Author: Iqbal Ilmi (4Better), Indonesia.*

## Summary

When a Linux machine mounts an encrypted SMB3 share, the kernel client (`cifs.ko`) keeps the session keys in kernel memory for as long as the share is mounted, so a memory image taken during that time can contain them. To my knowledge, no public tool extracted them from an image before this plugin. The closest work, by Fraunhofer FKIE (IMF 2026), covers userland Samba and Windows LSASS and states that `cifs.ko` is out of its scope. `linux.smb3keys` is a Volatility 3 plugin that recovers these keys, so that Wireshark can decrypt the matching capture.

Along the way, reading the structs of a loadable module, which the kernel ISF does not describe, became a reusable recipe with its own tools: one builds a module ISF, the other checks it against the kernel ISF (demonstrated on `cifs.ko` and `ksmbd.ko`). It was tested on three kernels (Ubuntu 6.8 and 5.15, Debian 6.1), against two server implementations (Samba, also as an Active Directory domain controller, and Windows 11), with the dialects SMB 3.0, 3.0.2 and 3.1.1, the ciphers AES-128-CCM, AES-128-GCM and AES-256-GCM, and both NTLMSSP and Kerberos. In all thirteen recorded sessions, the session key and the two encryption keys match what the kernel reports on the live system, the derived keys match a separate re-derivation, and the encrypted frames decrypt. The signing key also verifies the server's signature in the nine AES-128 sessions, but not in the four AES-256 sessions, where the kernel and Samba derive it differently (5.1). A public memory sample with its capture and ground truth is included.

## 1. Motivation

Imagine a Linux server that mounts a file share over SMB3 with encryption, because the file server requires it. One night the server copies data off that share. The network team has a full packet capture. They can see the TCP connection, the login (user and domain) and the amount of data, but every SMB message after the login is an `Encrypted SMB3` blob. Which files were read? What was written back? The capture cannot tell.

The incident responders also took a memory image of the Linux server, for example with AVML or LiME. The keys that encrypt the SMB3 traffic are in that image: `cifs.ko` keeps them in its session structure for as long as the share is mounted. But no public tool is known to get them out of an image:

- **Live-only tools.** `smbinfo keys` (cifs-utils) asks the running kernel for the keys through an ioctl. It needs root on the live system, and the share must still be mounted. Aurélien Aptel's 2017 gdb script reads them through `/proc/kcore`, again on the live system and with hard-coded offsets. The kernel option `CONFIG_CIFS_DEBUG_DUMP_KEYS` logs the keys, but it is a debugging option and is not set in the tested Ubuntu kernel.
- **Capture-only approaches.** Without the keys, the usual way is to recover the user's password, typically by cracking the NTLMv2 response in the capture, and to derive the keys from it (Maveris Labs). That works only when the password can be guessed. For Kerberos, it needs the server's keytab instead.
- **Offline, but not for this client.** FKIE's `encrypted-smb-forensics` (Gadde & Hilgert, IMF 2026) recovers SMB keys from Samba's userland processes and from Windows LSASS. Its documentation says the kernel client is not in scope and points to `smbinfo`.

So the Linux kernel client, the one behind every `mount -t cifs`, was the one place where an analyst with a memory image had no published answer that we could find. `linux.smb3keys` is that answer.

## 2. What the plugin does

For every SMB session of `cifs.ko` in the image, the plugin prints:

- the **session id**, in the byte order Wireshark's key table expects;
- the **server**, the **user** (`DOMAIN\user`), the **authentication** actually used, the **session status** and every **share** mounted over the session;
- the **dialect** and the negotiated **cipher**;
- the **session key** and the derived **client-to-server**, **server-to-client** and **signing** keys, with lengths that follow the cipher (16 or 32 bytes);
- with `--show-secrets` only, the cleartext **password** that `cifs.ko` keeps for reconnects.

With `--dump` it also writes the keys as a Wireshark key file (`smb2_seskey_list`) and as ready-to-use tshark arguments, so the decryption is one command. Passwords never go into these files.

The README has a quick start on the public sample. In short:

```
$ vol -s symbols -p smb3keys/plugins -o out -f sample/smb3-client.lime linux.smb3keys.Smb3Keys \
      --cifs-isf smb3keys/isf/cifs-6.8.0-149-generic.json.xz --dump
SessionId(LE)     Server          User     ...  Cipher       Session key  C2S key    S2C key    ...
2744ee4b00000000  192.168.100.20  labuser  ...  AES-256-GCM  d8cdd632…    68bcb8dc…  7893dcd7…  ...
8e3747fa00000000  192.168.100.20  labuser  ...  AES-128-GCM  6bd42030…    6b21cd17…  bef968ef…  ...

$ eval tshark -r sample/smb3.pcap $(cat out/tshark_args.txt) -Y "'smb2.cmd in {8,9} && smb2.flags.response == 0'"
   89 … Decrypted SMB3; Read Request Len:4096 Off:0, File: secret.txt
  108 … Decrypted SMB3; Write Request Len:42 Off:0, File: stolen.txt
```

Without the keys, 102 of the 136 frames of the sample capture are encrypted. With them, all 102 decrypt, and `tshark --export-objects smb` recovers the four files that were read and written.

### Interpreting the output

A row shows that a session object was in the kernel client's list when the image was taken. What was read or written comes from the decrypted capture, not from the plugin.

| Output | Supports | Does not support |
|---|---|---|
| A row | The kernel client had this SMB session at acquisition time | That any particular file was accessed, or when the session began |
| No rows | No session was found in the list at acquisition time | That there was never any SMB activity: the kernel frees and zeroes a session after its last unmount, and userland clients such as `smbclient` are not covered |
| `SessionId(LE)` | Matching the row to the frames with the same session id in a capture | Which person or process caused the traffic |
| `Server` | The address the client was connected to | The identity of the machine behind that address |
| `User` | NTLMSSP: the account name given for the mount | Kerberos: the principal. The column can hold the local user (for example `root`). In both cases, which local user or process used the mount |
| `Password` (`--show-secrets`) | The password the kernel kept for reconnects | That it is still valid |
| `Auth`, `Status` | The authentication type the kernel selects for the session, and its state at acquisition | Earlier states |
| `Shares` | The shares connected over the session at acquisition | That files on them were opened; shares unmounted earlier |
| `Dialect`, `Cipher` | What client and server negotiated | That the traffic was encrypted: a cipher can be negotiated without sealing |
| `Session key`, `C2S key`, `S2C key` | Decrypting this session's frames in a matching capture | Any content without that capture |
| `Signing key` | The value stored in memory | For AES-256 sessions, verifying a Samba server's signature (5.1) |

## 3. How it works, and what made it hard

The data path is short. The plugin finds the `cifs` module in the kernel's module list, looks up the module's static list head `cifs_tcp_ses_list`, and walks `TCP_Server_Info` (one per TCP connection) → `cifs_ses` (one per SMB session) → `cifs_tcon` (one per share). Getting there reliably took five pieces of work.

![Path in memory: module list, cifs, cifs_tcp_ses_list, then two TCP_Server_Info, each with a cifs_ses that holds the keys and a cifs_tcon with the share name](img/06-memory-walk.png)

*From the module list to the keys of both sessions in the public sample. Simplified: the kernel's lists are circular, and `auth_key` points to a separate buffer.*

**3.1 The structs live in a loadable module.** `cifs.ko`'s types are not in the kernel ISF that Volatility uses. The plugin takes a second ISF with `--cifs-isf`, and `tools/make_cifs_isf.sh` builds it from the distribution's kernel debug package with dwarf2json's `--elf-types`. Because a `.ko` is a relocatable object, it was not obvious that its DWARF would come out right. This was checked by comparing every type that exists in both the cifs ISF and the kernel ISF: 1016 types and 7020 field offsets on Ubuntu 6.8, 963 and 6703 on Debian 6.1, 1087 and 7715 on Ubuntu 5.15, with zero differences. Both steps are separate tools in the repository, demonstrated on `cifs.ko` and `ksmbd.ko`: `tools/make_module_isf.sh` builds the ISF of a given module (it refuses a file whose `.modinfo` names another module or another kernel, and `make_cifs_isf.sh` is this script with the module fixed to `cifs`), and `tools/check_module_isf.py` runs the comparison. On `ksmbd.ko` of the Ubuntu kernel it compares 1354 types and 9390 field offsets with zero differences, and it reports one name clash: ksmbd defines its own 24-byte `struct channel`, unrelated to a 248-byte kernel struct of the same name. As a negative control, the Ubuntu cifs ISF checked against the Debian kernel ISF fails with 1377 offset differences.

![Two ISFs: the kernel ISF from the debug vmlinux has no cifs structs, so the plugin also needs a cifs ISF from the debug cifs.ko; if its release differs from the memory image, it is refused](img/07-two-isf.png)

*Struct offsets change between kernel builds, so the plugin refuses a cifs ISF from another release. If the ISF does not record its release, the plugin only warns.*

**3.2 The list head is hidden behind a limit in Volatility.** `cifs_tcp_ses_list` is a static variable, so its address comes from the module's own symbol table in memory. Volatility's `module.get_symbol()` stops after 4096 symbols and logs that only at debug level. In the public sample, `cifs.ko` has 6950 symbols at runtime and `cifs_tcp_ses_list` is at index 5286, so `get_symbol()` silently returns nothing. The plugin walks `module.get_symbols()` itself. The kernel source also explains why the symbol is there at all: a module keeps data symbols in its runtime table only when the kernel is built with `CONFIG_KALLSYMS_ALL=y` (`is_core_symbol()` in `kernel/module/kallsyms.c`). The tested Ubuntu and Debian kernels are built that way, and the README lists it as a requirement.

**3.3 A wrong ISF must not produce wrong keys.** Field offsets move a lot between kernel builds (for example `cifs_ses.Suid` is at 160 on Ubuntu 6.8 and 144 on Debian 6.1), and a mismatched ISF would print plausible-looking garbage. So the plugin refuses it, in three ways:

- `make_cifs_isf.sh` reads the module's `vermagic` and refuses a module from another kernel, then names its input `cifs-<release>.ko`, a name dwarf2json records in the ISF;
- the plugin compares that release with `init_uts_ns` of the image and stops on a mismatch;
- it also checks that every type and member it reads exists (accepting the older names of two renamed members, as on kernel 5.15), and flags sessions with an unknown dialect, an unknown cipher or a zero session id.

A nine-case test matrix (wrong ISF, old ISF, vmlinux passed as cifs ISF, shifted offsets, image without `cifs.ko`, image without sessions, …) gives the expected error or warning in every case.

**3.4 The output has to work in Wireshark as is.** Wireshark's key table wants the session id as on-wire bytes and the fields as bare hex; the quoted form is rejected by tshark 4.2 and 4.6.6 (`Session ID must be 8 bytes long and in hexadecimal`). The plugin prints the session id in that byte order and writes both the derived keys and the session key, so both of Wireshark's decryption paths work: the derived keys even when the capture starts after the login, and the session key when the login is in the capture. Each path was tested, and each session's keys decrypt only that session's TCP stream. Kerberos sessions with AES-256 are the exception, where the key file must leave the session key out (section 5.4).

**3.5 Secrets are handled deliberately.** `cifs.ko` keeps the cleartext password of NTLMSSP mounts. A password is a live credential that often works elsewhere, while the session keys only unlock traffic that was already captured. So the password column shows `hidden` unless the analyst passes `--show-secrets`, and the key files never contain it.

## 4. Validation

Each of the thirteen sessions, in seven memory images, was checked in four ways:

1. **Ground truth:** `smbinfo keys` on the live client, just before the memory image was taken: the session key and the two encryption keys. It was run on a file, except for the Windows 11 sample, where it was run on the mount point; that does not affect AES-128 keys (5.2).
2. **Independent derivation:** a separate implementation of the SMB 3.x key derivation (SP800-108 KDF with HMAC-SHA256), fed with the session key and, for SMB 3.1.1, with the pre-authentication hash recomputed from the captured NEGOTIATE and SESSION_SETUP messages (SMB 3.0 and 3.0.2 use fixed labels instead). Its output is compared with the plugin's (`tools/kdf_check.py`; `docs/VALIDATION.md` shows a run on the public sample).
3. **Decryption:** tshark decrypts each session's TCP stream with only that session's keys.
4. **Signing:** an AES-CMAC over the final SESSION_SETUP response, the one signed message of a sealed session (`tools/verify_signing_key.py`).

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

No plugin code had to change for Debian 6.1 (only the cifs ISF differs), nor for SMB 3.0, 3.0.2 and AES-128-CCM. Kernel 5.15 still uses older names for two members (`cifs_ses.status`, `cifs_tcon.treeName`); the previous version refused its ISF with a clear error instead of printing anything wrong, and the plugin now accepts both names. Kerberos needed one fix, in the key file for Wireshark (5.4). The plugin was run on Volatility 3 framework 2.29.0 (develop branch) and on the latest release, 2.28.2; the output was identical on the public, the Kerberos and the 5.15 samples. In addition, I checked each feature on my own Volatility installation (section 8).

For comparison, FKIE's `linux.smbkeys` was run on the kernel-client image of the private sample. It reports no session, in both its default and its physical-scan mode, as its documentation says it should for `cifs.ko`. The key bytes are in the image, but not inside the userland talloc structures that plugin looks for. The two plugins cover different SMB implementations and complement each other.

## 5. Findings along the way

| | Observed | Evidence | Status |
|---|---|---|---|
| 5.1 | The AES-256 signing key in memory does not verify a Samba server's signature | Four sessions on three kernels; `generate_key()` source; text of MS-SMB2 3.1.4.2 | Not yet confirmed upstream. Which reading of the specification is intended is open |
| 5.2 | `smbinfo keys` on a directory prints only 16 bytes of an AES-256 key | Seen on Linux 6.8; `cifs_ioctl()` source (`ENOTTY`, then the old ioctl) | Not yet confirmed upstream |
| 5.3 | `module.get_symbol()` does not find symbols after the first 4096 | Public sample: `cifs_tcp_ses_list` is at index 5286 of 6950; Volatility source | Not yet confirmed upstream. The limit may be deliberate |
| 5.4 | Wireshark does not decrypt an AES-256 session when given a 32-byte session key or its first 16 bytes | tshark 4.6.6: 0 of 60 frames with the first 16 bytes, 60 of 60 without a session key; Wireshark source | Not yet confirmed upstream |

**5.1 The kernel and Samba derive different signing keys for AES-256 sessions.** For sessions with an AES-128 cipher, the `smb3signingkey` in memory verifies the signature of the Samba server on the wire. For AES-256 sessions it does not. The kernel's `generate_key()` takes the KDF output length `L` from the session's cipher for every derived key, so it derives the 16-byte signing key with `L = 256` and keeps the first 16 bytes, while Samba 4.19.5 derives it with `L = 128`. This was confirmed on Ubuntu 6.8, Ubuntu 5.15 and Debian 6.1, and in a Kerberos session: the in-memory key equals the KDF with `L = 256` and fails the CMAC check, and the `L = 128` key passes it. The kernel is not simply wrong here: MS-SMB2 section 3.1.4.2 sets `L` from the cipher alone ("If Connection.CipherId is AES-256-CCM or AES-256-GCM, 'L' value is initialized to 256"), with no exception for the 128-bit signing key, so the kernel follows the literal text. Current mainline (v7.4-rc7) behaves the same. A Windows server with AES-256 was not tested, so it is open which reading Windows follows. The mount still works, because the client never verifies the signature of the SESSION_SETUP response and a sealed session encrypts everything else. The plugin reports the field as it is and says so in a `Note` column. Decryption is not affected.

**5.2 `smbinfo keys` silently truncates AES-256 keys when run on a directory.** On a directory, such as the mount point, the full-key ioctl fails with `ENOTTY`, and `smbinfo` falls back to the old ioctl, whose fields are 16 bytes. Anyone validating AES-256 keys must run it on a file. This came up while building the ground truth, and `docs/VALIDATION.md` documents it so that others building test data avoid it.

**5.3 Volatility's `module.get_symbol()` gives up after 4096 symbols, with only a debug-level log message** (section 3.2; `get_symbols_names_and_addresses(max_symbols=4096)` in the Linux symbol extensions, unchanged in release 2.28.2 and in the develop branch as of December 2026). Any plugin that looks up a symbol in a large module, `cifs.ko` among them, gets `None` back. I plan to report this upstream after the contest.

**5.4 A 32-byte Kerberos session key does not fit Wireshark's key table.** With NTLMSSP the session key is always 16 bytes. With Kerberos it is the GSS key, 32 bytes for `aes256-cts-hmac-sha1-96` tickets. For an AES-256 session, SMB 3.1.1 derives the encryption keys from all of it (MS-SMB2 3.2.5.3.1, `Session.FullSessionKey`), and the kernel's `smbinfo keys` prints all 32 bytes. The Linux client itself only does this since mainline commit `5be7a0cef322` (May 2026, marked for stable). Its message says that before it, `sec=krb5` mounts with AES-256 failed. The tested Ubuntu 6.8 kernel behaves like the fixed code.

The first Kerberos run of the plugin showed two problems on the Wireshark side, both in the AES-256 session:
- Wireshark's `smb2_seskey_list` accepts at most 16 bytes as the session key (4.6.6 and the current source), and tshark stops when a line is longer, so even the other session was not decrypted.
- Given only the first 16 bytes, Wireshark decrypted none of the AES-256 session's 60 encrypted frames. Its `smb2_generate_decryption_keys()` treats a given key as present only if its 16-byte slot is filled; a 32-byte key sits in the other slot, so Wireshark re-derives the keys from the 16-byte session key and overwrites the correct ones.

Since version 0.8.0, the plugin leaves the session key out of the key file for such sessions. Wireshark then uses the C2S and S2C keys as given, and all 120 encrypted frames of both sessions decrypt. The `Session key` column now shows what `smbinfo keys` shows: the whole key for SMB 3.1.1 with AES-256, the first 16 bytes otherwise. The `Note` column says which. On the NTLMSSP samples the keys and the key files are the same as before the change (the public and the CCM sample: byte-identical output).

## 6. Why this entry deserves to win

- **Creativity.** The plugin reads a client that the closest published work leaves out (section 1). Its structs are in a loadable module that the kernel ISF does not describe, so it uses a second, checked ISF (3.1), refuses one from another kernel release (3.3), and finds the module's list head past Volatility's 4096-symbol limit (3.2). The ISF steps were demonstrated on `cifs.ko` and `ksmbd.ko`.
- **Usefulness.** It answers a concrete incident-response question: what moved over an encrypted share? It needs a memory image and a matching capture; in the public sample, the recovered keys decrypt all 102 encrypted frames and reveal the four files that were read or written (section 2).
- **Effort.** Thirteen sessions were recorded on three kernels, with three dialects, three ciphers and two authentication protocols. Section 4 shows each check per session, including the four signing-key mismatches. Section 5 traces four findings to source code.
- **Completeness.** The repository has the plugin, ISFs for the three tested kernels, tools to build and check others, and key files for Wireshark and tshark. Error handling was tested in nine cases (3.3). The public sample comes with its capture, ground truth and expected output (section 9).
- **Clarity of documentation.** The README has a quick start on the public sample, the source of every output column and a troubleshooting table. `tools/kdf_check.py` lets a reader repeat the key derivation check.

## 7. Limitations and threats to validity

- **One architecture.** x86-64 only; the plugin requires an Intel64 kernel layer.
- **Lab images only.** All seven images come from small, mostly idle virtual machines and were taken with AVML. The plugin has not been run on an image of a production system, where memory changes more during acquisition.
- **Few samples.** Thirteen sessions, three kernels, two distributions. The Windows server was tested with one AES-128-GCM session on Ubuntu 6.8 only.
- **Mostly not public.** Two of the thirteen sessions, those of the public sample, can be checked by others. The other six samples are not published.
- **Checks by the same project.** The KDF and signature checks are separate code, but they were written for this project. `smbinfo` and tshark are independent of it.
- **A matching ISF is required**, for the exact kernel build, and the kernel must be built with `CONFIG_KALLSYMS_ALL=y`. The plugin compares release strings. Two builds can share one (6.8.0-149 exists for Ubuntu 24.04 and 22.04), and an ISF that does not record its release only gives a warning.
- **Live sessions only.** The kernel frees and zeroes a session after its last unmount.

### Open points and future work

- **Not tested yet:** multichannel, and Kerberos against a Windows server. AES-256-CCM cannot occur, because the kernel client never offers it.
- **The Kerberos principal is not in the image's `cifs_ses`.** For a Kerberos mount the `User` column shows the mount's `username` (for example `root`), and the principal stays in the user's credential cache. `cifs_ses.cred_uid` says whose cache was used; showing it would be a small addition.
- **Multichannel signing keys.** All channels of a session share the encryption and decryption keys, so decryption is not affected, but each extra channel has its own signing key (`cifs_ses.chans[i].signkey`). The plugin reports only the session's primary signing key.
- **On-wire signing key for AES-256 sessions.** `cifs_ses` also stores the pre-authentication hash (`preauth_sha_hash`, present in the cifs ISF). From it and the session key, the plugin could also compute the `L = 128` signing key that a Samba server uses. Decryption does not need it.
- **Automatic choice of the cifs ISF.** The plugin already reads the kernel release from the image, so it could pick the matching ISF from a directory of them.
- **The in-kernel SMB server `ksmbd`** uses its own session structures. Its module ISF already builds and passes the cross-check (section 3.1); a plugin that reads its sessions should recover the server-side keys.
- **Windows kernel SMB** (the client and server drivers) is a longer-term goal.
- **Upstream reports after the contest:** the 4096-symbol limit in Volatility, the disagreement between `cifs.ko` and Samba on the AES-256 signing key (with the question which reading of MS-SMB2 3.1.4.2 is intended), and Wireshark's handling of 32-byte session keys (5.4).

## 8. Development process

I built this entry with an AI assistant, and this section says plainly who did what.

**Me (Iqbal Ilmi).**
- I chose this problem out of more than twenty candidate ideas, from a ranking that compared their novelty, feasibility and current DFIR needs.
- I found the closest prior art (FKIE) myself and decided how to position the plugin against it.
- I set the scope, the order of the features and the time boxes, and the rules for the samples: no personal data in them, and nothing published before submission.
- I approved every change to my own machine.
- I checked each feature myself, on my own Volatility installation, with a command and an expected result that `docs/DEVLOG.md` gives for it. I ran all thirteen of these verification rounds, and their results are recorded there.

**The AI assistant.**
- It did the background research, built and drove the lab VMs, and wrote the plugin, the tools, the validation scripts and this documentation, under my direction.
- It explained each part to me, so that I understand what the code does and why.

`docs/DEVLOG.md` (in Indonesian) has an entry for every change (commits that only record a verification result have none): what changed, why, how it was checked, and the result of my own verification. Mistakes are recorded there too, for example my first attempt at verification #5, which failed because my own Volatility installation did not have the Debian kernel ISF yet.

## 9. The memory sample

`2026-12-13_samba-final-2sessions`: an Ubuntu 24.04 client with two SMB3 sessions (AES-128-GCM and AES-256-GCM) to a Samba 4.19.5 server, in an isolated lab. Fictitious files were read and written over both encrypted shares. The sample contains:

- the AVML memory image, taken while both shares were mounted;
- the capture of the whole scenario;
- the ground truth from `smbinfo keys`;
- the expected plugin output;
- SHA256 hashes.

The README describes how it was recorded and what it contains. Download: [Google Drive folder](https://drive.google.com/drive/folders/1yfDQa8pd71SSisoO48EjI6pAgJ7pcsDs) (2 GB).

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
- Linux v6.8 source: `fs/smb/client/` (`cifsglob.h`, `smb2transport.c`, `smb2pdu.c`, `misc.c`, `ioctl.c`) and `kernel/module/kallsyms.c`, https://github.com/torvalds/linux/tree/v6.8; v5.15: `fs/cifs/`
- Linux commit 5be7a0cef322 (Kerberos with AES-256, May 2026): https://github.com/torvalds/linux/commit/5be7a0cef322
- Abyss-W4tcher, Volatility 3 Linux symbols: https://github.com/Abyss-W4tcher/volatility3-symbols
- dwarf2json: https://github.com/volatilityfoundation/dwarf2json
