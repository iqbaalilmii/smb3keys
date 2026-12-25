# smb3keys: both ends of SMB3 in the Linux kernel

Linux has an SMB3 client and an SMB3 server in the kernel. These three Volatility 3 plugins read both from a memory image: who was connected, which files were open, and the keys that decrypt a capture of the traffic.

| Plugin | Reads | One row per |
|---|---|---|
| `linux.ksmbd_files` | the server, `ksmbd.ko` | ksmbd file object in memory; `Status` and `Note` say whether that file was open |
| `linux.ksmbd_sessions` | the server, `ksmbd.ko` | SMB session, with its keys |
| `linux.smb3keys` | the client, `cifs.ko` (`mount -t cifs`) | SMB session, with its keys |

**Contents:** [Problem](#the-problem) · [Quick start](#quick-start) · [What was tested](#what-was-tested) · [AES-256 signing keys](#the-aes-256-signing-key-client-and-server-do-not-agree) · [Limitations](#limitations) · [Client-only example](#example-with-only-the-clients-image) · [Related work](#related-work) · [Development process](#development-process) · [License](#license) · [Reference](#reference): [installation](#installation), [usage and output](#usage-and-output), [decrypting a capture](#decrypting-a-capture), [passwords](#credentials-are-hidden-unless-you-pass---show-secrets), [how it works](#how-it-works), [troubleshooting](#troubleshooting-what-the-messages-mean), [samples](#the-memory-samples)

## The problem

A Linux file server shares files over encrypted SMB3, and an account that uses it is suspected. You have a memory image of the server and a packet capture. Which files does each client have open, and what went over the network?

The capture does not say: after the login, every message is `Encrypted SMB3`. If the server is ksmbd, `linux.lsof` does not say either. ksmbd opens files inside the kernel, so they are not in the file descriptor table of any process. On the server image of the two-machine sample below, `linux.lsof` lists none of the files that clients had open.

`linux.ksmbd_files` answers the first question:

```
Client                User     Share     Path                                Status     SessionId(LE)
[fd00:56::30]:52862   dahlia   laporan   /srv/laporan/terbuka-laporan.txt    FP_INITED  0400000000000000
192.168.100.30:54026  cempaka  gudang    /srv/gudang/terbuka-gudang.txt      FP_INITED  0300000000000000
192.168.100.30:54018  melati   keuangan  /srv/keuangan/terbuka-keuangan.txt  FP_INITED  0100000000000000
192.168.100.30:54020  kenanga  desain    /srv/desain/terbuka-desain.txt      FP_INITED  0200000000000000
```

`FP_INITED` supports the conclusion that the file was open, and all four have it. `FP_NEW` would not: that open had not finished and may still have failed. `FP_CLOSED` means that the file was being closed.

For the second question you need the keys. Both ends keep them in kernel memory while the session exists, so the image of either machine is enough: `linux.ksmbd_sessions` reads them on the server, `linux.smb3keys` on a client. With them, Wireshark decrypts the capture. In the two-machine sample, that also reveals four files that had been closed before the image was taken, which `linux.ksmbd_files` cannot show.

![Both ends of SMB3: linux.smb3keys reads the client's memory image, linux.ksmbd_sessions and linux.ksmbd_files read the server's; both sides give the same session, C2S and S2C keys, and either set lets Wireshark or tshark decrypt smb3.pcap and export eight files](docs/img/08-both-ends.png)

*The two-machine sample. The signing keys are left out: for the AES-256 session they [differ between client and server](#the-aes-256-signing-key-client-and-server-do-not-agree).*

## Quick start

You need:

- Volatility 3, release 2.28.2 or later (tested with release 2.28.2 and with framework 2.29.0 from the develop branch);
- `tshark` or Wireshark for the decryption (tested with 4.6.10);
- about 4 GB of free disk space.

The two-machine sample has images of both machines, a ksmbd server and a client with four sessions, and the capture between them. Download `smb3-two-machines-2026-12-24.tar.xz` (173 MB) from the [Google Drive folder](https://drive.google.com/drive/folders/1yfDQa8pd71SSisoO48EjI6pAgJ7pcsDs) into an empty directory, and run everything from there.

If you have the source ZIP of this repository, extract it as `smb3keys/` in that directory and skip the `git clone` line.

```bash
# 1. The plugins and the two-machine sample
git clone https://github.com/iqbaalilmii/smb3keys smb3keys
tar -xJf smb3-two-machines-2026-12-24.tar.xz
(cd two-machines && sha256sum -c SHA256SUMS)

# 2. The kernel symbols (ISF) of the two machines, from Abyss-W4tcher/volatility3-symbols
mkdir -p symbols/linux out
isf=https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download
curl -L --output-dir symbols/linux \
  -O $isf/isf-Ubuntu-amd64-6.8.0-2/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz \
  -O $isf/isf-Debian-amd64-6.1.0/Debian_6.1.0-50-amd64_6.1.176-1_amd64.json.xz
sha256sum -c << 'EOF'
44a4833980c9fde2c85a13167283fdda1e4130d44d5bfd68ca0c0a6bb061d5aa  symbols/linux/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz
549f61ecd67c72168a70792a347700819f7da41949c91dbd4323468addfc952f  symbols/linux/Debian_6.1.0-50-amd64_6.1.176-1_amd64.json.xz
EOF
```

If Volatility does not run as `vol` on your system, define it first, for example `vol() { python3 /path/to/volatility3/vol.py "$@"; }`.

```bash
# 3. Server: which files did clients have open?
vol -s symbols -p smb3keys/plugins -f two-machines/server.elf \
  linux.ksmbd_files --ksmbd-isf smb3keys/isf/ksmbd-6.8.0-149-generic.json.xz

# 4. Server: who was connected, and with which keys? --dump writes the key files to out/
vol -s symbols -p smb3keys/plugins -o out -f two-machines/server.elf \
  linux.ksmbd_sessions --ksmbd-isf smb3keys/isf/ksmbd-6.8.0-149-generic.json.xz --dump

# 5. Client: the same four sessions, seen from the other end
vol -s symbols -p smb3keys/plugins -f two-machines/client.elf \
  linux.smb3keys --cifs-isf smb3keys/isf/cifs-6.1.0-50-amd64.json.xz
```

The three commands take about three minutes together on a laptop; the first one is the slowest, because Volatility builds its symbol cache. Step 3 prints the table above. Steps 4 and 5 print the same session, C2S and S2C keys for the same session ids (columns selected and keys shortened here; the complete output is in `two-machines/expected/`):

```
SessionId(LE)     Client                User     Dialect  Cipher       Session key  C2S key    S2C key    Signing key
0300000000000000  192.168.100.30:54026  cempaka  0x0300   AES-128-CCM  37d752ee…    4bcb8675…  aa022015…  acd4ec65…
0200000000000000  192.168.100.30:54020  kenanga  0x0311   AES-256-GCM  6c91168b…    f833aa26…  66e02072…  d2228e7c…
0100000000000000  192.168.100.30:54018  melati   0x0311   AES-128-GCM  81f019a9…    cfe48da1…  cc85092e…  c47785e6…
0400000000000000  [fd00:56::30]:52862   dahlia   0x0311   AES-128-GCM  8b7b5db7…    32dda537…  95053ca4…  102191f6…
```

Only the signing key of the AES-256 session differs between the two sides; see [below](#the-aes-256-signing-key-client-and-server-do-not-agree).

```bash
# 6. The capture without the keys, and with them
tshark -r two-machines/smb3.pcap -Y smb2 | grep -c "Encrypted SMB3"
eval tshark -r two-machines/smb3.pcap $(cat out/tshark_args.txt) -Y smb2 | grep -c "Encrypted SMB3"

# 7. The files that went over the network
eval tshark -r two-machines/smb3.pcap $(cat out/tshark_args.txt) -q --export-objects smb,files
head files/*
```

Step 6 prints 180 and then 0. Step 7 recovers eight files, two per session: the one that was still open (*terbuka*) and one that was closed again (*ditutup*). The contents are fictitious, in Indonesian:

```
==> files/%5cditutup-keuangan.txt <==
FIKTIF: berkas share keuangan milik melati, dibuka lalu ditutup, nomor 7397
```

`%5c` is the URL-encoded `\` that Wireshark puts in front of exported file names.

## What was tested

**On real memory images, compared with the live system.** The keys were compared with `smbinfo keys` on the live client, with a separate key derivation, and with the authentication tag of every encrypted message in the capture.

| What | Result | Can you repeat it? |
|---|---|---|
| **Both ends.** ksmbd on Ubuntu 24.04 (6.8.0-149), client on Debian 12 (6.1.0-50); four sessions: SMB 3.1.1 with AES-128-GCM, AES-256-GCM, and AES-128-GCM over IPv6, and SMB 3.0 with AES-128-CCM | Session, C2S and S2C keys equal in both images and in `smbinfo`: 4 of 4. The four open files are listed, the four closed ones are not | Yes, with the two-machine sample above |
| **Client.** `linux.smb3keys` against Samba 4.19.5 and Windows 11, on kernels 6.8, 6.1 and 5.15, with NTLMSSP and Kerberos | Session, C2S and S2C keys correct: 13 of 13 sessions, in seven images | Two sessions, with the [client-only sample](#the-memory-samples); the others are not published |

**On a real memory image, without anything to compare the keys with.** One image of a Debian 12 server (6.1.0-50), taken after the server had stopped responding. The plugins find one session and one file. This is also the only real image with the older, linked-list form of ksmbd's connection list. It is not published.

**Only with simulated structures**, written into a real image by `tests/test_ksmbd.py` and `tests/test_unreadable.py`:

- a multichannel session (one session, two connections), for the ksmbd plugins;
- files without a connection (durable handles that wait for their client);
- several connections in one hash chain;
- damaged images (partly with random changes): fields, pages and pointers that are missing or wrong. The tests check that no false session or file appears as a real one, that nothing disappears without a warning, and that no incomplete key is shown.

**Not tested:**

- ksmbd with Kerberos, and ksmbd on other kernels than the two above;
- `linux.smb3keys` with multichannel, and with Kerberos against a Windows server;
- images of production systems. All images come from small virtual machines in a lab.

The tests pass on Volatility 2.28.2 and 2.29.0. `tests/test_ksmbd.py` needs an image that is not published. The evidence per session, and how to repeat it, is in [`docs/VALIDATION.md`](docs/VALIDATION.md).

## The AES-256 signing key: client and server do not agree

For an AES-256 session, the kernel's client and the kernel's server hold different signing keys. The client derives it with a KDF output length of `L = 256`, the server with `L = 128`, as Samba does. Only the server's key verifies the signature in the capture. MS-SMB2 sets `L` from the cipher and makes no exception for the 128-bit signing key, so the text supports the client's reading; which one is intended is an open question.

The plugins show what is in memory, and `linux.smb3keys` adds a note. It does not affect the decryption, which needs only the C2S and S2C keys. The sources and the measurements are in [`docs/VALIDATION.md`](docs/VALIDATION.md#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree).

## Limitations

What the output does **not** show:

- **An open file is not proof that it was read, copied or stolen.** A row of `linux.ksmbd_files` supports the conclusion that a client had the file open over this session when the image was taken only if its status is `FP_INITED` and `Note` reports no problem. What was read or written can only come from the decrypted capture.
- **No rows is not proof of no SMB activity.** Closed files and ended sessions are no longer in the lists the plugins read.
- **`User` is the account, not the person.** For a Kerberos mount, `linux.smb3keys` can show the local user (for example `root`) instead of the principal.
- **`Cipher` is what was negotiated.** It does not show by itself that the traffic was encrypted.

What the plugins do not cover:

- **ksmbd is not the usual SMB server on Linux.** Most Linux file servers run Samba (`smbd`), a userland program that these plugins do not read; ksmbd has to be set up on purpose. The client side is different: `cifs.ko` is behind every `mount -t cifs`.
- **x86-64 only**, and the kernel must be built with `CONFIG_KALLSYMS_ALL=y`, as the tested Ubuntu and Debian kernels are.
- **They need an ISF of the module for the exact kernel build.** Building one needs the distribution's kernel debug package ([`isf/README.md`](isf/README.md)).
- **An overwritten key looks like a real one.** If random bytes replaced a key in memory, the image alone cannot show it. The key then does not decrypt the capture.
- **In damaged memory, a user or share name can be cut short without a mark**, because the text ends at the first byte that is not valid UTF-8.
- **For a multichannel session**, `linux.ksmbd_sessions` shows one of its connections only.

The reasons and the kernel sources are in [Limitations in detail](#limitations-in-detail), and the [write-up](docs/WRITEUP.md#interpreting-the-output) says for every column what it supports and what it does not.

## Example with only the client's image

The server is often out of reach, for example a NAS or a Windows machine. Then the image of the Linux client is enough. The pictures are from the client-only sample, a client with two sessions to a Samba server ([commands](docs/DEMO.md)).

![Overview: the capture smb3.pcap is encrypted; linux.smb3keys reads the SMB3 keys from the client's memory image; with them, Wireshark or tshark exports the four files](docs/img/05-overview.png)

**Without the keys**, the capture shows that something was transferred, but not what:

![tshark output for frames 87 to 97, 108 and 121: every line says only "Encrypted SMB3"](docs/img/01-encrypted.png)

**The plugin** finds the two sessions in the memory image (some columns are hidden here to fit the picture):

![linux.smb3keys output: two sessions of labuser to 192.168.100.20, shares labshare256 (AES-256-GCM) and labshare (AES-128-GCM), with their session keys](docs/img/02-plugin.png)

**The same frames with those keys**: every command and file name is readable.

![tshark output for the same frames, now "Decrypted SMB3": secret.txt and secret256.txt are read, stolen.txt and stolen256.txt are written](docs/img/03-decrypted.png)

**The files themselves**, exported from the capture (fictitious lab data, in Indonesian):

![Contents of the four exported files: secret.txt, secret256.txt, stolen.txt and stolen256.txt](docs/img/04-files.png)

## Related work

I found no public tool that reads the sessions or open files of ksmbd from a memory image (last searched on 24 December 2026).

- **FKIE `encrypted-smb-forensics`**: Gadde & Hilgert, *Forensic Analysis of Encrypted SMB Traffic: Decryption, Client Identification and Event Reconstruction*, IMF 2026 ([repository](https://github.com/fkie-cad/encrypted-smb-forensics), DOI [10.1145/3848131](https://dl.acm.org/doi/10.1145/3848131)). Their `windows.smbkeys` recovers NTLM session keys from LSASS, and their `linux.smbkeys` recovers keys from userland Samba (`smbclient`, `smbd`) with a talloc-based scan. Their `docs/key-recovery.md` states that the kernel client `cifs.ko` is not in scope and points to `smbinfo` for kernel mounts. On a kernel-client memory image (our private sample), their `linux.smbkeys` reports no session in either of its modes, as its documentation says it should, while `linux.smb3keys` reports the session. The two tools are complementary: theirs covers userland Samba and Windows, these plugins cover the Linux kernel client and the kernel server.
- **Aurélien Aptel (SUSE), 2017**: a gdb script that reads `cifs.ko` session keys through `/proc/kcore` on a live system, with hard-coded offsets ([samba-technical, 24 May 2017](https://lists.samba.org/archive/samba-technical/2017-May/120755.html)). The same work added `CONFIG_CIFS_DEBUG_DUMP_KEYS` to the kernel, which makes it log the keys; it is a debugging option and is not set in the tested Ubuntu kernel.
- **`smbinfo keys`** (cifs-utils) with the ioctls `CIFS_DUMP_KEY` and `CIFS_DUMP_FULL_KEY`: the standard way to get the keys from a live client. It needs root on the running system, and the share must still be mounted.
- **Wireshark's SMB2 decryption** (`smb2_seskey_list`) and the Samba wiki page [Wireshark Decryption](https://wiki.samba.org/index.php/Wireshark_Decryption) describe the key formats the plugin writes.
- **[XFRM Inspector](https://github.com/monkeywave/XFRM-Inspector/)** (D. Baier) extracts IPsec keys and security associations from the kernel's XFRM subsystem, so that captured ESP traffic can be decrypted. It takes the same memory-to-network approach for IPsec; here the protocol is SMB3, and the structs are in kernel modules.

## Development process

I developed these plugins with AI assistants. I chose the problem, set the scope and the acceptance criteria, and made the final decisions. The assistants wrote the code and drafted the documentation. I ran [fourteen verification rounds](docs/VALIDATION.md#verification-rounds) on my own Volatility installation: thirteen of `linux.smb3keys` and one of all three plugins. The tests with damaged images and simulated structures were run by the assistants. The [write-up](docs/WRITEUP.md#8-development-process) has the details.

## License

BSD-2-Clause-Patent; see [`LICENSE`](LICENSE). Copyright (c) 2026 Iqbal Ilmi (4Better).

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

This is the license that the Volatility Software License 1.0 (section *Contributing*) applies to code contributed to the Volatility Foundation.

### Third-party components

**`isf/*.json.xz`: Submitted on behalf of a third-party: the Linux kernel developers.** These files are not original work of this project, and the donation line above does not cover them. They are type layouts (names, sizes, offsets, enum values; no code and no symbols) that dwarf2json 0.9.0 extracted from the debug information of `cifs.ko` and `ksmbd.ko` in these packages:

| ISF | Distribution package | Version |
|---|---|---|
| `cifs-6.8.0-149-generic`, `ksmbd-6.8.0-149-generic` | Ubuntu `linux-image-unsigned-6.8.0-149-generic-dbgsym` | 6.8.0-149.149 |
| `cifs-5.15.0-204-generic` | Ubuntu `linux-image-unsigned-5.15.0-204-generic-dbgsym` | 5.15.0-204.214 |
| `cifs-6.1.0-50-amd64` | Debian `linux-image-6.1.0-50-amd64-dbg` | 6.1.176-1 |

The Linux kernel is licensed under GPL-2.0 (with the syscall note); the SMB client sources checked for this project carry `SPDX-License-Identifier: LGPL-2.1`, and the ksmbd sources `GPL-2.0-or-later`. Hashes are in [`isf/README.md`](isf/README.md), and `tools/make_module_isf.sh` rebuilds the files from the packages.

Used, but not included in this repository:

- **Volatility 3** and **dwarf2json** (Volatility Software License 1.0). The plugins import Volatility 3; dwarf2json is a separate program.
- **tshark / Wireshark**, a separate program, and the Python package **`cryptography`** (Apache-2.0 OR BSD-3-Clause), both needed only by some tools and for decryption.

The `Auth` column follows the logic of the kernel's `smb2_select_sectype()`, and the constants come from the kernel's SMB client and server headers. `tools/kdf_check.py` implements the key derivation of Microsoft's [MS-SMB2]; its notice says that Microsoft has patents that might cover implementations. Product names are trademarks of their owners.

---

## Reference

### Installation

The plugins are three files in `plugins/linux/`: `smb3keys.py`, `ksmbd_sessions.py` and `ksmbd_files.py`. The ksmbd plugins use code of the other files, so keep them together. Either:

- pass the repository's `plugins` directory with `-p`, as in the Quick start; or
- copy or symlink the three files into `volatility3/plugins/linux/` of your Volatility 3 installation, and leave out `-p`.

Each plugin needs two symbol tables (ISF files):

| ISF | Describes | Where to get it | How Volatility finds it |
|---|---|---|---|
| kernel ISF | `vmlinux` types and symbols | [Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols), or dwarf2json on the kernel's debug `vmlinux` | by banner: put it in `volatility3/symbols/linux/`, or pass the directory that contains `linux/` with `-s` |
| cifs ISF | types of the `cifs.ko` module | `isf/` for the tested kernels; `tools/make_cifs_isf.sh` for other kernels, tested with Ubuntu and Debian packages (check it with `tools/check_module_isf.py`) | always passed with `--cifs-isf` |
| ksmbd ISF | types of the `ksmbd.ko` module | `isf/` for Ubuntu 6.8.0-149; `tools/make_module_isf.sh ksmbd <kernel release> …` for other kernels | always passed with `--ksmbd-isf` |

The **kernel** ISF is found by Volatility itself, by banner. Put it in Volatility's `symbols/linux/` directory, or pass the directory that contains `linux/` with `-s` (for example `vol -s symbols …`; `-s` adds to the default symbol directories). If it is missing, Volatility stops before the plugin runs, with `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` / `…symbol_table_name`. The **module** ISF is always passed explicitly.

### Usage and output

#### Server: `linux.ksmbd_files` and `linux.ksmbd_sessions`

```
vol [-s <symbol dir>] [-p <plugin dir>] -f <memory image> linux.ksmbd_files --ksmbd-isf <ksmbd ISF>
vol [-s <symbol dir>] [-p <plugin dir>] [-o <output dir>] -f <memory image> linux.ksmbd_sessions --ksmbd-isf <ksmbd ISF> [--dump]
```

| Column of `linux.ksmbd_files` | Read from | Meaning |
|---|---|---|
| `Client` | `ksmbd_conn.peer_addr` | address and port of the client |
| `User` | `ksmbd_user.name` | account of the session |
| `Share` | `ksmbd_share_config.name` | share the file was opened through |
| `Path` | `ksmbd_file.filp`, `ksmbd_share_config.path` | path on the server. A directory that a client has open is listed too |
| `Status` | `ksmbd_file.f_state` | `FP_NEW`: being opened; `FP_INITED`: open; `FP_CLOSED`: being closed |
| `SessionId(LE)` | `ksmbd_session.id` | session that holds the file, to match with `linux.ksmbd_sessions` and the capture |
| `Note` | | damage; more than one session that holds the file (then `SessionId(LE)` is not shown); or a file without connection and share, possibly a durable handle |

`linux.ksmbd_sessions` has the columns `SessionId(LE)`, `Client`, `User`, `Status`, `Dialect`, `Cipher`, the four keys and `Note`, with the same meaning as below. `--dump` writes the same key files as `linux.smb3keys`. ksmbd has no cleartext password, only a hash of it (`ksmbd_user.passkey`), and the plugins never read that.

#### Client: `linux.smb3keys`

```
vol [-s <symbol dir>] [-p <plugin dir>] [-o <output dir>] -f <memory image> \
    linux.smb3keys.Smb3Keys --cifs-isf <cifs ISF> [--dump] [--show-secrets]
```

| Option | Meaning |
|---|---|
| `--cifs-isf` | ISF of `cifs.ko` built for the exact kernel of the memory image (required) |
| `--dump` | also write `smb2_seskey_list` and `tshark_args.txt` to the output directory (`-o`, which must exist) |
| `--show-secrets` | show the cleartext password of password-authenticated sessions (hidden by default) |

| Column | Read from | Meaning |
|---|---|---|
| `SessionId(LE)` | `cifs_ses.Suid` | SMB session id as the 8 bytes appear on the wire (little-endian), which is the form Wireshark's key table expects. Wireshark's packet details show the same session as a number: `8e3747fa00000000` is `Session Id: 0x00000000fa47378e`. |
| `Server` | `cifs_ses.ip_addr` | server address |
| `User` | `cifs_ses.domainName`, `cifs_ses.user_name` | `DOMAIN\user`, or `user` when there is no domain. For a Kerberos mount this is the mount's `username` (mount.cifs fills in the local user, for example `root`), not the Kerberos principal: `cifs_ses` does not store the principal, which stays in the user's credential cache |
| `Password` | `cifs_ses.password` | `hidden` unless `--show-secrets` is given |
| `Auth` | `cifs_ses.sectype`, server flags, `global_secflags` | authentication the kernel actually used (`RawNTLMSSP`, `Kerberos`), computed the same way as the kernel's `smb2_select_sectype()` |
| `Status` | `cifs_ses.ses_status` (`status` on older kernels) | for example `SES_GOOD`, an established session; `CifsGood` on kernels whose member is still called `status`, such as Ubuntu's 5.15 |
| `Shares` | `cifs_tcon.tree_name` (`treeName` on older kernels) | every share mounted over this session |
| `Dialect` | `TCP_Server_Info.dialect` | `0x0300`, `0x0302`, `0x0311` are SMB 3.0, 3.0.2, 3.1.1 |
| `Cipher` | `TCP_Server_Info.cipher_type` | negotiated cipher; `none (0x0)` when no cipher was negotiated |
| `Session key` | `cifs_ses.auth_key` | the session key as `smbinfo keys` reports it: the 16-byte `Session.SessionKey` of MS-SMB2, or, for SMB 3.1.1 with AES-256, the whole authentication key (`FullSessionKey`, 32 bytes with Kerberos). Wireshark can derive the other keys from a 16-byte session key if the capture contains the login |
| `C2S key` | `cifs_ses.smb3encryptionkey` | key of client-to-server messages (the client encrypts with it): 16 bytes for AES-128, 32 for AES-256 |
| `S2C key` | `cifs_ses.smb3decryptionkey` | key of server-to-client messages |
| `Signing key` | `cifs_ses.smb3signingkey` | as stored in memory; see the `Note` for AES-256 sessions |
| `Note` | | notes on a Kerberos key longer than 16 bytes and on the AES-256 signing key, a warning that the values are implausible, or `unreadable in this memory image: …` with the names of the columns that could not be read |

Add `-r pretty` for aligned columns.

### Decrypting a capture

#### Two ways to give Wireshark the keys

`linux.smb3keys` and `linux.ksmbd_sessions` print both the **derived keys** and the **session key** of every session. Wireshark accepts either. Use *Edit → Preferences → Protocols → SMB2 → Secret session keys for decryption*, or `tshark -o "uat:smb2_seskey_list:<SessionId>,<SessionKey>,<S2C>,<C2S>"`.

| Path | What you enter | When it works |
|---|---|---|
| **Derived keys** | `SessionId`, empty session key, `S2C key`, `C2S key` | Always, even if the capture starts **after** the login: no handshake needed. |
| **Session key** | `SessionId`, `Session key`, empty S2C/C2S | Only if the capture contains the **NEGOTIATE and SESSION_SETUP** exchange of that session. For SMB 3.1.1, Wireshark needs those packets to compute the pre-authentication hash and derive the keys itself. Not for Kerberos sessions with AES-256: Wireshark accepts at most 16 bytes there, and these sessions derive their keys from 32. |

Both paths were tested on the client-only sample (AES-128-GCM and AES-256-GCM against Samba 4.19.5), the private sample (AES-128-GCM against Windows 11 build 26100) and a Debian sample (AES-128-GCM). Each path decrypted the same packets, and each session's keys decrypt only that session's TCP stream.

#### `--dump`: key files for Wireshark and tshark

With `--dump`, `linux.smb3keys` and `linux.ksmbd_sessions` also write two files to the Volatility output directory (`-o <dir>`):

| File | Content | Use |
|---|---|---|
| `smb2_seskey_list` | one line per session: `SessionId,SessionKey,S2C,C2S` (bare hex, no quotes) | copy into your Wireshark profile directory (Linux: `~/.config/wireshark/`), or import it in *Preferences → Protocols → SMB2 → Secret session keys* |
| `tshark_args.txt` | one `-o "uat:smb2_seskey_list:…"` per session | `eval tshark -r capture.pcap $(cat tshark_args.txt)` |

Each line carries both the session key and the derived keys, so the same file works for both decryption paths above. The one exception is a Kerberos session with AES-256, whose session key is the 32-byte `FullSessionKey`: its line leaves the session key empty. Wireshark (4.6.6, and the current source) rejects a session key longer than 16 bytes, and tshark then stops before reading the capture (exit status 1). With the first 16 bytes instead, Wireshark re-derives the AES-256 keys from them and overwrites the given ones: 0 of the session's 60 encrypted frames decrypt. Without a session key it uses the derived keys as given: 60 of 60. **Passwords are never written to these files**, even with `--show-secrets`.

```
mkdir -p out
vol -o out -f memory.lime linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz --dump
eval tshark -r smb3.pcap $(cat out/tshark_args.txt) -Y smb2
```

`eval` is needed because `tshark_args.txt` contains quoted arguments.

### Credentials are hidden unless you pass `--show-secrets`

For sessions authenticated with a password (NTLMSSP), `cifs.ko` keeps the mount password in cleartext in `cifs_ses.password`, so that it can re-authenticate after a reconnect. The plugin can read it, but by default the `Password` column only shows `hidden`:

```
vol ... linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz                  # Password: hidden
vol ... linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz --show-secrets   # Password: cleartext
```

Why a separate flag? Plugin output is routinely pasted into incident reports, tickets and chat. Session keys only unlock traffic that was already captured. A cleartext password is a **live credential**: it often still works on the file server and elsewhere (password reuse) after the incident. Revealing it should be a deliberate decision, not a side effect of running the plugin.

### How it works

**The server.** Both ksmbd plugins start at two lists of `ksmbd.ko`, and compare them:

```
kernel module list
 └─ module "ksmbd" ── its own symbol table in memory
      conn_list ──> ksmbd_conn        one per TCP connection: peer_addr, dialect, cipher_type
                     └─ sessions ──> ksmbd_session   one per SMB session: id, user, sess_key, the derived keys
                                      ├─ tree_conns ──> ksmbd_tree_connect ──> ksmbd_share_config   shares
                                      └─ file_table ──> ksmbd_file   one per open file: filp, tcon, f_state
      sessions_table ──> ksmbd_session   every session a second time
      global_ft ──> ksmbd_file           every open file a second time
```

If one of the two paths is damaged, sessions and files can still be found through the other, and the plugin warns that something may be missing. `conn_list` was a linked list up to Linux 6.17 and is a hash table since 6.18 and in Ubuntu's 6.8.0-149; the plugins take the form from the ISF. One change stays invisible: a field that changes to another valid value, for example the status of a file.

**The client.** `linux.smb3keys` walks the session list of `cifs.ko`:

```
kernel module list
 └─ module "cifs" ── its own symbol table in memory ──> address of cifs_tcp_ses_list
      cifs_tcp_ses_list ──> TCP_Server_Info   one per TCP connection: dialect, cipher_type
                             └─ smb_ses_list ──> cifs_ses   one per SMB session: Suid, ip_addr, user_name,
                                                 │          auth_key, smb3encryptionkey, smb3decryptionkey,
                                                 │          smb3signingkey, ses_status
                                                 └─ tcon_list ──> cifs_tcon   one per mounted share: tree_name
```

These points are about `linux.smb3keys`; points 1 to 3, 5 and 6 hold for the ksmbd plugins too, with `ksmbd.ko` instead of `cifs.ko`.

1. **The types come from a second ISF.** `cifs.ko` is a loadable module, so its structs (`TCP_Server_Info`, `cifs_ses`, `cifs_tcon`) are not in the kernel ISF. `tools/make_cifs_isf.sh` builds an ISF for them from the distribution's kernel debug package (dwarf2json `--elf-types`). The kernel ISF still provides `list_head` and the module structures.
2. **The list head is a static variable inside the module.** The plugin finds the `cifs` module in the kernel's module list (Volatility's Linux module utilities) and looks up `cifs_tcp_ses_list` in the module's own symbol table in memory. Volatility's `module.get_symbol()` stops after 4096 symbols and logs that only at debug level (release 2.28.2 and develop, December 2026). In the client-only sample, `cifs.ko` has 6950 symbols at runtime and `cifs_tcp_ses_list` is at index 5286, so `get_symbol()` returns nothing for it. The plugin therefore walks `module.get_symbols()` itself. The kernel keeps data symbols such as `cifs_tcp_ses_list` in a module's runtime symbol table only when it is built with `CONFIG_KALLSYMS_ALL=y`; the tested Ubuntu and Debian kernels are.
3. **The ISF is checked before any session is read.** It must define every type and member the plugin reads. `make_cifs_isf.sh` names its input `cifs-<kernel release>.ko`, and dwarf2json records that name in the ISF. The plugin compares that release with `init_uts_ns.name.release` of the image, and refuses to run if they differ, because offsets move between kernel builds (see the table in [`isf/README.md`](isf/README.md#why-the-isf-must-match-the-kernel-build)).
4. **Each session is checked for plausibility**: a known dialect, a known cipher id, a non-zero session id, a valid server address, and known status and authentication values. Otherwise the `Note` column says the values are implausible, a warning is logged, and the session is not written to the key files.
5. **Key lengths follow the negotiated cipher.** The encryption keys are 16 bytes for AES-128-CCM/GCM and 32 bytes for AES-256-CCM/GCM. A key is shown and written to the key files only if all of its bytes were read and they are not all zero, and a session key only if it has one of the two lengths the kernel stores (16 or 32 bytes). The session key is the first 16 bytes of `auth_key`, or all `auth_key.len` bytes for SMB 3.1.1 with AES-256, the same as `smbinfo keys` reports.
6. **Missing memory does not hide a session.** Every field is read on its own: one that cannot be read is shown as `-` (or `<unreadable>` inside `User` and `Shares`) and named in the `Note` column and in a warning.
7. **Damaged lists neither hide nor invent sessions.** Volatility's `list_head.to_list()` ends without a message at an entry it cannot read, and follows a wrong pointer. The plugin therefore accepts an entry only if it points back to the one it came from. If a list does not lead back to its head, the plugin also walks it backwards, and warns that sessions may be missing.

The plugins only read memory. They write files only with `--dump`, through Volatility's file handler (`-o`).

### Limitations in detail

The points about sessions and keys are for `linux.smb3keys`, unless they name ksmbd.

- **x86-64 only.** The plugin requires an Intel64 kernel layer.
- **The kernel must be built with `CONFIG_KALLSYMS_ALL=y`.** Without it, the kernel drops the module's data symbols, including `cifs_tcp_ses_list`, from the module's symbol table after loading (`is_core_symbol()` in `kernel/module/kallsyms.c`), and the plugin reports that the list was not found.
- **It needs the cifs ISF of the exact kernel build**, and building one needs the distribution's kernel debug package (or a `cifs.ko` with debug info).
- **Only sessions that exist at acquisition time.** When the last mount of a session goes away, the kernel frees the session in `sesInfoFree()` with `kfree_sensitive()`, which zeroes the memory, keys included.
- **Tested:** SMB 3.0, 3.0.2 and 3.1.1, NTLMSSP (password) and Kerberos (`sec=krb5`, Samba 4.19.5 AD DC, `aes256-cts-hmac-sha1-96` tickets) authentication, AES-128-CCM, AES-128-GCM and AES-256-GCM, sealed mounts, Samba 4.19.5 and Windows 11 (build 26100) servers. **Not tested yet:** multichannel, and Kerberos against a Windows server. AES-256-CCM does not occur: the kernel client never offers it (`build_encrypt_ctxt()` in `fs/smb/client/smb2pdu.c` offers AES-128-GCM and AES-128-CCM, and AES-256-GCM when it is enabled).
- **Kerberos with AES-256 needs a recent kernel fix.** Mainline commit `5be7a0cef322` (May 2026, marked for stable) makes the client derive the AES-256 keys from the 32-byte `FullSessionKey`. Its message says that without it, mounts with `sec=krb5` and `require_gcm_256` failed, so such kernels have no session to recover. The tested Ubuntu 6.8.0-149 kernel behaves like the fixed code: the mount works, `smbinfo keys` prints a 32-byte session key, and the keys equal the KDF over all 32 bytes.
- **Multichannel:** all channels of a session share the encryption and decryption keys, so decryption is not affected, but each extra channel has its own signing key (`cifs_ses.chans[i].signkey`, per the comment in `generate_smb3signingkey()`). The plugin reports the session's primary signing key only.
- **The signing key of AES-256 sessions** is reported as it is in memory. It does not verify the signatures of a Samba 4.19.5 server, which derives that key differently (see [`docs/VALIDATION.md`](docs/VALIDATION.md#signing-key-of-aes-256-sessions-the-kernel-and-samba-disagree)). Decryption does not need it.
- **A wrong value in intact memory is not always visible.** The image alone cannot show that a key or a session ID was overwritten with other non-zero bytes, or that a field changed to another valid value. Decrypting the capture shows it.
- **Out of scope:** userland SMB clients and servers (`smbclient`, `smbd`; see FKIE's `linux.smbkeys`).

### Troubleshooting: what the messages mean

The messages below are from `linux.smb3keys`. The ksmbd plugins make the same checks of the `--ksmbd-isf` file and print the same kind of messages, with `ksmbd` instead of `cifs`. All three refuse an ISF that was built for a different kernel release than the one found in the image. An ISF that does not record its release only gives a warning, and the same release does not guarantee the same build.

| Message | Meaning | What to do |
|---|---|---|
| `ERROR: --cifs-isf is not a usable cifs.ko ISF: missing …` | The file is not an ISF of `cifs.ko` (for example the vmlinux ISF was passed). | Build the cifs ISF with `tools/make_cifs_isf.sh`. |
| `ERROR: The cifs ISF matches kernel <release>, but its cifs.ko lacks members this plugin reads: …` | The ISF is right, but this `cifs.ko` version names a member differently from every version the plugin knows (the plugin already handles the renames between 5.15 and 6.8). | Please report it with the kernel release and the member names from the message. |
| `ERROR: The cifs ISF was built for kernel X, but this memory image runs kernel Y …` | The ISF comes from another kernel build. Struct offsets differ between builds, so the keys would be wrong. | Build the ISF for kernel `Y` (the message prints the exact command). |
| `WARNING: The cifs ISF does not record which kernel it was built for …` | The ISF was not made by the current `make_cifs_isf.sh`, so the plugin cannot compare kernel releases. It still runs, with plausibility checks only. | Rebuild with `tools/make_cifs_isf.sh` to get the release check. |
| `WARNING: Session at … has implausible values …` and `Note: implausible values …` | A session has an unknown dialect, an unknown cipher id, or SessionId 0, which usually means the ISF layout does not match the kernel; or its server address, status or authentication type is not valid, which means the session is damaged in the image. | Do not use those keys; they are not in the key files. Check the ISF. |
| `WARNING: Session at …: only zeros in this memory image, not shown: …` | The memory of this key contains only zeros, for example because the page was lost during acquisition. | Use the other keys of the session. |
| `WARNING: cifs.ko is not loaded in this memory image …` | No kernel SMB client in this image. | Nothing to recover. Userland SMB clients (`smbclient`, `smbd`) are out of scope (see FKIE `linux.smbkeys`). |
| `WARNING: cifs.ko is loaded but has no SMB sessions …` | The module is loaded, but there was no active kernel SMB mount when memory was acquired. | Nothing to recover. Keys are freed when the last mount of a session is unmounted. |
| `WARNING: cifs.ko is loaded, but cifs_tcp_ses_list was not found …` | The module's symbol table in memory is missing or unreadable. | Check that the kernel has `CONFIG_KALLSYMS_ALL=y` and that the module's memory was acquired (smear, paged-out data). |
| `WARNING: global_secflags not found; assuming the kernel default` (or `global_secflags is unreadable; …`) | The `cifs.ko` variable `global_secflags` was not found in the module's symbol table, or its memory is missing. The plugin only uses it to compute the `Auth` column. | The keys are not affected; only `Auth` may be wrong for sessions that did not request an authentication type. |
| `WARNING: cipher … needs … key bytes but the cifs_ses field holds only …; not showing incomplete keys` | The negotiated cipher needs longer keys than the key field of the ISF can hold. A kernel that negotiates AES-256 has 32-byte key fields. | Check that the ISF matches the kernel. |
| `WARNING: Session at …: unreadable in this memory image: …` | These fields of the session are in memory that the image does not contain. | Use the other columns; they were read completely. |
| `WARNING: The SMB server list … is damaged …` or `The session list … is damaged …` | A list in the kernel is broken in the image (a missing page, or a pointer that changed during acquisition). | The sessions shown are usable, but others may be missing. |
| `WARNING: cifs.ko was not found, but the kernel's module list is damaged …` | The module list is broken in the image, so `cifs.ko` may have been loaded. | Nothing can be recovered with this plugin from this image. |
| `WARNING: --dump: the session at … is not in the key file …` | Its values are implausible, or its session id or all of its keys are unreadable. | See the `Note` column. |
| `WARNING: --dump: no SMB sessions found, no key files written` (or `no usable keys, …`) | `--dump` was given, but there was no session, or no session with a readable id and key. | See the warning printed before it. |
| `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` and `…kernel.symbol_table_name` | Volatility found no kernel ISF whose banner matches the image. This happens before the plugin runs. | Put the kernel ISF in `symbols/linux/`, or pass the directory that contains `linux/` with `-s` (see *Installation*). |
| `FileNotFoundError: Non-existent file … passed to URIRequirement` (traceback) | The `--cifs-isf` path does not exist. This message comes from the Volatility command line itself, before the plugin runs. | Fix the path. |
| `vol: error: The output directory specified does not exist` | `-o` points to a directory that does not exist yet. | Create it first (`mkdir -p`). |

How the release check works: `tools/make_cifs_isf.sh` names its input `cifs-<kernel release>.ko`, and dwarf2json stores that file name in the ISF (`metadata.linux.types[].name`). The plugin compares that release with `init_uts_ns.name.release` (`uname -r`) of the memory image. The ISF stays a standard, schema-valid ISF.

### The memory samples

Both are in the [Google Drive folder](https://drive.google.com/drive/folders/1yfDQa8pd71SSisoO48EjI6pAgJ7pcsDs).

**Two-machine sample:** `smb3-two-machines-2026-12-24.tar.xz` (173 MB, 3.3 GB unpacked; SHA256 `4f017bb68ea9c2c73d600a8b950beb2815cbc3e0f4981a8db6dc0df3741032be`), recorded on 24 December 2026 in an isolated VirtualBox host-only lab. It holds the images of the server and the client, the capture, the ground truth, the expected output and a guide (`README.md`) that describes the scenario and what else is in the images.

**Client-only sample:** `2026-12-13_samba-final-2sessions`, recorded on 13 Dec 2026 in an isolated VirtualBox host-only lab:

- **Client:** Ubuntu 24.04.5, kernel 6.8.0-149-generic, `cifs.ko`. **Server:** Samba 4.19.5 in a second VM.
- **Two sessions on two TCP connections:** `labshare` mounted with `vers=3.1.1,seal` (AES-128-GCM), and `labshare256` with `vers=3.1.1,seal,nosharesock` after `require_gcm_256` was switched on (AES-256-GCM).
- **Scenario:** read `secret.txt` and `secret256.txt`, write `stolen.txt` and `stolen256.txt` (fictitious data), all over the encrypted shares.
- **Ground truth and acquisition:** `smbinfo keys <file>` on both shares, then a memory image with AVML v0.21.0 while both shares were still mounted. The capture is a tcpdump of TCP/445 for the whole scenario.

| File | Content | SHA256 |
|---|---|---|
| `smb3-client.lime` | AVML memory image of the client | `1cf80614c1f8df5e03f6b46e89919ef05b6bfe4b0a29e1798c07d9c0c0a676d7` |
| `smb3.pcap` | capture of TCP/445, from NEGOTIATE onward (136 frames) | `563c828e090d8a72a64a30e2b85bd9fbe3fa75a9e5fa743eb8ada5e9c26d7536` |
| `ground_truth_keys.txt` | `smbinfo keys` output and `/proc/fs/cifs/DebugData` | `a91ef95abd6d889557c90b32b35f7d66fc085fc49cdb99daf6c1998153dde4b8` |

The image is 2 GB. [`docs/DEMO.md`](docs/DEMO.md) shows how to use the client-only sample.

The account `labuser` and its password are lab-only dummies, and the Samba account has been deleted from the lab server. The image contains traces of the lab's own SSH control sessions and a private (RFC 1918) gateway address of the lab's NAT network. Scans of the image for the host machine's name, user name and LAN addresses found no text matches; the only binary matches were bytes of kernel pointers.
