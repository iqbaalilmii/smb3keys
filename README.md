# linux.smb3keys

A Volatility 3 plugin that recovers the SMB3 keys of the **Linux kernel SMB client** (`cifs.ko`) from a memory image, so that the encrypted SMB3 traffic of those sessions can be decrypted in Wireshark.

When Linux mounts a share with SMB3 encryption (`mount -t cifs -o seal`, or a server that requires encryption), a packet capture only shows `Encrypted SMB3`. File names, file contents and even the commands are hidden. The keys stay in kernel memory for as long as the share is mounted. `linux.smb3keys` walks `cifs.ko`'s own session list in a memory image and prints, for every SMB session, the keys Wireshark needs, together with the server, user and shares of that session.

![Overview: the capture smb3.pcap is encrypted; linux.smb3keys reads the SMB3 keys from the client's memory image; with them, Wireshark or tshark exports the four files](docs/img/05-overview.png)

*The capture is encrypted, but the keys are still in the client's memory.*

The screenshots below are from the public sample.

**Without the keys**, the capture shows that something was transferred, but not what:

![tshark output for frames 87 to 97, 108 and 121: every line says only "Encrypted SMB3"](docs/img/01-encrypted.png)

**The plugin** finds the two SMB sessions in the memory image (some columns are hidden here to fit the picture; the full output also has the C2S, S2C and signing keys):

![linux.smb3keys output: two sessions of labuser to 192.168.100.20, shares labshare256 (AES-256-GCM) and labshare (AES-128-GCM), with their session keys](docs/img/02-plugin.png)

**The same frames with those keys**: every command and file name is readable.

![tshark output for the same frames, now "Decrypted SMB3": secret.txt and secret256.txt are read, stolen.txt and stolen256.txt are written](docs/img/03-decrypted.png)

**The files themselves**, exported from the capture (fictitious lab data, in Indonesian):

![Contents of the four exported files: secret.txt, secret256.txt, stolen.txt and stolen256.txt](docs/img/04-files.png)

The commands are in the [Quick start](#quick-start-with-the-public-sample).

Tested on Ubuntu 24.04 (kernel 6.8.0-149-generic), Ubuntu 22.04 (5.15.0-204-generic) and Debian 12 (6.1.0-50-amd64), x86-64, Volatility 3 release 2.28.2 and framework 2.29.0 (develop), against Samba 4.19.5 and Windows 11 servers. A public memory sample with the matching capture and ground truth is available (see [The memory sample](#the-memory-sample)).

## Contents

- [Why this plugin](#why-this-plugin)
- [Quick start with the public sample](#quick-start-with-the-public-sample)
- [Installation](#installation)
- [Usage and output](#usage-and-output)
- [Decrypting a capture](#decrypting-a-capture)
- [Credentials are hidden unless you pass `--show-secrets`](#credentials-are-hidden-unless-you-pass---show-secrets)
- [How it works](#how-it-works)
- [Tested kernels, and building the ISF for another kernel](#tested-kernels-and-building-the-isf-for-another-kernel)
- [Reusing the approach for other kernel modules](#reusing-the-approach-for-other-kernel-modules)
- [Limitations](#limitations)
- [Troubleshooting: what the messages mean](#troubleshooting-what-the-messages-mean)
- [Validation](#validation)
- [The memory sample](#the-memory-sample)
- [Related work](#related-work)
- [Development process](#development-process)
- [License](#license)
- [Third-party components](#third-party-components)

## Why this plugin

SMB3 encryption protects file names, file contents and commands on the wire. In an investigation, that means you can see that a Linux host moved data over SMB, but not what it moved.

As far as we know, no public tool recovered the keys of the Linux kernel client from a memory image before this plugin. The known ways read them on the **live** machine:

- `smbinfo keys <file>` (cifs-utils) asks `cifs.ko` for the keys through an ioctl. It needs root on the running system, and the share must still be mounted.
- In 2017, Aurélien Aptel published a gdb script that reads the keys through `/proc/kcore` on a running system, with hard-coded struct offsets.
- The kernel option `CONFIG_CIFS_DEBUG_DUMP_KEYS` makes the kernel log the keys. It is a debugging option, and it is not set in the tested Ubuntu kernel.

None of these works on a memory image after the fact. The closest offline work, FKIE's `encrypted-smb-forensics` (Gadde & Hilgert, IMF 2026), recovers SMB keys from userland Samba (`smbclient`, `smbd`) and from Windows LSASS. Its documentation states that the kernel client `cifs.ko` is out of scope. `linux.smb3keys` covers exactly that remaining piece: the Linux kernel client, offline, from a memory image.

## Quick start with the public sample

You need Volatility 3 (release 2.28.2 or later; tested with release 2.28.2 and with framework 2.29.0 from the develop branch, Python 3.14), and `tshark` or Wireshark for the decryption (tested with 4.6.6 and 4.2).

```bash
# 1. This repository, and the sample in ./sample (download link and hashes: see "The memory sample")
git clone https://github.com/iqbaalilmii/smb3keys smb3keys
(cd sample && sha256sum -c SHA256SUMS)

# 2. The kernel ISF for Ubuntu 6.8.0-149-generic, from Abyss-W4tcher/volatility3-symbols
mkdir -p symbols/linux
curl -L -o symbols/linux/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz \
  https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/isf-Ubuntu-amd64-6.8.0-2/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz
echo "44a4833980c9fde2c85a13167283fdda1e4130d44d5bfd68ca0c0a6bb061d5aa  symbols/linux/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz" | sha256sum -c

# 3. Run the plugin. The cifs ISF for this kernel ships in isf/. --dump writes the key files to out/
mkdir -p out
vol -s symbols -p smb3keys/plugins -o out -f sample/smb3-client.lime \
  linux.smb3keys.Smb3Keys --cifs-isf smb3keys/isf/cifs-6.8.0-149-generic.json.xz --dump
```

After about two minutes on a laptop, the plugin prints one row per SMB session (keys shortened here; the plugin prints them in full, and the sample contains the complete output):

```
SessionId(LE)     Server          User     Password  Auth        Status    Shares                        Dialect  Cipher       Session key  C2S key    S2C key    Signing key  Note
2744ee4b00000000  192.168.100.20  labuser  hidden    RawNTLMSSP  SES_GOOD  \\192.168.100.20\labshare256  0x0311   AES-256-GCM  d8cdd632…    68bcb8dc…  7893dcd7…  0fb4ee3a…    signing key derived with KDF L=256 (kernel generate_key); a Samba 4.19.5 server signs with L=128
8e3747fa00000000  192.168.100.20  labuser  hidden    RawNTLMSSP  SES_GOOD  \\192.168.100.20\labshare    0x0311   AES-128-GCM  6bd42030…    6b21cd17…  bef968ef…  e78dc5eb…
```

Then decrypt the capture with those keys:

```bash
# 4. What was read and written over the encrypted shares
eval tshark -r sample/smb3.pcap $(cat out/tshark_args.txt) -Y "'smb2.cmd in {8,9} && smb2.flags.response == 0'"

# 5. Recover the files themselves
eval tshark -r sample/smb3.pcap $(cat out/tshark_args.txt) -q --export-objects smb,files
head files/*
```

```
   89 … Decrypted SMB3; Read Request Len:4096 Off:0, File: secret.txt
   95 … Decrypted SMB3; Read Request Len:4096 Off:0, File: secret256.txt
  108 … Decrypted SMB3; Write Request Len:42 Off:0, File: stolen.txt
  121 … Decrypted SMB3; Write Request Len:52 Off:0, File: stolen256.txt

==> files/%5csecret.txt <==
RAHASIA-LAB: proyek fiktif ORION, kode 7731
```

`%5c` is the URL-encoded `\` that Wireshark puts in front of exported file names. The fictitious file contents are in Indonesian ("LAB SECRET: fictitious project ORION, code 7731"). Without the keys, 102 of the 136 frames in this capture are `Encrypted SMB3`; with them, all 102 decrypt.

The same steps as one script, for a demo or a recording: [`demo/demo.sh`](demo/demo.sh) (see [`docs/DEMO.md`](docs/DEMO.md)).

## Installation

The plugin is a single file, `plugins/linux/smb3keys.py`. Either:

- pass the repository's `plugins` directory with `-p`, as in the Quick start; or
- copy or symlink the file into `volatility3/plugins/linux/` of your Volatility 3 installation, and leave out `-p`.

It needs two symbol tables (ISF files):

| ISF | Describes | Where to get it | How Volatility finds it |
|---|---|---|---|
| kernel ISF | `vmlinux` types and symbols | [Abyss-W4tcher/volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols), or dwarf2json on the kernel's debug `vmlinux` | by banner: put it in `volatility3/symbols/linux/`, or pass the directory that contains `linux/` with `-s` |
| cifs ISF | types of the `cifs.ko` module | `isf/` for the tested kernels; `tools/make_cifs_isf.sh` for other kernels, tested with Ubuntu and Debian packages (check it with `tools/check_module_isf.py`) | always passed with `--cifs-isf` |

## Usage and output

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
| `Note` | | notes on a Kerberos key longer than 16 bytes and on the AES-256 signing key, or a warning that the values are implausible |

Add `-r pretty` for aligned columns.

### Interpreting the output

- A row shows that a session was in the kernel client's list when the image was taken. It does **not** show that a particular file was accessed: that comes from the decrypted capture.
- **No rows is not proof of no SMB activity.** The kernel frees and zeroes a session after its last unmount, and userland clients are not covered.
- `User` can be the **local** user (for example `root`) for a Kerberos session, not the principal.
- `Cipher` is what was negotiated; it does not show by itself that the traffic was encrypted.

The [write-up](docs/WRITEUP.md#interpreting-the-output) lists this for every column.

## Decrypting a capture

### Two ways to give Wireshark the keys

`linux.smb3keys` prints both the **derived keys** and the **session key** of every session. Wireshark accepts either. Use *Edit → Preferences → Protocols → SMB2 → Secret session keys for decryption*, or `tshark -o "uat:smb2_seskey_list:<SessionId>,<SessionKey>,<S2C>,<C2S>"`.

| Path | What you enter | When it works |
|---|---|---|
| **Derived keys** | `SessionId`, empty session key, `S2C key`, `C2S key` | Always, even if the capture starts **after** the login: no handshake needed. |
| **Session key** | `SessionId`, `Session key`, empty S2C/C2S | Only if the capture contains the **NEGOTIATE and SESSION_SETUP** exchange of that session. For SMB 3.1.1, Wireshark needs those packets to compute the pre-authentication hash and derive the keys itself. Not for Kerberos sessions with AES-256: Wireshark accepts at most 16 bytes there, and these sessions derive their keys from 32. |

Both paths were tested on the public sample (AES-128-GCM and AES-256-GCM against Samba 4.19.5), the private sample (AES-128-GCM against Windows 11 build 26100) and a Debian sample (AES-128-GCM). Each path decrypted the same packets, and each session's keys decrypt only that session's TCP stream.

### `--dump`: key files for Wireshark and tshark

With `--dump` the plugin also writes two files to the Volatility output directory (`-o <dir>`):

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

## Credentials are hidden unless you pass `--show-secrets`

For sessions authenticated with a password (NTLMSSP), `cifs.ko` keeps the mount password in cleartext in `cifs_ses.password`, so that it can re-authenticate after a reconnect. The plugin can read it, but by default the `Password` column only shows `hidden`:

```
vol ... linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz                  # Password: hidden
vol ... linux.smb3keys.Smb3Keys --cifs-isf cifs.json.xz --show-secrets   # Password: cleartext
```

Why a separate flag? Plugin output is routinely pasted into incident reports, tickets and chat. Session keys only unlock traffic that was already captured. A cleartext password is a **live credential**: it often still works on the file server and elsewhere (password reuse) after the incident. Revealing it should be a deliberate decision, not a side effect of running the plugin.

## How it works

```
kernel module list
 └─ module "cifs" ── its own symbol table in memory ──> address of cifs_tcp_ses_list
      cifs_tcp_ses_list ──> TCP_Server_Info   one per TCP connection: dialect, cipher_type
                             └─ smb_ses_list ──> cifs_ses   one per SMB session: Suid, ip_addr, user_name,
                                                 │          auth_key, smb3encryptionkey, smb3decryptionkey,
                                                 │          smb3signingkey, ses_status
                                                 └─ tcon_list ──> cifs_tcon   one per mounted share: tree_name
```

1. **The types come from a second ISF.** `cifs.ko` is a loadable module, so its structs (`TCP_Server_Info`, `cifs_ses`, `cifs_tcon`) are not in the kernel ISF. `tools/make_cifs_isf.sh` builds an ISF for them from the distribution's kernel debug package (dwarf2json `--elf-types`). The kernel ISF still provides `list_head` and the module structures.
2. **The list head is a static variable inside the module.** The plugin finds the `cifs` module in the kernel's module list (Volatility's Linux module utilities) and looks up `cifs_tcp_ses_list` in the module's own symbol table in memory. Volatility's `module.get_symbol()` stops after 4096 symbols and logs that only at debug level (release 2.28.2 and develop, December 2026). In the public sample, `cifs.ko` has 6950 symbols at runtime and `cifs_tcp_ses_list` is at index 5286, so `get_symbol()` returns nothing for it. The plugin therefore walks `module.get_symbols()` itself. The kernel keeps data symbols such as `cifs_tcp_ses_list` in a module's runtime symbol table only when it is built with `CONFIG_KALLSYMS_ALL=y`; the tested Ubuntu and Debian kernels are.
3. **The ISF is checked before any session is read.** It must define every type and member the plugin reads. `make_cifs_isf.sh` names its input `cifs-<kernel release>.ko`, and dwarf2json records that name in the ISF. The plugin compares that release with `init_uts_ns.name.release` of the image, and refuses to run if they differ, because offsets move between kernel builds (see the table below).
4. **Each session is checked for plausibility**: a known dialect, a known cipher id and a non-zero session id. Otherwise the `Note` column says the values are implausible, and a warning is logged.
5. **Key lengths follow the negotiated cipher.** The encryption keys are 16 bytes for AES-128-CCM/GCM and 32 bytes for AES-256-CCM/GCM, bounded by the field size the ISF reports. The session key is the first 16 bytes of `auth_key`, or all `auth_key.len` bytes for SMB 3.1.1 with AES-256, the same as `smbinfo keys` reports.

The plugin only reads memory. It writes files only with `--dump`, through Volatility's file handler (`-o`).

## Tested kernels, and building the ISF for another kernel

`cifs.ko` is a module, so its structs are not in the kernel ISF. The plugin needs a second ISF for `cifs.ko`, built for the **exact** kernel build of the memory image. Offsets of the same fields move a lot between builds:

| Field | Ubuntu 24.04, 6.8.0-149-generic | Debian 12, 6.1.0-50-amd64 | Ubuntu 22.04, 5.15.0-204-generic |
|---|---|---|---|
| `sizeof(TCP_Server_Info)` | 1312 | 1712 | 1384 |
| `TCP_Server_Info.cipher_type` | 916 | 1432 | 984 |
| `sizeof(cifs_ses)` | 1256 | 1208 | 912 |
| `cifs_ses.Suid` | 160 | 144 | 120 |
| `cifs_ses.auth_key` | 336 | 312 | 216 |
| `cifs_ses.smb3encryptionkey` | 394 | 360 | 268 |

Tested so far:

| Distribution | Kernel | Kernel ISF | cifs ISF | Result |
|---|---|---|---|---|
| Ubuntu 24.04.5 | 6.8.0-149-generic | Abyss-W4tcher/volatility3-symbols | `isf/cifs-6.8.0-149-generic.json.xz` | public sample, 2 sessions (AES-128-GCM, AES-256-GCM); private sample against a Windows 11 server |
| Debian 12.15 | 6.1.0-50-amd64 | Abyss-W4tcher/volatility3-symbols | `isf/cifs-6.1.0-50-amd64.json.xz` | internal samples, 1 and 2 sessions (AES-128-GCM, AES-256-GCM) |
| Ubuntu 22.04.5 | 5.15.0-204-generic | Abyss-W4tcher/volatility3-symbols | `isf/cifs-5.15.0-204-generic.json.xz` | internal sample, 2 sessions (AES-128-GCM, AES-256-GCM) |

No plugin code had to change for Debian 6.1; only the cifs ISF differs. Kernel 5.15 needed one change: two members still have their older names there, `cifs_ses.status` (now `ses_status`) and `cifs_tcon.treeName` (now `tree_name`), and the plugin accepts both names. On all three kernels, the session key and the C2S and S2C keys matched `smbinfo keys`, and the derived keys matched an independent KDF computed from the capture. The signing key of AES-256 sessions does not verify the Samba server's signature (see [Validation](#validation)). The provenance and hashes of the cifs ISFs are in [`isf/README.md`](isf/README.md).

The **kernel** ISF is found by Volatility itself, by banner. Put it in Volatility's `symbols/linux/` directory, or pass the directory that contains `linux/` with `-s` (for example `vol -s symbols …`; `-s` adds to the default symbol directories). If it is missing, Volatility stops before the plugin runs, with `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` / `…symbol_table_name`. The **cifs** ISF is always passed explicitly with `--cifs-isf`.

For any other kernel, build the cifs ISF with `tools/make_cifs_isf.sh <kernel release> <dwarf2json> <out_dir> [<debug package or debug cifs.ko>]`:

```bash
# Ubuntu: the dbgsym package is downloaded from Launchpad; the script asks Launchpad for the package version
tools/make_cifs_isf.sh 5.15.0-204-generic ./dwarf2json isf/

# Ubuntu, a release with several builds (6.8.0-149 exists for 24.04 and, as an HWE kernel, for 22.04):
# the script lists them and stops; pick the one in the image's banner, "(Ubuntu 6.8.0-149.149-generic ...)"
UBUNTU_VERSION=6.8.0-149.149 tools/make_cifs_isf.sh 6.8.0-149-generic ./dwarf2json isf/

# Debian: get the kernel debug package first (apt checks its signature), then pass it
apt-get download linux-image-6.1.0-50-amd64-dbg
tools/make_cifs_isf.sh 6.1.0-50-amd64 ./dwarf2json isf/ linux-image-6.1.0-50-amd64-dbg_6.1.176-1_amd64.deb

# Other distributions (not tested): pass a cifs.ko that still has DWARF debug info
tools/make_cifs_isf.sh <release> ./dwarf2json isf/ /path/to/cifs.ko
```

The script reads `vermagic` from the module's `.modinfo` and refuses a module built for another kernel, so the release recorded in the ISF always comes from the module itself, not from what was typed. Only `cifs.ko` is unpacked from the package (a Debian `-dbg` package unpacks to about 5.6 GB). The same `cifs.ko` always gives a byte-identical ISF.

The script works in a temporary directory made with `mktemp -d`, which is deleted when it exits. Set `TMPDIR` to put it on a disk with room: on Ubuntu it holds the downloaded dbgsym package (1.1 GB for 5.15.0-204-generic, 1.7 GB for 6.8.0-149-generic).

Check a new cifs ISF against the kernel ISF of the same kernel before using it:

```bash
python3 tools/check_module_isf.py isf/cifs-6.8.0-149-generic.json.xz /path/to/symbols/linux/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz
# release 6.8.0-149-generic found in the kernel ISF's linux_banner
# shared types 1016, field offsets compared 7020, offset differences 0, size differences 0
```

## Reusing the approach for other kernel modules

Most of the work behind this plugin is not specific to SMB. It is about reading the structs of a **loadable module**, which the kernel ISF does not describe. The steps below were demonstrated on `cifs.ko` and `ksmbd.ko`; other modules have not been tried.

1. **Build a module ISF** with `tools/make_module_isf.sh <module> <kernel release> <dwarf2json> <out_dir> [<debug package or debug .ko>]`. It refuses a file whose `.modinfo` names another module or whose `vermagic` names another kernel, and it records the kernel release in the ISF. `make_cifs_isf.sh` is this script with the module fixed to `cifs`.
2. **Check it against the kernel ISF** with `python3 tools/check_module_isf.py <module ISF> <kernel ISF>`. A `.ko` is a relocatable object, so its DWARF is only right if relocations were applied. Every type the module shares with the kernel (`list_head`, `module`, `task_struct`, …) must have the same size and field offsets in both ISFs. The tool also checks the release against the kernel ISF's `linux_banner`, and lists **name clashes**: structs the module defines with a name the kernel uses for a different struct. Exit status 0 means every shared type matches.
3. **Use it in the plugin as a second symbol table.** Load it with the kernel's native types and Volatility's `list_head` extension (`intermed.IntermediateSymbolTable(..., native_types=<kernel table>.natives, class_types={"list_head": extensions.list_head})`). Refuse it unless its release equals `init_uts_ns` of the image. Find the module's static variables by walking `module.get_symbols()`, not `module.get_symbol()`, which stops after 4096 symbols; this needs a kernel built with `CONFIG_KALLSYMS_ALL=y`.

Results of steps 1 and 2 on the debug packages of the tested kernels:

| Module ISF | Kernel ISF | Shared types | Field offsets compared | Differences | Name clashes |
|---|---|---|---|---|---|
| `cifs`, Ubuntu 6.8.0-149-generic | Ubuntu 6.8.0-149-generic | 1016 | 7020 | 0 | 0 |
| `cifs`, Debian 6.1.0-50-amd64 | Debian 6.1.0-50-amd64 | 963 | 6703 | 0 | 0 |
| `cifs`, Ubuntu 5.15.0-204-generic | Ubuntu 5.15.0-204-generic | 1087 | 7715 | 0 | 0 |
| `ksmbd`, Ubuntu 6.8.0-149-generic | Ubuntu 6.8.0-149-generic | 1354 | 9390 | 0 | 1: ksmbd's own `struct channel` (24 bytes) vs. an unrelated kernel `struct channel` (248 bytes) |
| `cifs`, Ubuntu 6.8.0-149-generic (negative control) | Debian 6.1.0-50-amd64 | 929 | 6327 | 1377 offsets, 88 sizes; release not in banner | exit status 1 |

`make_module_isf.sh` rebuilds byte for byte the two cifs ISFs that `make_cifs_isf.sh` had made before it was generalized (6.8 and 6.1); the 5.15 ISF was built with it directly. It also refuses a `ksmbd.ko` passed as `cifs`, a Debian `cifs.ko` passed as Ubuntu, and a module without debug info.

Only the ISF steps have been tried on a second module (`ksmbd`); no plugin reads ksmbd yet. Other modules whose state matters in an investigation are candidates for the same approach, but that has not been tried.

## Limitations

- **Lab images only:** thirteen sessions from virtual machines, on three kernels of two distributions. Only the public sample can be checked by others (see the [write-up](docs/WRITEUP.md#7-limitations-and-threats-to-validity)).
- **x86-64 only.** The plugin requires an Intel64 kernel layer.
- **The kernel must be built with `CONFIG_KALLSYMS_ALL=y`.** Without it, the kernel drops the module's data symbols, including `cifs_tcp_ses_list`, from the module's symbol table after loading (`is_core_symbol()` in `kernel/module/kallsyms.c`), and the plugin reports that the list was not found.
- **It needs the cifs ISF of the exact kernel build**, and building one needs the distribution's kernel debug package (or a `cifs.ko` with debug info).
- **Only sessions that exist at acquisition time.** When the last mount of a session goes away, the kernel frees the session in `sesInfoFree()` with `kfree_sensitive()`, which zeroes the memory, keys included.
- **Tested:** SMB 3.0, 3.0.2 and 3.1.1, NTLMSSP (password) and Kerberos (`sec=krb5`, Samba 4.19.5 AD DC, `aes256-cts-hmac-sha1-96` tickets) authentication, AES-128-CCM, AES-128-GCM and AES-256-GCM, sealed mounts, Samba 4.19.5 and Windows 11 (build 26100) servers. **Not tested yet:** multichannel, and Kerberos against a Windows server. AES-256-CCM does not occur: the kernel client never offers it (`build_encrypt_ctxt()` in `fs/smb/client/smb2pdu.c` offers AES-128-GCM and AES-128-CCM, and AES-256-GCM when it is enabled).
- **Kerberos with AES-256 needs a recent kernel fix.** Mainline commit `5be7a0cef322` (May 2026, marked for stable) makes the client derive the AES-256 keys from the 32-byte `FullSessionKey`. Its message says that without it, mounts with `sec=krb5` and `require_gcm_256` failed, so such kernels have no session to recover. The tested Ubuntu 6.8.0-149 kernel behaves like the fixed code: the mount works, `smbinfo keys` prints a 32-byte session key, and the keys equal the KDF over all 32 bytes.
- **Multichannel:** all channels of a session share the encryption and decryption keys, so decryption is not affected, but each extra channel has its own signing key (`cifs_ses.chans[i].signkey`, per the comment in `generate_smb3signingkey()`). The plugin reports the session's primary signing key only.
- **The signing key of AES-256 sessions** is reported as it is in memory. It does not verify the signatures of a Samba 4.19.5 server, which derives that key differently (see [Validation](#validation)). Decryption does not need it.
- **Out of scope:** userland SMB clients and servers (`smbclient`, `smbd`; see FKIE's `linux.smbkeys`), and the in-kernel SMB server `ksmbd`.

## Troubleshooting: what the messages mean

The plugin checks the `--cifs-isf` file before reading any session, and checks every session for plausible values. It refuses rather than print wrong keys.

| Message | Meaning | What to do |
|---|---|---|
| `ERROR: --cifs-isf is not a usable cifs.ko ISF: missing …` | The file is not an ISF of `cifs.ko` (for example the vmlinux ISF was passed). | Build the cifs ISF with `tools/make_cifs_isf.sh`. |
| `ERROR: The cifs ISF matches kernel <release>, but its cifs.ko lacks members this plugin reads: …` | The ISF is right, but this `cifs.ko` version names a member differently from every version the plugin knows (the plugin already handles the renames between 5.15 and 6.8). | Please report it with the kernel release and the member names from the message. |
| `ERROR: The cifs ISF was built for kernel X, but this memory image runs kernel Y …` | The ISF comes from another kernel build. Struct offsets differ between builds, so the keys would be wrong. | Build the ISF for kernel `Y` (the message prints the exact command). |
| `WARNING: The cifs ISF does not record which kernel it was built for …` | The ISF was not made by the current `make_cifs_isf.sh`, so the plugin cannot compare kernel releases. It still runs, with plausibility checks only. | Rebuild with `tools/make_cifs_isf.sh` to get the release check. |
| `WARNING: Session at … has implausible values …` and `Note: implausible values …` | A session has an unknown dialect, an unknown cipher id, or SessionId 0. This usually means the ISF layout does not match the kernel. | Do not use those keys. Check the ISF. |
| `WARNING: cifs.ko is not loaded in this memory image …` | No kernel SMB client in this image. | Nothing to recover. Userland SMB clients (`smbclient`, `smbd`) are out of scope (see FKIE `linux.smbkeys`). |
| `WARNING: cifs.ko is loaded but has no SMB sessions …` | The module is loaded, but there was no active kernel SMB mount when memory was acquired. | Nothing to recover. Keys are freed when the last mount of a session is unmounted. |
| `WARNING: cifs.ko is loaded, but cifs_tcp_ses_list was not found …` | The module's symbol table in memory is missing or unreadable. | Check that the kernel has `CONFIG_KALLSYMS_ALL=y` and that the module's memory was acquired (smear, paged-out data). |
| `WARNING: global_secflags not found; assuming the kernel default` | The `cifs.ko` variable `global_secflags` was not found in the module's symbol table. The plugin only uses it to compute the `Auth` column. | The keys are not affected; only `Auth` may be wrong for sessions that did not request an authentication type. |
| `WARNING: cipher … needs … key bytes but the cifs_ses field holds only …; reporting …` | The negotiated cipher needs longer keys than the key field of the ISF can hold. A kernel that negotiates AES-256 has 32-byte key fields. | Do not trust the keys of that session; check that the ISF matches the kernel. |
| `WARNING: --dump: no SMB sessions found, no key files written` | `--dump` was given, but there was no session to write. | See the warning printed before it. |
| `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` and `…kernel.symbol_table_name` | Volatility found no kernel ISF whose banner matches the image. This happens before the plugin runs. | Put the kernel ISF in `symbols/linux/`, or pass the directory that contains `linux/` with `-s` (see *Tested kernels*). |
| `FileNotFoundError: Non-existent file … passed to URIRequirement` (traceback) | The `--cifs-isf` path does not exist. This message comes from the Volatility command line itself, before the plugin runs. | Fix the path. |
| `vol: error: The output directory specified does not exist` | `-o` points to a directory that does not exist yet. | Create it first (`mkdir -p`). |

How the release check works: `tools/make_cifs_isf.sh` names its input `cifs-<kernel release>.ko`, and dwarf2json stores that file name in the ISF (`metadata.linux.types[].name`). The plugin compares that release with `init_uts_ns.name.release` (`uname -r`) of the memory image. The ISF stays a standard, schema-valid ISF.

## Validation

### What was checked

Every recorded session was checked against the plugin's output:

| Check | How |
|---|---|
| Ground truth (`smbinfo`) | `smbinfo keys` on the live client, just before acquisition: session key, C2S key and S2C key. Run on a file, except for the Windows 11 sample, where it was run on the mount point; that does not affect AES-128 keys (see below) |
| Independent derivation (KDF) | SP800-108 KDF (HMAC-SHA256) of the session key (`tools/kdf_check.py`, see below). SMB 3.1.1: with the pre-authentication hash, computed from the capture (NEGOTIATE and SESSION_SETUP messages). SMB 3.0 and 3.0.2: with the fixed labels of MS-SMB2 3.2.5.3.1 (`SMB2AESCCM` with `ServerIn ` / `ServerOut`, `SMB2AESCMAC` with `SmbSign`) |
| The keys decrypt | tshark decrypts each session's TCP stream with only that session's keys |
| Server signature | AES-CMAC of the final SESSION_SETUP response, the one signed message of a sealed session (`tools/verify_signing_key.py`) |

| Sample | Availability | Session | `smbinfo` | KDF | Frames decrypted | Server signature |
|---|---|---|---|---|---|---|
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | publicly reproducible | AES-128-GCM | PASS | PASS | PASS, 51 of 51 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | publicly reproducible | AES-256-GCM | PASS | PASS | PASS, 51 of 51 | **MISMATCH** (see below) |
| Ubuntu 6.8.0-149-generic, Windows 11 build 26100 | internally verified | AES-128-GCM | PASS | PASS | PASS, 78 of 78 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (one session) | internally verified | AES-128-GCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (two sessions) | internally verified | AES-128-GCM | PASS | PASS | PASS, 51 of 51 | PASS |
| Debian 6.1.0-50-amd64, Samba 4.19.5 (two sessions) | internally verified | AES-256-GCM | PASS | PASS | PASS, 51 of 51 | **MISMATCH** (see below) |
| Ubuntu 5.15.0-204-generic (22.04), Samba 4.19.5 | internally verified | AES-128-GCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Ubuntu 5.15.0-204-generic (22.04), Samba 4.19.5 | internally verified | AES-256-GCM | PASS | PASS | PASS, 57 of 57 | **MISMATCH** (see below) |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.0, AES-128-CCM | PASS | PASS | PASS, 62 of 62 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.0.2, AES-128-CCM | PASS | PASS | PASS, 62 of 62 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 | internally verified | SMB 3.1.1, AES-128-CCM | PASS | PASS | PASS, 57 of 57 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 AD DC | internally verified | Kerberos, AES-128-GCM | PASS | PASS | PASS, 60 of 60 | PASS |
| Ubuntu 6.8.0-149-generic, Samba 4.19.5 AD DC | internally verified | Kerberos, AES-256-GCM | PASS | PASS | PASS, 60 of 60 | **MISMATCH** (see below) |

- **MISMATCH is not a pass.** In the four AES-256 sessions the signing key was read correctly from memory and equals the KDF with `L = 256`, but the Samba server signs with `L = 128`, so the key does not verify the server's signature (see *Signing key of AES-256 sessions* below). The other nine sessions pass.
- **N/A:** `smbinfo` does not print the signing key, so that column covers the session key and the two encryption keys only.
- **Publicly reproducible** means that the sample can be downloaded and the checks repeated. **Internally verified** means that the sample is not published.

The private and internal samples are not published: the private one contains data of the host machine, and the internal ones were only made for testing (other kernels, dialects and ciphers, Kerberos).

### Repeating the KDF and signing check

`tools/kdf_check.py` re-derives the keys of one session from its session key and the capture, and compares them with the keys you give it. Dialect and cipher come from the capture, not from the plugin. It needs `tshark`, and the Python package `cryptography` for the signature check. On the public sample, with the values of the AES-256-GCM session from `sample/expected_output.txt` (run from the directory of the Quick start):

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

### Ground truth on the live client: run `smbinfo keys` on a FILE, not a directory

`smbinfo keys` (cifs-utils) first tries the ioctl `CIFS_DUMP_FULL_KEY`, which returns keys of any length, and silently falls back to the old `CIFS_DUMP_KEY`, whose key fields are fixed at 16 bytes.

On Linux 6.8, `CIFS_DUMP_FULL_KEY` only works on an open **file**. On a directory (for example the mount point), `cifs_ioctl()` leaves at `if (pSMBFile == NULL) break;` and returns `ENOTTY` (`fs/smb/client/ioctl.c`). `smbinfo` then falls back to the old ioctl. The result:

- the output labels change from `ServerIn Key` / `ServerOut key` to `Encryption key` / `Decryption key`;
- for **AES-256** sessions the keys are **truncated to their first 16 bytes**, with no error.

So always run, for example, `smbinfo keys /mnt/share/somefile`, and check the key length: 16 bytes for AES-128-CCM/GCM, **32 bytes for AES-256-CCM/GCM**. If you see `Encryption key:` instead of `ServerIn Key:`, you got the truncated legacy output.

### Signing key of AES-256 sessions: the kernel and Samba disagree

`linux.smb3keys` reports the `smb3signingkey` field exactly as stored in `cifs_ses`.

For sessions whose cipher is **AES-128**, that key reproduces the AES-CMAC signature of the final SESSION_SETUP response on the wire.

For sessions whose cipher is **AES-256**, it does **not**. The kernel's `generate_key()` (`fs/smb/client/smb2transport.c`, `fs/cifs/smb2transport.c` before 6.4; v6.8 and current mainline source, and observed on v6.1 and v5.15) picks the KDF length field `L` from the session's cipher for *every* derived key. For an AES-256 session it therefore derives the 16-byte signing key with `L = 256` and keeps the first 16 bytes. The server (Samba 4.19.5 in our lab) derives it with `L = 128`.

Which side follows the specification is not clear-cut. MS-SMB2 section 3.1.4.2 (Generating Cryptographic Keys) sets `L` from `Connection.CipherId` alone: *"If Connection.CipherId is AES-256-CCM or AES-256-GCM, 'L' value is initialized to 256."* It makes no exception for the signing key, although `Session.SigningKey` is a 128-bit key. So the kernel follows the literal text, and Samba uses `L = 128`. The current mainline source (v7.4-rc7, December 2026) still behaves like v6.8. A Windows server with an AES-256 cipher was not tested, so which variant Windows uses is open.

The client never verifies the SESSION_SETUP response signature (`smb2_verify_signature()` returns early for that command), and on a sealed mount every later message is encrypted rather than signed. So the mismatch has no visible effect on the mount.

Evidence from the public sample (`2026-12-13_samba-final-2sessions`), session `2744ee4b00000000` (AES-256-GCM):

| Key | How it was obtained | Value | Matches |
|---|---|---|---|
| `smb3signingkey` in memory | `linux.smb3keys` | `0fb4ee3af02e80d5d5a0a6c8c3f3667e` | SP800-108 KDF with **L = 256**, truncated to 16 bytes |
| key that verifies Samba's signature | SP800-108 KDF (session key from `smbinfo`, preauth hash from the pcap) with **L = 128** | `bf14e76dc4e9c10f2836a0ce469ae303` | AES-CMAC of frame 53 = `f1863c72…72cc` on the wire |

The same happens on Debian 12 (kernel 6.1.0-50-amd64, internal sample, session `822620ed00000000`, AES-256-GCM): the in-memory signing key `20f2a90d323d32bab8fb8652e7c56b6d` equals the KDF with L = 256 and does not verify frame 54; the L = 128 key `fc4a0c477075c2b2db337b40e0ed9ccc` does.

Ubuntu 22.04 with kernel 5.15.0-204-generic (internal sample, session `7cb14f5e00000000`, AES-256-GCM) shows the same: the in-memory signing key `686bd6e595e3f306773a1c30fa5b9b6a` equals the KDF with L = 256 and does not verify frame 52; the L = 128 key `aac9861b6ccc7930157324d42f0accbc` does. So does a Kerberos session with AES-256-GCM (internal sample, session `c33e81c200000000`): the in-memory signing key `1c764d2b64cd8903d26fd13089110802` is the KDF with L = 256 of the first 16 bytes of the session key and does not verify frame 67; the L = 128 key `987f5c357d0ed0c604ef1a815514bc51` does.

The encryption and decryption keys of the same session match the KDF, `smbinfo keys` and the wire: tshark decrypts the session's TCP stream with them. Wireshark decryption only needs those two keys.

The plugin flags this in the `Note` column for every AES-256 session. It does not compute the on-wire signing key. Decryption does not need it: use one of the two paths in [Decrypting a capture](#decrypting-a-capture).

## The memory sample

`2026-12-13_samba-final-2sessions`, recorded on 13 Dec 2026 in an isolated VirtualBox host-only lab:

- **Client:** Ubuntu 24.04.5, kernel 6.8.0-149-generic, `cifs.ko`. **Server:** Samba 4.19.5 in a second VM.
- **Two sessions on two TCP connections:** `labshare` mounted with `vers=3.1.1,seal` (AES-128-GCM), and `labshare256` with `vers=3.1.1,seal,nosharesock` after `require_gcm_256` was switched on (AES-256-GCM).
- **Scenario:** read `secret.txt` and `secret256.txt`, write `stolen.txt` and `stolen256.txt` (fictitious data), all over the encrypted shares.
- **Ground truth and acquisition:** `smbinfo keys <file>` on both shares, then a memory image with AVML v0.21.0 while both shares were still mounted. The capture is a tcpdump of TCP/445 for the whole scenario.

| File | Content | SHA256 |
|---|---|---|
| `smb3-client.lime` | AVML memory image of the client | `1cf80614c1f8df5e03f6b46e89919ef05b6bfe4b0a29e1798c07d9c0c0a676d7` |
| `smb3.pcap` | capture of TCP/445, from NEGOTIATE onward (136 frames) | `563c828e090d8a72a64a30e2b85bd9fbe3fa75a9e5fa743eb8ada5e9c26d7536` |
| `ground_truth_keys.txt` | `smbinfo keys` output and `/proc/fs/cifs/DebugData` | `a91ef95abd6d889557c90b32b35f7d66fc085fc49cdb99daf6c1998153dde4b8` |

Download: [Google Drive folder](https://drive.google.com/drive/folders/1yfDQa8pd71SSisoO48EjI6pAgJ7pcsDs) (2 GB).

The account `labuser` and its password are lab-only dummies, and the Samba account has been deleted from the lab server. The image contains traces of the lab's own SSH control sessions and a private (RFC 1918) gateway address of the lab's NAT network. Scans of the image for the host machine's name, user name and LAN addresses found no text matches; the only binary matches were bytes of kernel pointers.

## Related work

- **FKIE `encrypted-smb-forensics`**: Gadde & Hilgert, *Forensic Analysis of Encrypted SMB Traffic: Decryption, Client Identification and Event Reconstruction*, IMF 2026 ([repository](https://github.com/fkie-cad/encrypted-smb-forensics), DOI [10.1145/3848131](https://dl.acm.org/doi/10.1145/3848131)). Their `windows.smbkeys` recovers NTLM session keys from LSASS, and their `linux.smbkeys` recovers keys from userland Samba (`smbclient`, `smbd`) with a talloc-based scan. Their `docs/key-recovery.md` states that the kernel client `cifs.ko` is not in scope and points to `smbinfo` for kernel mounts. On a kernel-client memory image (our private sample), their `linux.smbkeys` reports no session in either of its modes, as its documentation says it should, while `linux.smb3keys` reports the session. The two tools are complementary: theirs covers userland Samba and Windows, this one covers the Linux kernel client.
- **Aurélien Aptel (SUSE), 2017**: a gdb script that reads `cifs.ko` session keys through `/proc/kcore` on a live system, with hard-coded offsets ([samba-technical, 24 May 2017](https://lists.samba.org/archive/samba-technical/2017-May/120755.html)). The same work added `CONFIG_CIFS_DEBUG_DUMP_KEYS` to the kernel.
- **`smbinfo keys`** (cifs-utils) with the ioctls `CIFS_DUMP_KEY` and `CIFS_DUMP_FULL_KEY`: the standard way to get the keys from a live, still-mounted client.
- **Wireshark's SMB2 decryption** (`smb2_seskey_list`) and the Samba wiki page [Wireshark Decryption](https://wiki.samba.org/index.php/Wireshark_Decryption) describe the key formats the plugin writes.
- **[XFRM Inspector](https://github.com/monkeywave/XFRM-Inspector/)** (D. Baier) extracts IPsec keys and security associations from the kernel's XFRM subsystem, so that captured ESP traffic can be decrypted. It takes the same memory-to-network approach for IPsec; `linux.smb3keys` handles the SMB client, whose structs are in a kernel module.

## Development process

The plugin was written with an AI assistant. Iqbal Ilmi chose the problem and the scope, set the priorities and the lab rules, reviewed every change, and checked each feature himself on his own Volatility installation (thirteen verification rounds). The code and the documentation were written by the AI assistant under that direction. Every commit has an entry in [`docs/DEVLOG.md`](docs/DEVLOG.md) (in Indonesian): what changed, why, how it was checked, and the result of his own verification. The write-up ([`docs/WRITEUP.md`](docs/WRITEUP.md)) describes the process in detail.

## License

BSD-2-Clause-Patent; see [`LICENSE`](LICENSE). Copyright (c) 2026 Iqbal Ilmi (4Better).

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

This is the license that the Volatility Software License 1.0 (section *Contributing*) applies to code contributed to the Volatility Foundation.

## Third-party components

**`isf/*.json.xz`: Submitted on behalf of a third-party: the Linux kernel developers.** These files are not original work of this project, and the donation line above does not cover them. They are type layouts (names, sizes, offsets, enum values; no code and no symbols) that dwarf2json 0.9.0 extracted from the debug information of `cifs.ko` in these packages:

| ISF | Distribution package | Version |
|---|---|---|
| `cifs-6.8.0-149-generic` | Ubuntu `linux-image-unsigned-6.8.0-149-generic-dbgsym` | 6.8.0-149.149 |
| `cifs-5.15.0-204-generic` | Ubuntu `linux-image-unsigned-5.15.0-204-generic-dbgsym` | 5.15.0-204.214 |
| `cifs-6.1.0-50-amd64` | Debian `linux-image-6.1.0-50-amd64-dbg` | 6.1.176-1 |

The Linux kernel is licensed under GPL-2.0 (with the syscall note); the SMB client sources checked for this project carry `SPDX-License-Identifier: LGPL-2.1`. Hashes are in [`isf/README.md`](isf/README.md), and `tools/make_cifs_isf.sh` rebuilds the files from the packages.

Used, but not included in this repository:

- **Volatility 3** and **dwarf2json** (Volatility Software License 1.0). The plugin imports Volatility 3; dwarf2json is a separate program.
- **tshark / Wireshark**, a separate program, and the Python package **`cryptography`** (Apache-2.0 OR BSD-3-Clause), both needed only by some tools and for decryption.

The `Auth` column follows the logic of the kernel's `smb2_select_sectype()`, and the constants come from the kernel's SMB client headers. `tools/kdf_check.py` implements the key derivation of Microsoft's [MS-SMB2]; its notice says that Microsoft has patents that might cover implementations. Product names are trademarks of their owners.
