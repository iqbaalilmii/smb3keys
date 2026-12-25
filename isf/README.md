# Prebuilt module ISFs

These are the `--cifs-isf` files for the three kernels `linux.smb3keys` was tested on, and the `--ksmbd-isf` file for the server kernel of the two-machine sample. They were generated with `tools/make_module_isf.sh` (or `make_cifs_isf.sh`, the same script for `cifs`) and dwarf2json 0.9.0 from the distributions' kernel debug packages, and contain type layouts only: no symbols, no code.

| ISF | Kernel (`uname -r`) | Built from | SHA256 of the debug module | SHA256 of the ISF |
|---|---|---|---|---|
| `cifs-6.8.0-149-generic.json.xz` | `6.8.0-149-generic` (Ubuntu 24.04) | `linux-image-unsigned-6.8.0-149-generic-dbgsym_6.8.0-149.149_amd64.ddeb` | `5a2e29bb700abe164cc5428180855b16b682b01836e9b164b0df1b260c6773c7` | `0563009f65d7198dae0bd7a38e2500bedec4432f71d31268cefe71b28e27e1d6` |
| `cifs-5.15.0-204-generic.json.xz` | `5.15.0-204-generic` (Ubuntu 22.04) | `linux-image-unsigned-5.15.0-204-generic-dbgsym_5.15.0-204.214_amd64.ddeb` | `439bdb558687fe5fe3abb988a8af154c54e151d720092a8b74f896ca86e2ab9c` | `6443190e50c244f0605e5edbd6a348430bc2296ce111e29600cea84192e27f16` |
| `cifs-6.1.0-50-amd64.json.xz` | `6.1.0-50-amd64` (Debian 12) | `linux-image-6.1.0-50-amd64-dbg_6.1.176-1_amd64.deb` | `3c35a3fae6f12309315ffc81b3b1be2c7296a12869d8fd97c1e2727f5e76c25c` | `321ff394baa6e589c8f41febfd110cbcf7c5341fc0bb85e499e465d06243b93a` |
| `ksmbd-6.8.0-149-generic.json.xz` | `6.8.0-149-generic` (Ubuntu 24.04) | `linux-image-unsigned-6.8.0-149-generic-dbgsym_6.8.0-149.149_amd64.ddeb` | `e28ab85aa5675aa341d8a1e59c8a62c28f73b8db516cd44ea1573b7a9fb9a8ad` | `657538cdf695013519b76e9d0550f0b982c3911d7f3e6b6c417ef1990cbcd20b` |

## Checking them yourself

Each ISF names the module it was built from (`cifs-<release>.ko`) and records that module's SHA256 in `metadata.linux.types`. The plugin uses the name to refuse an ISF from another kernel.

```bash
xz -dc isf/cifs-6.8.0-149-generic.json.xz | python3 -c "import json,sys; print(json.load(sys.stdin)['metadata']['linux'])"
```

The same `cifs.ko` always gives a byte-identical ISF, so you can rebuild one and compare the hashes:

```bash
UBUNTU_VERSION=6.8.0-149.149 tools/make_cifs_isf.sh 6.8.0-149-generic ./dwarf2json isf-rebuild/     # downloads the Ubuntu dbgsym package (~1.7 GB) into $TMPDIR
sha256sum isf-rebuild/cifs-6.8.0-149-generic.json.xz
```

## Why the ISF must match the kernel build

`cifs.ko` is a module, so its structs are not in the kernel ISF. The plugin needs a second ISF for `cifs.ko`, built for the **exact** kernel build of the memory image. Offsets of the same fields move a lot between builds:

| Field | Ubuntu 24.04, 6.8.0-149-generic | Debian 12, 6.1.0-50-amd64 | Ubuntu 22.04, 5.15.0-204-generic |
|---|---|---|---|
| `sizeof(TCP_Server_Info)` | 1312 | 1712 | 1384 |
| `TCP_Server_Info.cipher_type` | 916 | 1432 | 984 |
| `sizeof(cifs_ses)` | 1256 | 1208 | 912 |
| `cifs_ses.Suid` | 160 | 144 | 120 |
| `cifs_ses.auth_key` | 336 | 312 | 216 |
| `cifs_ses.smb3encryptionkey` | 394 | 360 | 268 |

## Building the ISF for another kernel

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

The same approach was used on a second module: `linux.ksmbd_sessions` and `linux.ksmbd_files` read `ksmbd.ko` (see the [main README](../README.md)). Other modules whose state matters in an investigation are candidates for the same approach, but that has not been tried.
