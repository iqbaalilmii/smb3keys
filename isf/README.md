# Prebuilt cifs.ko ISFs

These are the `--cifs-isf` files for the three kernels `linux.smb3keys` was tested on. They were generated with `tools/make_cifs_isf.sh` (dwarf2json 0.9.0) from the distributions' kernel debug packages, and contain type layouts only: no symbols, no code.

| ISF | Kernel (`uname -r`) | Built from | SHA256 of the debug `cifs.ko` | SHA256 of the ISF |
|---|---|---|---|---|
| `cifs-6.8.0-149-generic.json.xz` | `6.8.0-149-generic` (Ubuntu 24.04) | `linux-image-unsigned-6.8.0-149-generic-dbgsym_6.8.0-149.149_amd64.ddeb` | `5a2e29bb700abe164cc5428180855b16b682b01836e9b164b0df1b260c6773c7` | `0563009f65d7198dae0bd7a38e2500bedec4432f71d31268cefe71b28e27e1d6` |
| `cifs-5.15.0-204-generic.json.xz` | `5.15.0-204-generic` (Ubuntu 22.04) | `linux-image-unsigned-5.15.0-204-generic-dbgsym_5.15.0-204.214_amd64.ddeb` | `439bdb558687fe5fe3abb988a8af154c54e151d720092a8b74f896ca86e2ab9c` | `6443190e50c244f0605e5edbd6a348430bc2296ce111e29600cea84192e27f16` |
| `cifs-6.1.0-50-amd64.json.xz` | `6.1.0-50-amd64` (Debian 12) | `linux-image-6.1.0-50-amd64-dbg_6.1.176-1_amd64.deb` | `3c35a3fae6f12309315ffc81b3b1be2c7296a12869d8fd97c1e2727f5e76c25c` | `321ff394baa6e589c8f41febfd110cbcf7c5341fc0bb85e499e465d06243b93a` |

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

For any other kernel, build the ISF yourself (see *Tested kernels, and building the ISF for another kernel* in the main README).
