# Demo: from an encrypted capture to readable files

`demo/demo.sh` runs the story of the client side, on the client-only sample (`2026-12-13_samba-final-2sessions`), in five steps. For the server side, use the [Quick start](../README.md#quick-start). It takes about two minutes, almost all of it for the Volatility run.

1. **The capture.** 102 of the 136 frames are `Encrypted SMB3`, and no file name is visible.
2. **The keys.** `linux.smb3keys` recovers the keys of both sessions (AES-128-GCM and AES-256-GCM) from the memory image.
3. **The decryption.** With those keys, tshark shows that the client read `secret.txt` and `secret256.txt` and wrote `stolen.txt` and `stolen256.txt`; all 102 encrypted frames decrypt.
4. **The files.** `tshark --export-objects smb` recovers the four files.
5. **The attribution.** Each session's keys decrypt only that session's TCP stream (51 frames each).

## Running it

You need the repository in `smb3keys/`, and the kernel ISF of Ubuntu 6.8.0-149 in `symbols/linux/`, as in steps 1 and 2 of the Quick start. Download the folder `2026-12-13_samba-final-2sessions` (2 GB) from the [Google Drive folder](https://drive.google.com/drive/folders/1yfDQa8pd71SSisoO48EjI6pAgJ7pcsDs) as `sample/`. Then:

```bash
(cd sample && sha256sum -c SHA256SUMS)
smb3keys/demo/demo.sh sample symbols
```

Or run the plugin yourself; the result should equal `sample/expected_output.txt`:

```bash
mkdir -p out-client
vol -s symbols -p smb3keys/plugins -o out-client -f sample/smb3-client.lime \
  linux.smb3keys --cifs-isf smb3keys/isf/cifs-6.8.0-149-generic.json.xz --dump
```

- Leave out `symbols` if the kernel ISF is already in Volatility's own `symbols/linux/`.
- If Volatility is not on the `PATH` as `vol`, say how to run it: `VOL="python3 /path/to/volatility3/vol.py" smb3keys/demo/demo.sh sample symbols`. A shell alias does not work here, because scripts do not see aliases.
- `DEMO_PAUSE=1` makes the script wait for Enter before each step.

Everything the demo writes (plugin output, key files, recovered files) goes to a new directory under `${TMPDIR:-/tmp}`, and the script prints the path at the end.

## Recording it

Use a terminal at least 140 columns wide and a large font. Two options (neither was tested as part of this repository):

- **Terminal recording** with [asciinema](https://asciinema.org/). Idle time, including the silent two-minute Volatility run, is cut to two seconds:
  ```bash
  asciinema rec --idle-time-limit 2 --command "DEMO_PAUSE=1 smb3keys/demo/demo.sh sample symbols" smb3keys-demo.cast
  ```
  [agg](https://github.com/asciinema/agg) turns the recording into a GIF: `agg smb3keys-demo.cast smb3keys-demo.gif`.
- **Screen recording** (for example OBS Studio) with `DEMO_PAUSE=1`, talking over each step. Cut the two-minute wait in step 2, or say that it takes about two minutes.

## Narration, one or two sentences per step

1. "This capture holds two SMB3 sessions from a Linux client to a file server. After the login, 102 of the 136 frames are encrypted, and not a single file name is visible."
2. "We also have a memory image of the client. `linux.smb3keys` walks the session list of the kernel's SMB client and recovers the keys of each session, one with AES-128-GCM and one with AES-256-GCM."
3. "With those keys, tshark decrypts the traffic: the client read two secret files and wrote two files back. All 102 encrypted frames decrypt."
4. "We can even recover the files themselves." (The contents are in Indonesian: "LAB SECRET: fictitious project ORION, code 7731" and "fictitious stolen data A".)
5. "Each session's keys decrypt only its own TCP stream, so the plugin assigns the encryption keys to the right session."
