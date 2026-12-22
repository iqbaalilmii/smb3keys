# DEVLOG: linux.smb3keys

Catatan pengembangan, satu entri per commit. Aturan proyek (keputusan Iqbal, 13 Des 2026):
- Iqbal memutuskan arah, meninjau, dan **menjalankan sendiri satu perintah vol3 per fitur** sebagai verifikasi independen.
- Commit kecil; setiap commit punya entri di file ini (apa, kenapa, cara cek, hasil).
- Repo **tidak dipublikasikan** sebelum submission dikirim (target 26 Des 2026).

Format entri: `## <tanggal> (commit N): <judul>`, dengan N = urutan commit di `git log --reverse` (commit verifikasi ikut dihitung, walau tidak punya entri sendiri) → Apa · Kenapa · Perintah verifikasi untuk Iqbal · Hasil (diisi setelah Iqbal menjalankan).

---

## 2026-12-13 (commit pertama): baseline PoC dari spike
- **Apa:** `plugins/linux/smb3keys.py` (PoC 157 baris dari spike GO/NO-GO), `tools/make_cifs_isf.sh`, `tools/verify_signing_key.py`, persis seperti saat spike. Tidak ada perubahan kode.
- **Kenapa:** titik awal supaya setiap perubahan berikutnya terlihat sebagai diff kecil.
- **Bukti sebelumnya:** `research/05_spike_smb3keys.md` §2.8 dan §2.9 (cocok dengan `smbinfo keys`, dekripsi tshark, CMAC signing).
- **Perintah verifikasi untuk Iqbal:** tidak ada (baseline).

## 2026-12-13 (commit 2): panjang key mengikuti cipher DAN ukuran field
- **Apa:** fungsi baru `Smb3Keys.key_length(cipher_id, field)`. Panjang key enkripsi/dekripsi = panjang menurut cipher (AES-128-* 16 byte, AES-256-* 32 byte), dibatasi ukuran array di `cifs_ses` (`len(field)` dari ISF). Panjang signing key dibaca dari ukuran field `smb3signingkey`, tidak lagi di-hardcode 16. Kalau tidak ada cipher yang dinegosiasikan (`cipher_type` 0 atau tidak dikenal), kolom C2S/S2C berisi N/A, tidak lagi diam-diam membaca 32 byte. Versi plugin 0.1.0 → 0.2.0.
- **Kenapa:** default kernel adalah `enable_gcm_256 = true` (`fs/smb/client/cifsfs.c` v6.8), jadi sesi AES-256-GCM realistis. Field `smb3encryptionkey` berukuran 32 byte sejak dukungan AES-256 (v5.10) `[ASUMSI soal versi persisnya; diuji di kernel kedua nanti]`. Di kernel yang field-nya hanya 16 byte, membaca 32 byte akan ikut menyalin field tetangga, jadi kita batasi dan beri warning.
- **Uji regresi:** sample AES-128 `lab/samples/2026-12-13_samba-final/` → output identik dengan v0.1.0 (C2S `bdd3d52b…d6c6`, S2C `87eecaf5…3406`).
- **Uji utama:** menunggu sample dua sesi (AES-128-GCM + AES-256-GCM).
- **Perintah verifikasi untuk Iqbal:** diberikan setelah sample dua sesi selesai (satu perintah, lihat entri berikutnya).

## 2026-12-13 (commit 3): README draft, bagian Validation
- **Apa:** `README.md` baru, baru berisi bagian *Validation*: (1) `smbinfo keys` harus dijalankan pada file, karena pada direktori key AES-256 terpotong 16 byte; (2) signing key sesi AES-256 di memori ≠ signing key di kabel (kernel memakai KDF `L=256`).
- **Kenapa:** keputusan Iqbal (temuan smbinfo masuk README "Validation"). Temuan (2) muncul saat validasi sample final dua sesi. Ini perilaku kernel, bukan bug plugin: plugin membaca field apa adanya. Bukti: KDF `L=256` terpotong = nilai plugin; KDF `L=128` = CMAC frame 53 di kabel.
- **Uji sample final** `lab/samples/2026-12-13_samba-final-2sessions/` dengan v0.2.0:
  - sesi `8e3747fa00000000` AES-128-GCM: C2S/S2C/signing = `smbinfo` = KDF; CMAC frame 11 MATCH; tshark mendekripsi stream 0 (20 paket C/R/W) hanya dengan key sesi ini.
  - sesi `2744ee4b00000000` AES-256-GCM: C2S/S2C 32 byte = `smbinfo` (FULL_KEY) = KDF; tshark mendekripsi stream 1 (20 paket) hanya dengan key sesi ini; signing: lihat README.
- **Perintah verifikasi #1 untuk Iqbal:**
  ```
  vol3 -s lab/symbols -p smb3keys/plugins -f lab/samples/2026-12-13_samba-final-2sessions/smb3-client.lime linux.smb3keys.Smb3Keys --cifs-isf lab/isf/cifs-6.8.0-149-generic.json.xz
  ```
  **Hasil (Iqbal, 13 Des 2026, Volatility 3 Framework 2.29.0, mesin sendiri):** ✅ 2 baris, identik dengan `plugin_output_v0.2.0.txt` dan `ground_truth_keys.txt`: `2744ee4b00000000` AES-256-GCM C2S `68bcb8dc…5ab8` / S2C `7893dcd7…60c8` (32 byte); `8e3747fa00000000` AES-128-GCM C2S `6b21cd17…3283` / S2C `bef968ef…263a` (16 byte).

## 2026-12-13 (commit 5): kolom konteks Server, User, Auth, Status, Shares
- **Apa:** kolom baru (v0.3.0):
  - `Server`: `cifs_ses.ip_addr`.
  - `User`: `domainName\user_name` (char* kernel; N/A kalau NULL).
  - `Auth`: tipe autentikasi yang **benar-benar dipakai**, meniru `smb2_select_sectype()` (`smb2pdu.c` v6.8) dari `ses->sectype` + `server->sec_ntlmssp/sec_kerberos/sec_mskerberos` + global `cifs.ko` `global_secflags` yang dibaca dari dump (fallback ke default kernel + warning).
  - `Status`: enum `ses_status` dari ISF.
  - `Shares`: `tree_name` setiap `cifs_tcon` di `ses->tcon_list`.
- **Kenapa:** analis perlu tahu sesi mana milik server/user/share apa sebelum memakai key-nya. Auth sengaja tidak memakai `ses->sectype` mentah, karena isinya hanya opsi mount (`Unspecified` di sample kita), padahal yang dipakai RawNTLMSSP.
- **Uji:** sample dua sesi → `192.168.100.20`, `labuser`, `RawNTLMSSP`, `SES_GOOD`, `\\192.168.100.20\labshare` / `\\192.168.100.20\labshare256`. Cocok dengan `DebugData` di `ground_truth_keys.txt` (`Security type: RawNTLMSSP`) dan skenario rekaman. Kolom key tidak berubah.

## 2026-12-13 (commit 6): kolom Session key dan Note; README "Two ways to decrypt"
- **Apa:** v0.4.0.
  - Kolom `Session key` = `cifs_ses.auth_key.response[0:auth_key.len]` (panjang ditolak kalau 0 atau > 64; N/A kalau pointer NULL/tidak terbaca).
  - Kolom `Note`: untuk sesi AES-256 berisi keterangan bahwa signing key di memori diturunkan dengan KDF L=256 dan tidak cocok dengan signature di kabel. Versi kabel sengaja **tidak** dihitung (keputusan Iqbal).
  - README: bagian "Two ways to decrypt" (key jadi vs session key).
  - README sample memuat satu kalimat tentang jejak SSH 192.168.100.2 sebagai artefak lab.
- **Kenapa:** keputusan Iqbal 13 Des. Session key memberi analis jalur kedua yang hanya butuh satu nilai per sesi, asalkan handshake ada di pcap.
- **Uji:**
  - Session key plugin = `smbinfo` `Session Key` untuk ketiga sesi (dua sesi Samba + sesi Windows 11 di sample privat).
  - tshark hanya dengan `SessionId,SessionKey,,`: sample dua sesi → stream 0: 20 paket C/R/W (A), stream 1: 20 paket (B), masing-masing hanya stream sesinya; sample privat Windows 11 → 32 paket. Jumlahnya sama dengan jalur key jadi.
  - Note muncul hanya di sesi AES-256.
- **Perintah verifikasi #2 untuk Iqbal** (dijalankan Iqbal dengan path simbol/plugin dari konfigurasi `vol3`-nya sendiri):
  ```
  vol3 -f lab/samples/2026-12-13_samba-final-2sessions/smb3-client.lime linux.smb3keys.Smb3Keys --cifs-isf lab/isf/cifs-6.8.0-149-generic.json.xz
  ```
  **Hasil (Iqbal, 13 Des 2026, Volatility 3 Framework 2.29.0):** ✅ semua kolom sesuai. 2 baris: `192.168.100.20`, `labuser`, `RawNTLMSSP`, `SES_GOOD`, share `labshare256`/`labshare`; Session key `d8cdd632…1a73` / `6bd42030…682b` = `smbinfo`; Note hanya di baris AES-256-GCM.

## 2026-12-13 (commit 8): kolom Password, hanya dengan `--show-secrets`
- **Apa:** v0.5.0. `BooleanRequirement` baru `show-secrets` (default False). Kolom `Password` = `cifs_ses.password` (char*, dibaca maksimum 512 byte) **hanya** kalau flag diberikan; tanpa flag berisi `hidden`. README: bagian "Credentials are hidden unless you pass `--show-secrets`" dengan alasannya (output plugin sering dibagikan di laporan/tiket; password = kredensial yang masih hidup).
- **Kenapa:** keputusan Iqbal 13 Des.
- **Catatan:** v6.8 juga punya `cifs_ses.password2` (password kedua untuk rotasi). Belum ditampilkan, kandidat tambahan.
- **Uji:** sample dua sesi tanpa flag → `hidden` ×2; dengan `--show-secrets` → `Orion-Samba-Lab-26` ×2 (password dummy Samba `labuser`, §2.9).
- **Perintah verifikasi:** digabung dengan commit 9 (verifikasi #3).

## 2026-12-13 (commit 9): `--dump` (file key Wireshark + argumen tshark)
- **Apa:** v0.6.0. `BooleanRequirement` `dump`. Setelah semua baris dikeluarkan, plugin menulis lewat `self.open()` (file handler Volatility, mengikuti `-o`):
  - `smb2_seskey_list`: satu baris per sesi `SessionId,SessionKey,S2C,C2S`, hex tanpa kutip;
  - `tshark_args.txt`: `-o "uat:smb2_seskey_list:…"` per sesi.
  - Fungsi `uat_line()` terpisah supaya bisa diuji sendiri. README: bagian `--dump`.
- **Kenapa:** desain §4 di `05_spike_smb3keys.md`; menghapus langkah salin-tempel key manual. `smb3keys.json` dari desain awal dibatalkan karena Volatility sudah punya `-r json`. Password **tidak pernah** ditulis ke file.
- **Uji:**
  - sample dua sesi → 2 baris di kedua file;
  - `smb2_seskey_list` dipasang sebagai file profil Wireshark (`XDG_CONFIG_HOME` sementara) → tshark mendekripsi stream 0 (20) + stream 1 (20);
  - `eval tshark … $(cat tshark_args.txt)` → hasil sama;
  - dengan `--show-secrets`, kolom Password terisi tapi file dump **identik** dan berisi 0 kemunculan password.
- **Perintah verifikasi #3 untuk Iqbal** (mencakup commit 8 + 9):
  ```
  mkdir -p /tmp/v3 && vol3 -o /tmp/v3 -f lab/samples/2026-12-13_samba-final-2sessions/smb3-client.lime linux.smb3keys.Smb3Keys --cifs-isf lab/isf/cifs-6.8.0-149-generic.json.xz --dump --show-secrets
  ```
  **Hasil (Iqbal, 13 Des 2026):** ✅
  - `smb2_seskey_list` 2 baris, format benar, session key terisi;
  - tidak ada password di kedua file dump (dicek dengan `cat`, tidak ada "Orion");
  - `eval tshark … $(cat tshark_args.txt)` → 8 baris "Decrypted SMB3" (Read `secret.txt`, `secret256.txt`; Write `stolen.txt`, `stolen256.txt`).

## 2026-12-13 (commit 11): pesan error dan pemeriksaan ISF
- **Apa:** v0.7.0.
  1. `check_cifs_isf()` dijalankan sebelum membaca sesi apa pun:
     - (a) tipe/member yang dibaca plugin harus ada (`REQUIRED_MEMBERS`), kalau tidak → ERROR "not a usable cifs.ko ISF";
     - (b) rilis kernel yang tercatat di ISF dibandingkan dengan `init_uts_ns.name.release` dump: beda → ERROR dan tidak ada output; tidak tercatat → WARNING lalu tetap jalan.
  2. Cek kewajaran per sesi (dialect dikenal, cipher id 0–4, SessionId ≠ 0). Gagal → WARNING (sekali) + `Note` "implausible values…".
  3. Pesan WARNING yang jelas untuk: `cifs.ko` tidak di-load; modul di-load tanpa sesi (dipindah ke `list_sessions`, supaya tidak muncul dua kali); `cifs_tcp_ses_list` tidak ditemukan.
  4. `tools/make_cifs_isf.sh` menamai input dwarf2json `cifs-<KVER>.ko`, sehingga rilis tercatat di `metadata.linux.types[].name`. Ini ISF standar; schema ISF menolak key metadata tambahan (`additionalProperties: false`), jadi rilis sengaja tidak disimpan di key baru.
  5. README: bagian *Troubleshooting*.
- **Kenapa:** sebelum commit ini, ISF dengan layout salah menghasilkan **output sampah tanpa peringatan** (uji: SessionId `0000…`, cipher `none (0xa75)`), dan ISF yang salah file hanya memberi pesan simbol generik.
- **Perubahan file lab:** `lab/isf/cifs-6.8.0-149-generic.json.xz` dibuat ulang dari debug `cifs.ko` yang sama (`lab/dbg/`) dengan nama input `cifs-6.8.0-149-generic.ko`. Tipe identik dengan ISF lama (dibandingkan `user_types`/`enums`/`base_types`), hash `.ko` sama (`5a2e29bb…`), SHA256 ISF baru `0563009f…e1d6`. ISF lama disimpan sebagai fixture `lab/isf-test/cifs-partialrelease.json.xz`.
- **Fixture uji** `lab/isf-test/` (lihat README di sana) + dua dump negatif sementara di folder sementara. Resep membuat ulang: reboot client → `avml acquire` (cifs belum di-load) → `modprobe cifs` → `avml acquire` (tanpa mount).
- **Uji, matriks 9 kasus:**

  | # | Kasus | Hasil |
  |---|---|---|
  | 1 | ISF benar | 2 baris, tanpa pesan |
  | 2 | ISF tanpa rilis (`cifs.ko`) | WARNING + 2 baris benar |
  | 3 | ISF spike lama (`6.8.0-149`, tanpa flavour) | ERROR mismatch, 0 baris |
  | 4 | ISF rilis lain (`6.1.0-99-amd64`) | ERROR mismatch, 0 baris |
  | 5 | offset digeser | WARNING + Note "implausible" di kedua baris |
  | 6 | ISF vmlinux sebagai `--cifs-isf` | ERROR "missing TCP_Server_Info, cifs_ses, cifs_tcon" |
  | 7 | dump tanpa `cifs.ko` | WARNING "not loaded", 0 baris |
  | 8 | `cifs.ko` tanpa sesi | WARNING "no SMB sessions", 0 baris |
  | 9 | #8 + `--dump` | WARNING tambahan, 0 file key |

- **Belum bisa diperbaiki dari plugin:** path `--cifs-isf` yang tidak ada → traceback `FileNotFoundError` dari CLI Volatility (terjadi sebelum plugin berjalan); didokumentasikan di README. Exit code tetap 0 pada ERROR (pola plugin Volatility: log + tanpa baris).
- **Perintah verifikasi #4 untuk Iqbal:**
  ```
  vol3 -f lab/samples/2026-12-13_samba-final-2sessions/smb3-client.lime linux.smb3keys.Smb3Keys --cifs-isf lab/isf-test/cifs-wrongrelease.json.xz
  ```
  **Hasil (Iqbal, 13 Des 2026, Volatility 3 Framework 2.29.0):** ✅ 0 baris data, hanya `ERROR … The cifs ISF was built for kernel 6.1.0-99-amd64, but this memory image runs kernel 6.8.0-149-generic. … Build a matching ISF with: tools/make_cifs_isf.sh 6.8.0-149-generic <dwarf2json> <out_dir>`.

## 2026-12-14 (commit 13): `make_cifs_isf.sh` untuk distro apa pun + cek vermagic
- **Apa:** argumen ke-4 opsional: paket debug (`.deb`/`.ddeb`) atau `cifs.ko` dengan DWARF (`.ko`, `.ko.xz`, `.ko.zst`, `.ko.gz`). Tanpa argumen ke-4, hanya kernel Ubuntu `*-generic` yang diunduh otomatis; kernel lain mendapat pesan yang menyebut `apt-get download linux-image-<release>-dbg`.
- **Cek baru:** `vermagic` dari `.modinfo` modul harus sama dengan rilis yang diminta, dan modul harus punya `.debug_info`.
- **Kenapa:** sebelum ini, stempel rilis di ISF hanya berasal dari argumen yang diketik. Paket kernel `-49` yang diberi argumen `-50` akan menghasilkan ISF salah yang tetap lolos pemeriksaan rilis di plugin. Sekarang stempel berasal dari modul itu sendiri.
- **Uji:**
  - tanpa argumen → usage;
  - Debian tanpa paket → error + petunjuk `apt-get download`;
  - `cifs-6.8.0-149.debug.ko` dengan rilis `6.8.0-150-generic` → ditolak (`built for kernel '6.8.0-149-generic'`);
  - `.ko` yang sama dengan rilis yang benar → ISF **byte-identik** dengan `lab/isf/cifs-6.8.0-149-generic.json.xz` (`0563009f…`);
  - paket Debian `linux-image-6.1.0-50-amd64-dbg_6.1.176-1_amd64.deb` (855 MB) → ISF dalam 77 detik; dibuat ulang dari `cifs.ko` hasil ekstraksi → byte-identik (`321ff394…`).

## 2026-12-14 (commit 14): diuji di kernel kedua, Debian 12 (6.1.0-50-amd64)
- **Kode plugin tidak berubah.** Yang baru hanya ISF `cifs.ko` Debian dan bagian README *Tested kernels*.
- **Lab:** VM `smb3-client-deb` (Debian 12.15 netinst, ISO diverifikasi GPG Debian CD signing key + SHA256; preseed `lab/vm/autoinstall/smb3lab_debian_preseed.cfg`; instalasi 8 menit tanpa intervensi). IP statis 192.168.100.30, NAT dilepas sebelum rekaman. `CONFIG_KALLSYMS_ALL=y` dicek (dibutuhkan supaya `cifs_tcp_ses_list` ada di symtab modul).
- **Simbol:** ISF vmlinux dari Abyss-W4tcher (banner identik dengan `/proc/version`). Paket `-dbg` diverifikasi lewat rantai apt: InRelease (Good signature, key bookworm) → SHA256 `Packages.xz` → SHA256 `.deb`. Validasi silang ISF cifs vs ISF vmlinux: 963 tipe, 6703 field, **0 beda**.
- **Sample internal** (`lab/samples-internal/`, tidak untuk publik): `2026-12-13_debian12-aes128` (1 sesi) dan `2026-12-13_debian12-2sessions` (AES-128-GCM + AES-256-GCM, `nosharesock`, `require_gcm_256=Y`). Ground truth dengan `smbinfo keys <file>`; panjang key 16/16 dan 32/32.
- **Hasil uji:**

  | Cek | 1 sesi | 2 sesi |
  |---|---|---|
  | Plugin vs `smbinfo` (SessionId, cipher, session key, C2S, S2C) | identik | identik |
  | KDF independen dari pcap (preauth SHA-512 + SP800-108) | C2S/S2C/signing sama | sama (AES-256: L=256) |
  | CMAC SESSION_SETUP final | frame 12 MATCH | AES-128 frame 12 MATCH; AES-256 frame 54: key di memori NO MATCH, key L=128 MATCH (perilaku `generate_key()` juga ada di 6.1) |
  | tshark `--dump` / session key saja | 20 / 20 paket | 18+18; tiap sesi hanya mendekripsi stream-nya sendiri |
  | Note AES-256 | – | muncul |
  | ISF Ubuntu pada dump Debian, dan sebaliknya | ERROR mismatch, 0 baris | |

- **Kebersihan dump 2 sesi:** nama host/username/folder profil/IP LAN sebagai teks = 0; LAN#1 biner 6 hit = pointer kernel (pasangan `list_head`), bukan IP. **Tetapi** `/etc/resolv.conf` VM berisi DNS server host (router) dari boot pertama via NAT, dan IP itu ada di dump. Jadi sample Debian tetap **internal**. Temuan yang sama juga ada di sample publik Ubuntu (lihat chat, menunggu keputusan Iqbal).
- **Pembersihan:** paket `-dbg` 855 MB dihapus; `lab/dbg/cifs-6.1.0-50-amd64.debug.ko` (26 MB) disimpan untuk reproduksi.
- **Perintah verifikasi #5 untuk Iqbal**, percobaan 1 (14 Des): `vol3 -f …debian12-2sessions/smb3-client-deb.lime linux.smb3keys.Smb3Keys --cifs-isf lab/isf/cifs-6.1.0-50-amd64.json.xz` → `Unsatisfied requirement …kernel.layer_name / symbol_table_name`. **Penyebab:** alias `vol3` Iqbal memakai instalasi `/mnt/d/tools/volatility3` yang hanya punya ISF kernel Ubuntu di `symbols/linux/`; ISF kernel Debian hanya ada di `lab/symbols`. Bukan bug plugin (Volatility berhenti sebelum plugin jalan). Diuji dengan interpreter `vol3` Iqbal + `-s lab/symbols` → 2 baris benar. README sekarang menjelaskan letak ISF kernel (commit 15).
- **Perintah verifikasi #5**, percobaan 2: `vol3 -s lab/symbols -f lab/samples-internal/2026-12-13_debian12-2sessions/smb3-client-deb.lime linux.smb3keys.Smb3Keys --cifs-isf lab/isf/cifs-6.1.0-50-amd64.json.xz`. **Hasil (Iqbal, 14 Des 2026, Volatility 3 Framework 2.29.0):** ✅ Iqbal memilih menyalin ISF kernel Debian ke `symbols/linux/` instalasinya (SHA256 identik dengan `lab/symbols/linux/…`, `549f61ec…`), lalu menjalankan perintah **tanpa** `-s`. Dua baris, semua kolom sama dengan ground truth dan dengan run sebelumnya:
  - `822620ed00000000` AES-256-GCM, session key `9a035e00…c3c4`, C2S `76312f39…117c` (32 B), S2C `dffbe71e…775c` (32 B), signing `20f2a90d…6b6d`, Note L=256;
  - `f16ba82b00000000` AES-128-GCM, session key `fa756c13…309b`, C2S `c90f0e78…8e7d`, S2C `f04fec88…4a3c`, signing `b2e1a9c5…264f`.

## 2026-12-14 (commit 15): README, letak ISF kernel *(entri susulan, ditulis 17 Des 2026)*
Commit `cac47fb` tidak punya entri sendiri. Waktu itu perubahannya hanya disebut di entri commit 14 ("README sekarang menjelaskan letak ISF kernel"). Entri ini dibuat dari diff commit tersebut.
- **Apa:** dua tambahan di README, tanpa perubahan kode.
  - Satu paragraf di *Tested kernels*: ISF **kernel** dicari Volatility sendiri lewat banner, jadi taruh di `symbols/linux/` Volatility atau berikan direktorinya dengan `-s`. Ditambah catatan bahwa `-s` menambah direktori default, bukan menggantinya. Kalau ISF kernel tidak ada, Volatility berhenti sebelum plugin jalan. ISF **cifs** selalu lewat `--cifs-isf`.
  - Satu baris troubleshooting: `Unsatisfied requirement plugins.Smb3Keys.kernel.layer_name` / `…symbol_table_name`.
  - Di commit yang sama, entri commit 14 diperbarui dengan percobaan 1 verifikasi #5.
- **Kenapa:** percobaan 1 verifikasi #5 gagal dengan pesan itu. Instalasi `vol3` Iqbal belum punya ISF kernel Debian, dan README belum menjelaskan di mana ISF kernel harus diletakkan.
- **Uji:** tidak tercatat (hanya dokumen). Perilaku yang dijelaskan dicek lewat percobaan 2 verifikasi #5 (commit 16): Iqbal menyalin ISF kernel Debian ke `symbols/linux/` instalasinya, dan perintahnya berhasil tanpa `-s`.
- **Perintah verifikasi:** tidak ada yang baru, karena tercakup verifikasi #5.

## 2026-12-14 (commit 17): lisensi BSD-2-Clause-Patent
- **Apa:**
  - file `LICENSE`: teks resmi SPDX `BSD-2-Clause-Patent` (diambil dari `spdx/license-list-data`; isinya identik dengan LICENSE FKIE selain baris copyright), baris pertama `Copyright (c) 2026 Iqbal Ilmi (4Better)`;
  - header `SPDX-License-Identifier` + baris copyright di `plugins/linux/smb3keys.py`, `tools/make_cifs_isf.sh`, `tools/verify_signing_key.py`. Header lama plugin ("PoC … Spike … Volatility Software License 1.0") diganti;
  - bagian *License* di README.
- **Kenapa:** keputusan Iqbal 14 Des, dengan bahan dari `research/07_license.md`. VSL 1.0 (bagian *Contributing*) menetapkan BSD-2-Clause-Patent untuk kode yang dikontribusikan ke Volatility Foundation, dan FKIE memakai lisensi yang sama.
- **Perbaikan DEVLOG:** mulai entri `make_cifs_isf.sh`, nomor commit bergeser satu karena commit verifikasi #4 (`80424ef`) tidak ikut terhitung. Sekarang nomornya mengikuti `git log --reverse`: `make_cifs_isf.sh` = 13, Debian = 14, README letak ISF kernel = 15, verifikasi #5 = 16, commit ini = 17.
- **Uji:**
  - AST Python sebelum dan sesudah **identik** untuk kedua file `.py` (yang berubah hanya komentar);
  - teks usage `make_cifs_isf.sh` identik (rentang `sed` digeser dari `2,16p` ke `5,19p` karena ada 3 baris header baru), dan `bash -n` OK;
  - `ruff check` dan `ruff format --check` dengan konfigurasi upstream lolos;
  - `vol -p plugins linux.smb3keys.Smb3Keys -h` memuat plugin.
- **Perintah verifikasi untuk Iqbal:** tidak ada, karena perilaku tidak berubah. Cukup cek baris 1 `LICENSE` dan baris 1–2 file plugin.

## 2026-12-14 (commit 18): README final, dan ISF cifs yang sudah diuji di `isf/`
- **Apa:**
  - README ditulis ulang menjadi versi final:
    - ringkasan dengan contoh sebelum/sesudah dekripsi;
    - *Quick start* memakai sample publik;
    - instalasi, serta tabel opsi dan kolom output (asal field di `cifs.ko` + artinya);
    - *How it works* (diagram traversal) dan *Limitations*;
    - *Validation* dengan matriks 4 image × 4 cek;
    - *The memory sample*, *Related work*, *Development process*.
  - Isi bagian lama (dekripsi, `--dump`, `--show-secrets`, troubleshooting, tested kernels, temuan validasi) dipertahankan.
  - `isf/`: ISF `cifs.ko` untuk kedua kernel yang diuji, plus `isf/README.md` (paket sumber, SHA256 `cifs.ko` debug, SHA256 ISF, cara memeriksa ulang).
- **Kenapa:**
  - Keputusan Iqbal 14 Des: lanjut ke tahap dokumentasi.
  - ISF dimasukkan ke repo supaya juri bisa menjalankan plugin pada sample tanpa membangun ISF sendiri (paket debug Ubuntu ±1,7 GB).
- **Uji:**
  - *Walkthrough* Quick start di direktori bersih: ISF kernel dari URL Abyss (SHA256 sama dengan salinan lokal, `44a48339…`), ISF cifs dari `isf/`.
    - **Temuan:** Volatility menolak `-o out` kalau direktorinya belum ada (`vol: error: The output directory specified does not exist`). Karena itu README sekarang memuat `mkdir -p out`, ditambah satu baris troubleshooting.
    - Setelah itu: 2 sesi, 105 detik, dua file key. Perintah tshark di README menghasilkan 4 baris Read/Write; `--export-objects` menghasilkan 4 file yang isinya sama dengan file di share.
  - Angka simbol di README diukur langsung, tidak diambil dari simulasi. Plugin uji sekali pakai (di scratchpad, tidak masuk repo) pada sample publik:
    - `cifs.ko` punya **6950** simbol runtime;
    - `cifs_tcp_ses_list` ada di indeks **5286**;
    - `module.get_symbol("cifs_tcp_ses_list")` bawaan Volatility = **None**.
    - Hasil ini mengonfirmasi simulasi di `research/05` §0.3 (≈6995/≈5331), dan backlog #8 selesai.
  - Klaim `CONFIG_KALLSYMS_ALL` dan `kfree_sensitive` dicek ke source v6.8: `is_core_symbol()` di `kernel/module/kallsyms.c`, `sesInfoFree()` di `fs/smb/client/misc.c`.
  - Matriks validasi ditulis apa adanya: KDF independen **belum pernah** dijalankan pada sample privat (server Windows), jadi tertulis "not run".
- **Di luar repo:**
  - `expected_output.txt` (output walkthrough, renderer default) ditambahkan ke folder sample publik, dan README sample diperbarui.
  - `plugin_output_v0.2.0.txt` dipindah ke `lab/samples-internal/old_outputs/`.
  - `SHA256SUMS` sample tidak berubah (3 file data; `sha256sum -c` OK).
- **Masih placeholder:** `<repository URL>` dan link unduhan sample. Keduanya diisi saat submit.
- **Perintah verifikasi #6 untuk Iqbal:** ikuti *Quick start* di README dari nol di direktori baru, dengan `vol3` milikmu di tempat `vol`, tanpa bantuan. Catat setiap langkah yang membingungkan atau gagal.
  - **Hasil (Iqbal, 22 Des 2026, `vol3` develop 2.29.0 `d65e75a`, tshark 4.6.10):** ✅ di folder baru `lab/tmp/verif6`, dengan clone dari commit `8eaa92b`.
    - `sha256sum -c` sample (3 file) dan ISF kernel yang diunduh: OK.
    - Dua sesi; output plugin sama persis dengan `expected_output.txt` (`diff` kosong).
    - tshark dengan `out/tshark_args.txt`: 4 baris Read/Write (frame 89, 95, 108, 121).
    - `--export-objects`: 4 file, termasuk `RAHASIA-LAB: proyek fiktif ORION, kode 7731`.
  - **Beda dari README:** clone dari folder lokal (repo belum publik), sample lewat symlink, `--cache-path` di D, dan `tee` + `diff` ditambahkan. Perintahnya sudah disiapkan sebelumnya, jadi ini bukan uji "tanpa bantuan" seperti rencana awal. Iqbal tidak melaporkan langkah yang membingungkan. Clone dari URL GitHub dan unduhan sample belum teruji.

## 2026-12-14 (commit 19): write-up, demo, dan koreksi dokumentasi
- **Apa:**
  - `docs/WRITEUP.md`: draf write-up untuk juri (bahasa Inggris). Isinya:
    - ringkasan dan motivasi (skenario IR, kenapa alat yang ada belum cukup);
    - cara kerja dan lima tantangan teknisnya;
    - validasi dan tiga temuan;
    - alasan layak menang, dipetakan ke enam kriteria juri;
    - batasan dan rencana lanjutan, *Development process*, memory sample, referensi.
  - `demo/demo.sh` + `docs/DEMO.md`: demo 5 langkah pada sample publik (pcap terenkripsi → key → dekripsi → file → atribusi per sesi), cara merekam, dan naskah narasi.
  - README:
    - tiga baris troubleshooting baru: `global_secflags not found`, panjang key yang melebihi field, dan `--dump` tanpa sesi. Sekarang kesembilan pemanggilan `vollog.warning/error` di plugin tercakup;
    - kalimat `CONFIG_CIFS_DEBUG_DUMP_KEYS` dibatasi pada kernel yang benar-benar dicek (config Ubuntu 6.8.0-149: `is not set`);
    - tautan ke demo.
- **Koreksi commit 18:**
  - `isf/*.json.xz` sempat tidak ter-commit karena aturan `.gitignore` `*.json.xz`, padahal pesan commit menyebut ISF ikut dikirim.
  - Diperbaiki dengan pengecualian `!isf/*.json.xz` lalu `git commit --amend`. Ini aman karena repo lokal dan belum pernah di-push.
  - Hash commit 18 sekarang `097ba52`. Entri DEVLOG commit 18 belum menyebut perubahan `.gitignore`, jadi dicatat di sini.
- **Kejujuran write-up:**
  - "I" hanya dipakai untuk tindakan Iqbal: memilih ide, menemukan FKIE, menetapkan aturan, menyetujui perubahan, verifikasi. Sisanya ditulis netral.
  - Klaim yang terlalu kuat dikoreksi, misalnya "every key was checked four ways" menjadi: KDF independen hanya ada untuk 5 dari 6 sesi (sample Windows: tidak dijalankan).
- **Uji:**
  - `demo/demo.sh` dijalankan penuh sekali (108 detik): 102/102 frame terenkripsi berhasil didekripsi, 4 file ditemukan kembali, 51 + 51 frame per stream TCP;
  - teks usage dan `bash -n` OK (`shellcheck` tidak terpasang);
  - bug yang ketemu sebelum uji: `tshark | head` + `pipefail` bisa menghentikan skrip secara acak (SIGPIPE), jadi output tshark sekarang ditulis ke file dulu.
- **Di luar repo:** `kdf_check.py` (cek KDF independen) disalin dari scratchpad ke `lab/validation/` supaya tidak hilang saat reboot.
- **Untuk Iqbal (bukan perintah vol3):**
  - baca `docs/WRITEUP.md`, terutama baris author dan bagian 8, karena semua kalimat "I" di sana adalah klaim atas namamu;
  - perintah demo untuk direkam ada di `docs/DEMO.md`.

## 2026-12-14 (commit 20): skrip shell executable di git; header SPDX dicek ulang
- **Apa:** mode `tools/make_cifs_isf.sh` dan `demo/demo.sh` di index git diubah dari 100644 menjadi 100755 (`git update-index --chmod=+x`). Isi file tidak berubah (blob hash sama).
- **Kenapa:**
  - Repo ada di drive Windows (`/mnt/d`, drvfs), jadi git memakai `core.fileMode=false` dan tidak pernah menyimpan bit executable.
  - Akibatnya, siapa pun yang meng-clone repo lalu menjalankan `tools/make_cifs_isf.sh …` persis seperti di README akan mendapat `Permission denied`.
  - Bug ini sudah ada sejak commit pertama (untuk `make_cifs_isf.sh`) dan tidak terlihat di lab, karena di `/mnt/d` semua file tampil `rwx`.
- **Uji:** isi index diekspor ke filesystem Linux (`git checkout-index -a`) sebelum commit:
  - kedua skrip `-rwxr-xr-x`;
  - `./tools/make_cifs_isf.sh` dan `./demo/demo.sh` langsung jalan tanpa `bash` di depannya (teks usage, exit 2);
  - file plugin tetap `rw-r--r--` (diimpor Volatility, tidak dieksekusi).
- **Header SPDX dicek ulang atas permintaan Iqbal:**
  - keempat file kode (`plugins/linux/smb3keys.py`, `tools/make_cifs_isf.sh`, `tools/verify_signing_key.py`, `demo/demo.sh`) memuat `SPDX-License-Identifier: BSD-2-Clause-Patent` dan `Copyright (c) 2026 Iqbal Ilmi (4Better)`, yang tiga pertama sejak commit 17 dan demo sejak commit 19;
  - tidak ada sisa header lama ("PoC", "Spike", "Volatility Software License"), jadi header tidak diubah.

## 2026-12-14 (commit 21): kompatibel dengan release Volatility terbaru; klaim yang terlalu mutlak dikoreksi
Pemicu: review dari luar (ditempel Iqbal) yang meminta klaim diverifikasi. Ini prioritas 1 dari rencana yang Iqbal setujui.
- **Bug kompatibilitas (kode):**
  - Release resmi terbaru Volatility 3 adalah **v2.28.2** (17 Sep 2026). Semua tes sebelumnya memakai framework 2.29.0 dari branch develop.
  - Di v2.28.2 plugin langsung gagal: `Framework interface version 2.28 is incompatible with required version 2.29`. Penyebabnya, sejak commit 1 (PoC) plugin mematok `_required_framework_version = (2, 29, 0)`, yaitu versi develop yang kebetulan dipakai.
  - API yang benar-benar dibutuhkan adalah `linux_modules.Modules` 3.x, dan itu sudah dijaga `VersionRequirement` (v2.28.2 menyediakan 3.0.2). Jadi syaratnya diturunkan ke `(2, 0, 0)`, seperti 21 plugin Linux bawaan. Versi plugin naik ke 0.7.1.
  - Aturan kontes mensyaratkan Volatility 3 terbaru. Tanpa perbaikan ini, juri yang memakai release resmi tidak bisa menjalankan plugin sama sekali.
- **Teks `Note` di plugin:** "does not match on-wire signatures" diganti "a Samba 4.19.5 server signs with L=128". Klaim lama lebih luas dari buktinya, karena yang diuji hanya server Samba. `expected_output.txt` di folder sample publik ikut diperbarui (tidak termasuk `SHA256SUMS`).
- **Temuan 5.1 dirumuskan ulang:**
  - MS-SMB2 §3.1.4.2 dibaca langsung. `L` ditentukan dari `Connection.CipherId` saja ("If Connection.CipherId is AES-256-CCM or AES-256-GCM, 'L' value is initialized to 256"), tanpa pengecualian untuk signing key.
  - Jadi kernel mengikuti teks harfiah spesifikasi, dan **klaim lama "non-standard" / "server L=128 sesuai spesifikasi" salah**. Rumusan baru: kernel dan Samba 4.19.5 berbeda; server Windows dengan AES-256 belum diuji.
  - Kernel mainline v7.4-rc7 juga dicek, dan `generate_key()` masih sama dengan v6.8.
- **Klaim lain yang dikoreksi:**
  - "could only be read on the live machine" → "as far as we know, no public tool…";
  - batas 4096: dicatat bahwa pesannya hanya muncul di level debug, dan bahwa batas ini masih ada di release 2.28.2 maupun develop (Des 2026);
  - docstring "~7500" diganti angka hasil ukur (6950).
- **Multichannel** ditambahkan ke limitations. Komentar kernel di `generate_smb3signingkey()` (mainline) menyebut semua channel berbagi encryption/decryption key, tapi tiap channel punya signing key sendiri (`ses->chans[i].signkey`).
- **Uji:**
  - Di release v2.28.2 (git worktree di scratchpad dari clone lab, tanpa menyentuh instalasi Iqbal): jalan, baris output identik dengan `expected_output.txt`, file key identik (58 detik).
  - Di develop 2.29.0: output byte-identik dengan `expected_output.txt` yang baru (93 detik).
  - `ruff check` dan `ruff format --check` bersih.
- **Di luar repo:** deck `slides/…smb3keys (v2).pptx` disamakan dengan semua koreksi ini. File lama tidak bisa ditimpa karena sedang terbuka di PowerPoint.
- **Verifikasi Iqbal #7** (dengan `vol3` milikmu, yaitu develop `d65e75a`):
  `vol3 -s <symbols> -p smb3keys/plugins -f <sample>/smb3-client.lime linux.smb3keys.Smb3Keys --cifs-isf smb3keys/isf/cifs-6.8.0-149-generic.json.xz`
  Yang dicek: dua baris sesi, dan kolom `Note` baris AES-256 berbunyi "…a Samba 4.19.5 server signs with L=128".
  - **Hasil (Iqbal, 22 Des 2026, Volatility release 2.28.2, Python 3.14.10):** ✅ banner `Volatility 3 Framework 2.28.2`; dua sesi; semua baris setelah banner sama persis dengan `expected_output.txt`, termasuk teks `Note`.
  - **Beda dari perintah di atas:** yang dijalankan release 2.28.2 (`lab/tools/vol-2.28.2`), bukan `vol3` develop. Versi develop dengan sample yang sama sudah terbukti di verifikasi #6, sedangkan 2.28.2 adalah yang diperbaiki commit ini.

## 2026-12-14 (commit 22): teknik module-ISF jadi tool umum (`make_module_isf.sh`, `check_module_isf.py`)
Prioritas 2 dari rencana yang Iqbal setujui: menonjolkan kontribusi yang lebih umum dari satu plugin, supaya entri ini tidak terbaca sebagai "XFRM versi SMB".
- **Apa:**
  - `tools/make_module_isf.sh <module> <release> <dwarf2json> <out_dir> [<pkg|ko>]`: logika `make_cifs_isf.sh` dengan nama modul sebagai parameter. Pengecekan baru: field `name=` di `.modinfo` harus sama dengan modul yang diminta. Field dicocokkan per field yang dipisah NUL, supaya `filename=…` tidak salah tangkap.
  - `tools/make_cifs_isf.sh` sekarang pembungkus tipis (`exec make_module_isf.sh cifs "$@"`), dengan argumen dan teks usage yang sama, karena README dan pesan error plugin merujuk ke sana.
  - `tools/check_module_isf.py`: versi rapi dari skrip cross-check yang dulu menghasilkan angka 1016/7020. Ia membandingkan ukuran dan offset setiap tipe yang ada di ISF modul dan ISF kernel, mencocokkan release dengan `linux_banner` ISF kernel, dan exit 1 kalau ada beda.
  - README: bagian baru "Reusing the approach for other kernel modules" (resep 3 langkah + tabel hasil), dan contoh cek ISF.
  - Write-up: Summary, §3.1, kriteria Creativity, dan future work ksmbd.
  - Di luar repo: slide 14 deck.
- **Temuan saat menguji:**
  - Cross-check ksmbd awalnya gagal di satu tipe: `struct channel`, 24 byte di ksmbd vs 248 byte di kernel. Itu bukan ISF yang rusak, melainkan dua struct berbeda dengan nama sama (milik ksmbd: signing key 16 byte + pointer `conn`).
  - Tool sekarang memisahkan "bentrok nama" (kurang dari separuh nama field sama; dilaporkan, bukan error) dari "layout berbeda" (error).
  - Versi pertama heuristik ini terlalu longgar: semua perbedaan field dianggap bentrok, sehingga kasus negatif (kernel lain) menyembunyikan 111 tipe. Diperketat sebelum commit.
- **Uji, semua dari paket debug lokal, satu job berat sekaligus:**
  - `cifs` Ubuntu dibangun lewat wrapper dari `.ddeb` (118 detik), `cifs` Debian dari `.ko` debug: keduanya **byte-identik** dengan ISF di `isf/` (JSON dan `.xz`).
  - `ksmbd` Ubuntu dari `.ddeb`: tipe identik dengan ISF ksmbd lama di `lab/isf/` (metadata diabaikan).
  - Cross-check:
    - cifs Ubuntu 1016 tipe / 7020 offset / 0 beda;
    - cifs Debian 963 / 6703 / 0;
    - ksmbd 1354 / 9390 / 0, + 1 bentrok nama;
    - kontrol negatif (cifs Ubuntu vs kernel Debian): 1377 offset beda, release tidak ada di banner, exit 1.
  - Kasus negatif `make_module_isf.sh`, semuanya ditolak tanpa meninggalkan file: `ksmbd.ko` sebagai `cifs`, `cifs.ko` Debian sebagai Ubuntu, `ksmbd.ko` tanpa debug info, kernel non-Ubuntu tanpa paket.
  - `ruff` bersih.
- **Catatan aturan "jangan sentuh ksmbd":** yang dilakukan hanya membangun dan mengecek ISF `ksmbd.ko` sebagai uji tool, atas permintaan Iqbal. Tidak ada kode yang membaca sesi ksmbd.
- **Verifikasi Iqbal #8:**
  `python3 smb3keys/tools/check_module_isf.py smb3keys/isf/cifs-6.8.0-149-generic.json.xz <symbols>/linux/Ubuntu_6.8.0-149-generic_6.8.0-149.149_amd64.json.xz`
  Harapan: `release 6.8.0-149-generic found…` dan `shared types 1016, field offsets compared 7020, offset differences 0, size differences 0`, exit 0.
  - **Hasil (Iqbal, 22 Des 2026, Python 3.14.10):** ✅ release ditemukan di `linux_banner`; 1016 tipe, 7020 offset, 0 beda offset, 0 beda ukuran; `list_head` 16, `module` 1280, `task_struct` 13760 byte di kedua ISF; exit 0.

## 2026-12-14 (commit 23): SMB 3.0, 3.0.2 dan AES-128-CCM teruji (tanpa perubahan kode)
Bagian non-Kerberos dari prioritas 3.
- **Rekaman** (internal, `lab/samples-internal/2026-12-14_ccm-3sessions/`):
  - Server Samba sementara diubah ke `server min protocol = SMB3_00` dan `server smb3 encryption algorithms = AES-128-CCM`; `labuser` ditambahkan lagi.
  - Tiga mount sealed di client Ubuntu 6.8: `vers=3.0`, `vers=3.0.2` (`nosharesock`), `vers=3.1.1` (`nosharesock`). Lalu baca/tulis file, `smbinfo keys` pada file, AVML, stop tcpdump.
  - Sesudahnya server dikembalikan ke konfigurasi final (`SMB3_11`, GCM) dan `labuser` dihapus lagi (lihat commit 24, langkah restore).
- **Hasil uji:**
  - Plugin v0.7.1 tanpa perubahan: 3 sesi, dialek `0x0300` / `0x0302` / `0x0311`, semuanya `AES-128-CCM`.
  - Ground truth: 9 dari 9 kunci (session, ServerIn, ServerOut) sama dengan `smbinfo keys`.
  - tshark (4.6.6): **181 dari 181** frame terenkripsi didekripsi (62 + 62 + 57), 0 tanpa kunci; 6 file terekstrak.
  - KDF independen: `lab/validation/kdf_check.py` diperluas untuk SMB 3.0/3.0.2 (label tetap `SMB2AESCCM`+`ServerIn `/`ServerOut`, `SMB2AESCMAC`+`SmbSign`, tanpa preauth hash). Semua cocok.
  - CMAC respons SESSION_SETUP final cocok untuk ketiga sesi.
- **Fakta dari source:** `build_encrypt_ctxt()` (v6.8 dan mainline) tidak pernah menawarkan AES-256-CCM, jadi cipher itu ditulis "tidak terjadi", bukan "belum diuji".
- **Sample tetap internal:** leak scan belum dijalankan (2 GB, berat). Sample tidak akan dibagikan.
- **Verifikasi Iqbal #9:**
  `vol3 -s <symbols> -p smb3keys/plugins -f lab/samples-internal/2026-12-14_ccm-3sessions/smb3-ccm.lime linux.smb3keys.Smb3Keys --cifs-isf smb3keys/isf/cifs-6.8.0-149-generic.json.xz`
  Harapan: 3 baris, dialek `0x0300`, `0x0302`, `0x0311`, cipher `AES-128-CCM`. Kolom Session key, C2S key, S2C key sama dengan `Session Key`, `ServerIn  Key`, `ServerOut key` di `ground_truth_keys.txt` folder yang sama.
  - **Hasil (Iqbal, 22 Des 2026, `vol3` develop 2.29.0):** ✅ 3 sesi, `AES-128-CCM`, `Note` kosong: `8f1322c100000000` (`0x0311`), `cf97db7100000000` (`0x0302`), `334e386800000000` (`0x0300`). 9 dari 9 key di `ground_truth_keys.txt` ada di output, masing-masing di kolom yang benar (Session key, C2S = `ServerIn`, S2C = `ServerOut`).

## 2026-12-14 (commit 24): Kerberos teruji; perbaikan file kunci Wireshark untuk FullSessionKey (v0.8.0)
Bagian Kerberos dari prioritas 3. Selesai pada 14 Des, jauh sebelum time-box 18 Des malam.
- **Lab:**
  - Disk D: tinggal ±9,6 GB, jadi VM server tidak di-clone. Diambil snapshot VirtualBox `pre-addc` sebelum server diubah.
  - Server dijadikan **Samba AD DC** 4.19.5: realm `LAB.TEST`, domain `LAB`, DNS internal. Paket `samba-ad-dc`, `winbind`, `krb5-user` diunduh di WSL dari arsip Ubuntu (index ditandatangani, dicek dengan keyring Ubuntu dari VM), lalu dipasang dengan `dpkg -i`; VM tetap tanpa internet.
  - Ada share `krbshare` (enkripsi wajib), dan user domain `kerbuser`.
  - Dua password baru, `Lab-DC-Admin-2026!` dan `Lab-Krb5-User-2026!`, sejak awal dianggap **publik**.
  - Client: `/etc/krb5.conf` realm `LAB.TEST`, entri `/etc/hosts`, `kinit kerbuser` (ticket `aes256-cts-hmac-sha1-96`).
  - Rekaman `lab/samples-internal/2026-12-14_krb5-2sessions/` (internal): tcpdump port 445 + 88, mount `sec=krb5,cruid=0,seal` AES-128-GCM lalu AES-256-GCM (`require_gcm_256=Y`, `nosharesock`), tulis/baca file, `smbinfo keys`, AVML.
- **Bug yang ditemukan:**
  - Kerberos memberi session key **32 byte**. Untuk sesi AES-256, kernel memakai seluruhnya (FullSessionKey) untuk C2S/S2C; ini perilaku commit mainline `5be7a0cef322` (Mei 2026, `Cc: stable`), dan Ubuntu 6.8.0-149 jelas membawanya.
  - Wireshark/tshark 4.6.6 menolak Session Key > 16 byte dan **berhenti** (exit 1), jadi sesi lain pun tidak terdekripsi (0 dari 120 frame).
  - Dengan 16 byte pertama, sesi AES-256 tetap 0 dari 60 frame: `smb2_generate_decryption_keys()` menganggap kunci eksplisit 32 byte "tidak ada" (hanya slot 16 byte yang dicek), lalu menurunkan ulang dari session key 16 byte dan menimpa kunci yang benar.
  - Tanpa session key: 60 dari 60.
  - Dengan NTLM masalah ini tidak terlihat, karena kunci hasil turunan ulang Wireshark kebetulan sama dengan kunci yang benar.
- **Perbaikan (plugin v0.8.0):**
  - `smb_session_key()`: kolom Session key = apa yang dicetak `smbinfo keys` (`cifs_dump_full_key()` mainline). Isinya seluruh kunci untuk SMB 3.1.1 + AES-256, dan 16 byte pertama (SessionKey) untuk lainnya. Note menjelaskan kalau kunci autentikasi lebih panjang.
  - `uat_line()`: session key > 16 byte dikosongkan di file kunci.
- **Uji:**
  - Kerberos: kedua sesi `Auth = Kerberos`; ground truth `smbinfo` cocok.
  - tshark: **120 dari 120**.
  - `kdf_check.py` (sekarang memakai data TCP hasil reassembly, karena AP-REQ lebih besar dari satu segmen; signing dari 16 byte pertama): C2S/S2C AES-256 = KDF dari **32 byte**.
  - Signing AES-128 cocok dengan CMAC. AES-256: kunci di memori = L=256, Samba menandatangani dengan L=128 (temuan 5.1 juga berlaku untuk Kerberos).
  - Regresi:
    - sample publik: `expected_output.txt` dan file kunci byte-identik;
    - CCM: identik dengan v0.7.1;
    - Debian: kunci dan file kunci identik dengan output 13 Des, 102 dari 102 terdekripsi.
  - Volatility **release 2.28.2**: output Kerberos identik dengan develop.
    - Catatan jujur: run 2.28.2 pertama ternyata memakai develop, karena `python -I` tidak memasukkan direktori `vol.py` ke `sys.path` (banner 2.29.0). Diulang dengan `PYTHONPATH` worktree; banner 2.28.2.
  - `ruff` bersih.
- **Kolom User untuk Kerberos = `root`**: itu `username` dari mount; `cifs_ses` tidak menyimpan principal (cek `struct cifs_ses` v6.8). Didokumentasikan; menampilkan `cred_uid` masuk future work.
- **Restore lab:**
  - Snapshot `pre-addc` di-restore, lalu `smb.conf` final dikembalikan (`SMB3_11`, AES-128/256-GCM); `labuser` dihapus lagi (`pdbedit -L` kosong); `winbind` dilepas; snapshot di-merge.
  - Yang tersisa: file fiktif `ccm*.txt` di share server; `krb5.conf`, entri hosts, `krb5-user`, dan file rekaman di `/root/lab-ccm`, `/root/lab-krb5` di VM client (tidak memengaruhi sample publik yang sudah direkam).
- **Verifikasi Iqbal #10** (dari `/mnt/d/ctf/Vol3-Plugin-Contest`):
  ```
  mkdir -p out-krb
  vol3 -o out-krb -s <symbols> -p smb3keys/plugins -f lab/samples-internal/2026-12-14_krb5-2sessions/smb3-krb5.lime linux.smb3keys.Smb3Keys --cifs-isf smb3keys/isf/cifs-6.8.0-149-generic.json.xz --dump
  eval tshark -r lab/samples-internal/2026-12-14_krb5-2sessions/smb3-krb5.pcap $(cat out-krb/tshark_args.txt) -Y "'smb2.header.transform.nonce && smb2.cmd'" | wc -l
  ```
  Harapan:
  - 2 baris `Kerberos`; Session key sesi AES-256 64 hex (32 byte), sesi AES-128 32 hex (sama dengan `smbinfo`);
  - baris `c33e81c200000000` di `out-krb/smb2_seskey_list` berbentuk `c33e81c200000000,,…` (session key kosong);
  - perintah tshark mencetak `120`.
  - **Hasil (Iqbal, 22 Des 2026, `vol3` develop 2.29.0, tshark 4.6.10):** ✅ 2 sesi `Kerberos`; Session key `c33e81c200000000` (AES-256-GCM) 64 hex, `63aed79c00000000` (AES-128-GCM) 32 hex; 6 dari 6 key `ground_truth_keys.txt` cocok; session key sesi AES-256 kosong di `smb2_seskey_list`; tshark mendekripsi 120 frame.

## 2026-12-14 (commit 25): `make_module_isf.sh` menanyakan versi paket Ubuntu ke Launchpad
Bug di tool prioritas 2, ditemukan saat mulai prioritas 4 (kernel 5.15).
- **Masalah:**
  - Skrip menyusun nama dbgsym sebagai `<ABI>.<nomor ABI>`, misalnya `6.8.0-149.149`. Itu hanya kebetulan benar.
  - `5.15.0-204-generic` versinya `5.15.0-204.214`, sehingga download 404.
  - API Launchpad juga menunjukkan bahwa `6.8.0-149-generic` punya **dua** build: `6.8.0-149.149` (24.04) dan `6.8.0-149.149~22.04.1` (HWE 22.04). Nama release-nya sama persis, jadi `vermagic` pun tidak bisa membedakannya.
- **Perbaikan:**
  - Skrip memanggil `getPublishedBinaries` Launchpad untuk `linux-image-unsigned-<release>` dan mengambil versi amd64.
  - Kalau hanya satu, versi itu dipakai. Kalau lebih, skrip berhenti (exit 2) dan menampilkan daftarnya; pengguna memilih lewat `UBUNTU_VERSION=<versi>` sesuai banner image, `(Ubuntu <versi>-generic …)`.
  - Versi dicek dengan regex sebelum masuk URL.
  - Contoh di README dan `isf/README.md` sekarang memakai `UBUNTU_VERSION=6.8.0-149.149` untuk 6.8.
- **Uji:**
  - `5.15.0-204-generic` tanpa variabel: versi `5.15.0-204.214` ditemukan, `.ddeb` 1,08 GB terunduh, ISF jadi.
  - Cross-check `check_module_isf.py` terhadap ISF kernel Abyss: 1087 tipe / 7715 offset / 0 beda.
  - `6.8.0-149-generic` tanpa variabel: berhenti, menampilkan kedua versi, exit 2, tanpa file output.
  - `UBUNTU_VERSION='1;rm'`: ditolak, exit 2.
  - URL dengan `UBUNTU_VERSION=6.8.0-149.149` → HTTP 200, ukuran 1 748 592 812 byte, sama dengan `.ddeb` yang dulu dipakai untuk ISF di `isf/`.
  - `bash -n` dan usage text kedua skrip OK.
- **Verifikasi Iqbal #11** (cukup cek perilaku, tanpa download besar): `TMPDIR=$PWD/lab/tmp smb3keys/tools/make_cifs_isf.sh 6.8.0-149-generic lab/bin/dwarf2json lab/tmp/x` (dari `/mnt/d/ctf/Vol3-Plugin-Contest`; `TMPDIR` supaya folder kerja skrip juga di D). Harapan: daftar dua versi, pesan `Run again with UBUNTU_VERSION=…`, exit 2 (`echo $?`).
  - **Hasil (Iqbal, 22 Des 2026):** ✅ dua versi terdaftar (`6.8.0-149.149`, `6.8.0-149.149~22.04.1`), pesan `Run again with UBUNTU_VERSION=<version> …`, exit 2, tanpa download.
  - Cek tambahan "folder output kosong" (`ls -A … | wc -l`) mencetak `1`, bukan `0`. Penyebabnya perintah cek itu, bukan tool: `ls` Iqbal adalah alias `ls -lah`, sehingga baris `total 0` ikut terhitung. `find` mengonfirmasi folder itu berisi 0 file.

## 2026-12-14 (commit 26): kernel 5.15 (Ubuntu 22.04) didukung dan teruji (v0.9.0)
Prioritas 4; syaratnya terpenuhi karena prioritas 3 selesai 14 Des. D: sudah 60 GB, jadi dibuat VM sungguhan, bukan kernel 22.04 yang ditempel di VM 24.04.
- **Lab** (`research/05` §2.15):
  - ISO `ubuntu-22.04.5-live-server-amd64.iso`; `SHA256SUMS.gpg` valid (Ubuntu CD Image Automatic Signing Key 2012), hash cocok.
  - VM `smb3-client-jammy`: 1 vCPU, 2 GB, BIOS, clipboard/drag-and-drop mati. Autoinstall dengan `smb3lab_user_data_jammy` (template lama + blacklist `raid6_pq` di GRUB lewat `late-commands`); instalasi 20 menit, boot pertama normal.
  - Installer memasang 5.15.0-208, yang tidak punya ISF publik. Jadi dipasang dan di-hold `5.15.0-204-generic` (+ modules, modules-extra), `cifs-utils` 6.14, `tcpdump`; AVML v0.21.0 (hash `e75597dc…4460`).
  - `CONFIG_KALLSYMS_ALL=y`; NIC NAT dilepas sebelum rekaman.
- **Rekaman** (internal, `lab/samples-internal/2026-12-14_ubuntu2204-k515-2sessions/`): sama dengan sample publik, yaitu `labshare` AES-128-GCM + `labshare256` AES-256-GCM (`require_gcm_256`, `nosharesock`), tulis/baca, `smbinfo keys`, AVML. `labuser` di server ditambahkan untuk rekaman lalu dihapus lagi.
- **Yang berubah di kernel 5.15:**
  - ISF cifs (dibangun dengan tool commit 25): `cifs_ses.status` (belum `ses_status`) dan `cifs_tcon.treeName` (belum `tree_name`).
  - v0.8.0 menolak ISF ini dengan `missing cifs_ses.ses_status, cifs_tcon.tree_name`. Benar bahwa tidak ada kunci salah yang tercetak, tetapi saran "build a matching ISF" menyesatkan karena ISF-nya sudah benar.
- **Perubahan plugin (v0.9.0):**
  - `SES_STATUS` / `TREE_NAME`: nama baru dulu, lalu nama lama; `_member()` memilih yang ada, dan `missing_members()` menerima salah satu.
  - Pesan baru kalau ISF cocok dengan kernel tetapi member tetap tidak ada: "This cifs.ko version is not supported yet; please report it". Diuji dengan ISF 5.15 yang `treeName`-nya diganti nama.
  - Kolom Status di 5.15 = `CifsGood` (enum lama).
- **Uji:**
  - Cross-check ISF: 1087 tipe / 7715 offset / 0 beda.
  - 6 dari 6 kunci = `smbinfo`.
  - tshark **114 dari 114**, 4 file terekstrak.
  - KDF + CMAC lolos. AES-256: L=256 di memori, Samba L=128; temuan 5.1 juga berlaku di 5.15 (source v5.15 `generate_key()` sama).
  - Release **2.28.2** (banner 2.28.2) identik dengan develop.
  - Regresi v0.9.0: sample publik `expected_output.txt` + file kunci byte-identik; Kerberos dan Debian identik dengan v0.8.0.
  - `ruff` bersih.
- **Dokumen:** README (tabel offset 3 kernel, tabel kernel teruji, kolom Status/Shares, troubleshooting, validasi, bagian signing), `isf/README.md` (ISF baru + hash), write-up (ringkasan: 3 kernel, 13 sesi, 12 dengan KDF; 3.3; validasi; 5.1; kriteria).
- **Verifikasi Iqbal #12:**
  `vol3 -s <symbols> -p smb3keys/plugins -f lab/samples-internal/2026-12-14_ubuntu2204-k515-2sessions/smb3-515.lime linux.smb3keys.Smb3Keys --cifs-isf smb3keys/isf/cifs-5.15.0-204-generic.json.xz`
  - Perlu ISF kernel `Ubuntu_5.15.0-204-generic_5.15.0-204.214_amd64.json.xz` di `<symbols>/linux/` (sudah ada di `lab/symbols/linux/`).
  - Harapan: 2 baris, Status `CifsGood`, `AES-128-GCM` dan `AES-256-GCM`, kunci sama dengan `ground_truth_keys.txt`.
  - **Hasil (Iqbal, 22 Des 2026, `vol3` develop 2.29.0, `-s lab/symbols`):** ✅ 2 sesi, `CifsGood`, `7cb14f5e00000000` AES-256-GCM dan `978fe80100000000` AES-128-GCM; Shares terisi; 6 dari 6 key `ground_truth_keys.txt` cocok. Perintah ini juga sudah dijalankan sebelumnya di hari yang sama, dengan hasil yang sama.

## 2026-12-14 (commit 27): fase dokumen: koreksi klaim dan path sementara
Fase dokumen mulai: tidak ada fitur atau uji baru, kode plugin tidak berubah (tetap v0.9.0).
- **Aturan penyimpanan baru** (file aturan proyek): tidak ada yang ditulis ke C, termasuk `/tmp` WSL. Perintah verifikasi di sini memakai `lab/tmp`, jadi verifikasi #11 diganti dari `/tmp/x` ke `lab/tmp/x` dengan `TMPDIR` di D.
- **README:**
  - `make_module_isf.sh` bekerja di folder `mktemp -d`, yang lokasinya ditentukan `TMPDIR` (dbgsym Ubuntu 1,1–1,7 GB).
  - Panjang session key: 16 byte pertama `auth_key`, atau seluruhnya untuk 3.1.1 + AES-256 (perilaku sejak v0.8.0; kalimat lama masih menyebut `auth_key.len` saja).
  - Kalimat "rebuilds both shipped cifs ISFs" diperjelas karena sekarang ada tiga ISF.
  - "Development process" tidak lagi mengklaim semua fitur sudah aku jalankan ulang.
- **`isf/README.md`:** contoh rebuild memakai `isf-rebuild/`, bukan `/tmp/isf`.
- **Write-up:**
  - §3.1 memuat angka cross-check 5.15.
  - §4 dan §8 menulis status verifikasi apa adanya: 12 ronde, #1–#5 selesai dengan hasil tercatat, #6–#12 dijadwalkan sebelum submit. Kalimat lama "ran every feature myself … before it counted as done" tidak lagi benar sejak commit 19.
  - §6 menyebut empat temuan, bukan tiga.
  - Referensi baru: MS-SMB2 dan commit Linux `5be7a0cef322` (kedua URL dicek: HTTP 200, judul commit cocok).
- **Deck** (di luar repo): slide 35 dan catatan pembicaranya disesuaikan. Deck dibangun ulang dan divalidasi, dan seluruh 37 slide dicek visual lewat render LibreOffice (semua file render di `lab/tmp`). Tidak ada teks yang meluber.
- **Verifikasi Iqbal:** tidak ada ronde baru untuk commit ini (hanya dokumen). Ronde #6–#12 masih menunggu.

## 2026-12-15 (commit 28): `tools/kdf_check.py`, cek KDF independen ikut di repo
- **Apa:** versi repo dari `lab/validation/kdf_check.py`, atas persetujuan Iqbal. Write-up §4 dan §6 menyebut cek KDF independen, tetapi skripnya belum ada di repo, jadi juri tidak bisa mengulangnya.
- **Beda dengan versi lab:**
  - **Semua input lewat argumen:** `pcap --session-id --session-key [--c2s --s2c --signing]`. Tidak ada path lab, key, password, atau data sample di dalam file. Versi lab membaca file output plugin dan memanggil `verify_signing_key.py` lewat path.
  - **Dialect dan cipher diambil dari capture**, yaitu `smb2.dialect` dan `smb2.negotiate_context.cipher_id` di NEGOTIATE response, bukan dari output plugin. Dengan begitu pengecekannya lebih independen.
  - **Ki mengikuti MS-SMB2 3.2.5.3.1:** FullSessionKey untuk cipher AES-256 dan SessionKey (16 byte) untuk yang lain; signing selalu dari SessionKey.
  - **Beberapa sesi dalam satu TCP stream** dipisah per pertukaran SESSION_SETUP. Setiap sesi mulai lagi dari hash koneksi.
  - **CMAC dihitung langsung** dengan paket `cryptography`; kalau paket itu tidak ada, langkah ini dilewati dan diberi keterangan.
  - **Exit status:** 0 semua cocok, 1 ada yang beda, 2 capture tidak lengkap atau argumen salah.
  - **`--help`** menjelaskan langkah-langkahnya, rumus, dan sumbernya (MS-SMB2 3.1.4.2, 3.2.5.2, 3.2.5.3.1).
- **README (Validation):** subbagian baru "Repeating the KDF and signing check" dengan satu contoh pada sample publik (sesi AES-256-GCM) dan output yang diharapkan. Baris tabel cek menunjuk ke tool ini. Write-up §4 dan §6 juga menyebutnya.
- **Uji, hanya pada sample publik, sesuai permintaan:**
  - `8e3747fa00000000` AES-128-GCM: C2S/S2C/signing `== given`, CMAC frame 11 terverifikasi, exit 0.
  - `2744ee4b00000000` AES-256-GCM: C2S/S2C (32 byte)/signing `== given` (signing = KDF L=256, sama dengan nilai di memori), CMAC frame 53 tidak terverifikasi dengan key itu tetapi terverifikasi dengan key L=128 `bf14e76d…ae303`, exit 0.
  - Hasil ini sama dengan yang tercatat di commit 3 dan di README (temuan 5.1).
  - Contoh di README dijalankan persis seperti tertulis dalam struktur folder Quick start: output identik dengan blok yang diharapkan.
  - Jalur gagal: C2S salah → `!= given`, `RESULT: MISMATCH`, exit 1; session key salah → exit 1; SessionId yang tidak ada → exit 2; SessionId bukan 8 byte → error argparse, exit 2.
  - `ruff check` dan `ruff format --check` dengan konfigurasi upstream (`volatility3/pyproject.toml`) bersih; header SPDX dan copyright sama dengan file lain.
  - Kesalahan pertama: `cipher_id` dibaca sebagai desimal padahal tshark memberi `0x0002`, sehingga terjadi traceback; diperbaiki dengan `int(…, 0)`. Ruff juga sempat dijalankan tanpa `--config` dan memakai aturan lain; diulang dengan konfigurasi upstream seperti biasa.
- **Belum diuji dengan versi repo:** jalur SMB 3.0/3.0.2 (label tetap) dan Kerberos 32 byte. Rumusnya sama dengan versi lab yang sudah lolos pada sample CCM dan Kerberos (commit 23–24), tetapi versi ini baru dijalankan pada sample publik.
- **Verifikasi Iqbal #13** (dari `/mnt/d/ctf/Vol3-Plugin-Contest`, dengan `export TMPDIR=$PWD/lab/tmp`):
  ```
  python3 smb3keys/tools/kdf_check.py lab/samples/2026-12-13_samba-final-2sessions/smb3.pcap --session-id 2744ee4b00000000 --session-key d8cdd632920043c7d25c031edd471a73 --c2s 68bcb8dc7caea1dcbf9065f3e40eef8ec6ca0acd5f9f00d6981f08ff393a5ab8 --s2c 7893dcd7056f2144d8e2015d0509534f5253b46da4cedb2268f9f49b24c960c8 --signing 0fb4ee3af02e80d5d5a0a6c8c3f3667e; echo $?
  ```
  Harapan: output sama dengan blok di README "Repeating the KDF and signing check", lalu `0`. Coba juga satu key yang diubah: harus `RESULT: MISMATCH` dan `1`.
  - **Hasil (Iqbal, 22 Des 2026, Python 3.14.10, tshark 4.6.10):** ✅ output sama persis dengan blok di README, exit 0. Dengan C2S yang diubah satu digit: `!= given`, `RESULT: MISMATCH`, exit 1. Perintah ini juga sudah dijalankan sebelumnya di hari yang sama, dengan hasil yang sama.

## 2026-12-17 (commit 29): URL repo di README; entri susulan commit 15
Fase dokumen; kode plugin tidak berubah (tetap v0.9.0).
- **Apa:**
  - README *Quick start*: placeholder `<repository URL>` diganti `https://github.com/iqbaalilmii/smb3keys`. Repo itu baru dibuat publik setelah email submission terkirim.
  - DEVLOG: entri commit 15 yang hilang ditambahkan di tempatnya, ditandai sebagai entri susulan.
- **Kenapa:** keputusan Iqbal 17 Des. Submission dikirim lewat satu link Google Drive yang berisi zip kode, `git bundle` (riwayat commit), dan sample. Karena itu README sudah boleh menyebut URL publik yang akan dipakai. Paket dibuat dengan `lab/tools/make_submission.sh`, skrip lab di luar repo.
- **Masih placeholder:** link unduhan sample (README *The memory sample*, WRITEUP §9). Diisi setelah sample di-upload.
- **Perintah verifikasi untuk Iqbal:** tidak ada (hanya dokumen).

## 2026-12-17 (commit 30): penanda ICLA di header setiap file kode dan di README
Fase dokumen. Perilaku kode tidak berubah (tetap v0.9.0).
- **Apa:**
  - Baris `# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement` ditambahkan tepat setelah baris copyright di ketujuh file kode: `plugins/linux/smb3keys.py`, `tools/check_module_isf.py`, `tools/kdf_check.py`, `tools/verify_signing_key.py`, `tools/make_cifs_isf.sh`, `tools/make_module_isf.sh`, `demo/demo.sh`.
  - Kalimat yang sama ditambahkan di README bagian *License*.
  - Baris SPDX, baris copyright, dan file `LICENSE` **tidak diubah** (keputusan Iqbal: menunggu jawaban panitia).
- **Kenapa:** ICLA Volatility Foundation v2.0, bagian *Identifying Contributor Donations* (hlm. 3): *"each separate Contributor Code Submission must be expressly marked by You in the following way: 'Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement'"*. Kata yang dipakai "Licensing", bukan "License". Formulirnya ada di `context/Volatility_Foundation_ICLA_2026.pdf`, diterima Iqbal dari panitia (balasan 14 Des).
- **Efek samping yang ditangani:** tiga skrip shell mencetak teks usage dari komentarnya sendiri dengan `sed -n '<awal>,<akhir>p' "$0"`. Rentangnya digeser satu baris: `make_cifs_isf.sh` 5,22 → 6,23; `make_module_isf.sh` 5,26 → 6,27; `demo.sh` 5,15 → 6,16.
- **Uji:**
  - Teks usage ketiga skrip sebelum dan sesudah **identik** (exit 2), dan `bash -n` OK.
  - AST keempat file Python sebelum dan sesudah **identik**.
  - `ruff check` dan `ruff format --check` dengan konfigurasi upstream bersih.
  - `vol -p plugins linux.smb3keys.Smb3Keys -h` memuat plugin.
  - Catatan lab: `lab/venv` tidak bisa dipakai lagi, karena Python 3.14 yang dipakai saat venv dibuat sudah tidak ada di sistem (`/usr/bin/python3` sekarang 3.13). Uji muat dijalankan dengan Python 3.13 sistem + `PYTHONPATH` ke clone `volatility3/` dan site-packages venv.
- **Perintah verifikasi untuk Iqbal:** tidak ada yang baru. Cukup cek baris 1–3 salah satu file kode.

## 2026-12-22 (commit 32): perapian kata di dokumen
- **Apa:** kata-kata di README, WRITEUP, dan DEVLOG dirapikan. Kode tidak berubah.
- **Kenapa:** keputusan Iqbal, 22 Des.
- **Perintah verifikasi untuk Iqbal:** tidak ada (hanya dokumen).

## 2026-12-22 (commit 33): README, bagian "Third-party components"
- **Apa:** asal, versi paket, dan lisensi ketiga ISF di `isf/`; komponen yang dipakai tetapi tidak disertakan (Volatility 3, dwarf2json, tshark, `cryptography`); logika dan konstanta yang mengikuti source kernel; catatan paten MS-SMB2.
- **Kenapa:** ICLA §5 meminta detail lisensi dan pembatasan pihak ketiga. `isf/` ditandai "Submitted on behalf of a third-party" sesuai §7, dan baris donasi dinyatakan tidak mencakupnya.
- **Catatan:** §7 meminta karya seperti itu dikirim "separately from any Contribution". `isf/` tetap di repo supaya Quick start jalan; rencananya disebut terpisah di email submission. Apakah itu cukup belum ditanyakan ke panitia.
- **Uji:**
  - Nama dan versi paket sama dengan `isf/README.md`; ketiga ISF berisi 0 simbol.
  - SPDX `LGPL-2.1` dicek di `cifsglob.h` v5.15, v6.1, v6.8, dan di v6.8 juga `cifspdu.h`, kedua `smb2pdu.h`, `smb2transport.c`, `smb2pdu.c`, `cifsfs.c`. Lisensi kernel: docs.kernel.org *Linux kernel licensing rules*.
- **Perintah verifikasi untuk Iqbal:** tidak ada (hanya dokumen).

## 2026-12-22 (commit 35): riwayat commit dirapikan
- **Apa:** pesan commit dan teks dokumen di commit lama dirapikan, dan rujukan hash di file ini disesuaikan. Riwayat ditulis ulang.
- **Kenapa:** keputusan Iqbal, 22 Des. Repo belum pernah dipublikasikan.
- **Yang tidak berubah:** urutan, tanggal, dan penulis commit; file kode, tool, `isf/`, dan `LICENSE` di setiap commit.
- **Perintah verifikasi untuk Iqbal:** tidak ada (hanya dokumen).

## 2026-12-22 (commit 41): README Development process dan WRITEUP §8 diringkas
- **Apa:** kedua bagian itu sekarang berisi tindakan Iqbal dan status verifikasi (ronde 1–11 selesai, 12–13 menunggu Iqbal). Kode tidak berubah.
- **Kenapa:** keputusan Iqbal, 22 Des.
- **Perintah verifikasi untuk Iqbal:** tidak ada (hanya dokumen).

## 2026-12-22 (commit 43): baris penulis di WRITEUP diperbaiki, juga di riwayat
- **Apa:** baris penulis WRITEUP sekarang "Iqbal Ilmi (4Better), Indonesia". Keterangan tim yang keliru dihapus dari semua versi lama WRITEUP (commit 19–42 ditulis ulang), dan rujukan hash di file ini disesuaikan.
- **Kenapa:** permintaan Iqbal. Keterangan itu tidak benar.
- **Uji:** metadata ke-42 commit sama; kode, `isf/`, `LICENSE`, dan README di setiap commit identik.
- **Perintah verifikasi untuk Iqbal:** tidak ada (hanya dokumen).

## 2026-12-22 (commit 44): screenshot di README
- **Apa:** blok teks contoh di awal README diganti empat screenshot di `docs/img/`: capture tanpa key, output plugin, frame yang sama dengan key, dan isi file yang diekspor. Setiap gambar punya alt text. Perintah di *Quick start* tetap teks supaya bisa disalin.
- **Kenapa:** permintaan Iqbal.
- **Sumber gambar:** dijalankan dan diambil Iqbal, 22 Des, dari sample publik (`vol3` develop 2.29.0, tshark 4.6.10). Gambar 1 dan 3 memakai filter yang sama (`frame.number in {87..97,108,121}`). Kolom plugin yang disembunyikan dengan `--hide-columns` disebut di README.
- **Uji:** isi gambar sama dengan output yang tercatat; PNG tidak memuat metadata teks.
- **Susulan (commit 45):** `02-plugin.png` diambil ulang oleh Iqbal dengan terminal lebih lebar, supaya baris tabel tidak terlipat.

## 2026-12-22 (commit 46): tiga diagram
- **Apa:** `docs/img/05-overview.png` di awal README, `06-memory-walk.png` di WRITEUP §3, dan `07-two-isf.png` di WRITEUP §3.1, masing-masing dengan alt text dan caption. Sumber yang bisa diedit di excalidraw.com ada di `docs/img/src/`.
- **Kenapa:** pesan utama plugin, jalur di memori, dan alasan perlu dua ISF lebih cepat ditangkap dari gambar. Isi, gaya, dan koreksi layout ditentukan Iqbal; ia menyetujui ketiga gambar sebelum dipasang.
- **Cara:** gambar dibuat dengan skrip di luar repo dan dirender dengan library Excalidraw 0.18.1.
- **Sumber isi:** nama struct dan field dari `plugins/linux/smb3keys.py`; offset `cifs_ses.Suid` (160, 144, 120) dari ketiga ISF di `isf/`; angka 102 dari 136 frame dan nama file dari sample publik.
- **Penyederhanaan:** list kernel sebenarnya melingkar, `auth_key` menunjuk ke buffer terpisah, dan ISF tanpa catatan release hanya memicu warning. Ketiganya disebut di caption.
- **Uji:** tidak ada teks yang tumpang tindih atau panah yang menembus kotak lain, semua panah terikat di kedua ujungnya, dan teks terbaca di lebar 850 px.

## 2026-12-22 (commit 47): link sample publik
- **Apa:** placeholder link di README (*The memory sample*) dan WRITEUP §9 diganti link folder Google Drive berisi sample publik.
- **Kenapa:** memory sample wajib ada di submission. Folder di-upload Iqbal, 22 Des.
- **Uji:** folder dibuka tanpa login: enam file ada; lima file kecil diunduh dan sama byte per byte dengan aslinya; ukuran `smb3-client.lime` sama (2147020832 byte). Iqbal juga membuka link-nya di jendela incognito.

## 2026-12-22 (commit 48): klaim validasi dikoreksi, tabel per sesi
- **Apa:** tabel validasi di README dan WRITEUP §4 sekarang per sesi dan per cek (PASS / MISMATCH), dengan status "publicly reproducible" atau "internally verified".
- **Kenapa:** review eksternal, dicek ke bukti asli dan terbukti. Yang salah:
  - "all four checks pass" dipakai untuk sample yang signing key AES-256-nya tidak cocok dengan tanda tangan server;
  - "every key matched `smbinfo keys`": `smbinfo` tidak mencetak signing key;
  - `smbinfo keys <file>`: untuk sample Windows perintahnya dijalankan pada direktori (research/05 §2.8). Key AES-128 tidak terdampak;
  - "identical output" di 2.28.2: buktinya hanya untuk sample publik, Kerberos, dan 5.15;
  - DEMO: "every key" diganti "the encryption keys".
- **Uji (asisten AI, 22 Des, tshark 4.6.10, pcap lama):** untuk ke-13 sesi, frame yang didekripsi hanya dengan key sesi itu: 51+51, 78, 57, 51+51, 57+57, 62+62+57, 60+60. KDF 13 dari 13. Tanda tangan server: 9 cocok, 4 tidak (semua AES-256; dengan `L=128` cocok).
- **KDF sample Windows 11 (baru, disetujui Iqbal):** C2S, S2C, dan signing key `== given`, tanda tangan frame 10 terverifikasi, exit 0. Kontrol negatif (C2S diubah satu digit): MISMATCH, exit 1. Key tidak ditulis di sini karena sample itu privat.
- **Kode plugin:** tidak berubah.

## 2026-12-22 (commit 49): pembuka dan "Why this entry deserves to win" ditulis ulang
- **Apa:**
  - WRITEUP Summary dibuka dari masalahnya: key ada di memori selama share ter-mount, dan belum ada tool publik yang diketahui mengambilnya.
  - WRITEUP §6 mengikuti lima kriteria kontes; tiap klaim menunjuk ke bagian buktinya.
  - XFRM Inspector tidak lagi dipakai sebagai argumen. Penyebutannya netral di *Related work* (README dan WRITEUP) dan di referensi.
- **Kenapa:** review eksternal. Teksnya disetujui Iqbal sebelum commit.
- **Klaim yang dihapus karena salah atau terlalu kuat:** contoh TryHackMe "Block" (room itu memberi dump LSASS Windows, bukan image Linux), "without root on the original machine" (akuisisi memori biasanya butuh root), dan "any distribution" (hanya Ubuntu dan Debian yang teruji).
- **Kode:** tidak berubah.

## 2026-12-22 (commit 50): pengungkapan bantuan AI dikembalikan
- **Apa:** README *Development process* dan WRITEUP §8 kembali menjelaskan bahwa entri ini dibuat dengan asisten AI, dan siapa mengerjakan apa. Pengungkapan itu sempat dihapus pada 22 Des.
- **Kenapa:** keputusan Iqbal, setelah review eksternal.
- **Untuk file ini:** penulis kode, tool, skrip uji, dan dokumen adalah asisten AI di bawah arahan Iqbal. Baris "Uji" tanpa nama di entri lama dijalankan asisten AI; yang dijalankan Iqbal ditandai "Hasil (Iqbal, …)". Entri lama tidak diubah.

## 2026-12-22 (commit 51): batas kesimpulan
- **Apa:**
  - WRITEUP: "Interpreting the output" (apa yang didukung dan tidak didukung tiap kolom), "Limitations and threats to validity", dan tabel status keempat temuan ("Not yet confirmed upstream"). Ringkasannya ada di README.
  - `make_module_isf.sh`: "demonstrated on `cifs.ko` and `ksmbd.ko`", bukan "any module".
  - Referensi TryHackMe dihapus, karena sejak commit 49 tidak dirujuk lagi.
  - WRITEUP §8: commit yang hanya mencatat hasil verifikasi memang tidak punya entri sendiri di file ini.
- **Kenapa:** review eksternal; batas-batas ini belum tertulis lengkap.
- **Kode:** tidak berubah.

## 2026-12-22 (commit 52): `tests/run_regression.sh`
- **Apa:** regression test kecil pada sample publik. Sample, perintah Volatility, dan folder simbol diberikan lewat argumen. Exit 0 kalau semua lolos, 1 kalau ada yang gagal, 2 kalau argumen atau file salah.
  1. Output plugin sama dengan `expected_output.txt` (baris versi Volatility tidak dibandingkan).
  2. ISF rilis lain (Debian 6.1) ditolak, tanpa session id atau key di output.
  3. File `--dump` tidak memuat password walaupun memakai `--show-secrets`, baik sebagai teks maupun hex. Password diambil dari output plugin sendiri, jadi cek ini gagal kalau tidak ada password yang terbaca.
- **Kenapa:** review eksternal; juri bisa mengulang tiga jaminan terpenting dengan satu perintah.
- **Uji (asisten AI, 22 Des, `vol3` develop 2.29.0):** tiga PASS, exit 0, 2 menit 40 detik (satu kali pengukuran). Versi pertama yang berurutan butuh 3 menit 56 detik; sekarang cek 2 dan 3 berjalan bersamaan.
- **Jalur gagal**, diuji dengan Volatility tiruan: output berbeda, Volatility exit 1, pesan penolakan hilang, key tercetak dengan ISF salah, password tidak terbaca, file dump tidak lengkap, password bocor sebagai teks, dan sebagai hex. Semuanya FAIL dengan exit 1.

## 2026-12-22 (commit 53): README diringkas; `docs/VALIDATION.md`
- **Apa:**
  - Bagian utama README sekarang berurutan: masalah, contoh, quick start, kernel yang diuji, ringkasan validasi, limitations, related work, proses pengembangan, lisensi. Bagian acuan (instalasi, kolom, dekripsi, password, cara kerja, detail limitations, troubleshooting, sample) ada di *Reference*.
  - Detail validasi pindah ke `docs/VALIDATION.md`. Cara membangun ISF, tabel offset, dan pemakaian ulang untuk modul lain pindah ke `isf/README.md`.
  - README memuat ringkasan regression test dan waktu jalannya, dari pengukuran di commit 52.
- **Kenapa:** review eksternal; juri harus bisa memahami plugin ini dalam sekitar lima menit.
- **Uji (asisten AI):** tiap kalimat README lama dicari di dokumen baru; yang tidak ada persis sama hanya kalimat yang ditulis ulang. Semua link relatif dan anchor valid. Perintah Quick start tidak berubah; hanya komentar langkah 1 yang sekarang memuat link sample.
- **Verifikasi #6** diulang Iqbal setelah commit ini, karena README berubah.

## 2026-12-22 (commit 54): verifikasi #6 diulang setelah README berubah
- **Kenapa:** Quick start ada di README yang baru (commit 53), jadi hasil #6 yang lama tidak otomatis berlaku.
- **Hasil (Iqbal, 22 Des 2026, `vol3` develop 2.29.0):** ✅ di folder baru `lab/tmp/verif6b`:
  - `git clone` dari URL GitHub di README (repo masih privat) → commit `0504f11`;
  - `sha256sum -c` sample (3 file) dan ISF kernel yang diunduh: OK;
  - dua sesi; output plugin sama dengan `expected_output.txt` (`diff` kosong, baris versi tidak dibandingkan);
  - tshark: 4 baris Read/Write (frame 89, 95, 108, 121); `--export-objects`: 4 file, termasuk `RAHASIA-LAB: proyek fiktif ORION, kode 7731`;
  - `tests/run_regression.sh`: tiga PASS, exit 0.
- **Beda dari README:** `vol3` di tempat `vol`, sample lewat symlink, `-q`, `--cache-path` di D, dan `tee` + `diff` ditambahkan. Perintahnya sudah disiapkan sebelumnya, jadi ini bukan uji "tanpa bantuan".
- **Unduhan sample:** tidak termasuk uji ini. Isi folder Google Drive dicek terpisah pada 22 Des (asisten AI, tanpa login): lima file kecil sama byte per byte, dan SHA256 `smb3-client.lime` cocok.
