# DEVLOG: linux.smb3keys

Catatan pengembangan, satu entri per commit. Aturan proyek (keputusan Iqbal, 13 Des 2026):
- Iqbal memutuskan arah, meninjau, dan **menjalankan sendiri satu perintah vol3 per fitur** sebagai verifikasi independen.
- Commit kecil; setiap commit punya entri di file ini (apa, kenapa, cara cek, hasil).
- Repo **tidak dipublikasikan** sebelum submission dikirim (target 26 Des 2026).

Format entri: `## <tanggal> <hash pendek>: <judul>` → Apa · Kenapa · Perintah verifikasi untuk Iqbal · Hasil (diisi setelah Iqbal menjalankan).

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
