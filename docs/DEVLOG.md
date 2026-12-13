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
