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
