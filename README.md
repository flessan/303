# 303 Fieldkit

Tools kecil buat bantu peserta Hackathon IMPHNEN ngumpulin dan nyiapin laporan situs ilegal.

**Yang bisa dilakukan:**
- Kumpulin dan validasi URL.
- Deteksi duplikat lokal.
- Catat sumber dan bukti.
- Bikin prompt untuk review AI.
- Export laporan per batch.

Dibuat buat bantu riset dan pelaporan, bukan buat nge-hack atau nge-takedown situs. Semua hasil tetap perlu dicek manual sebelum dikirim.

Data tersimpan lokal di browser. Submission dilakukan sendiri lewat platform resmi IMPHNEN.

> Proyek komunitas, tidak berafiliasi dengan atau mewakili IMPHNEN.

## Jalankan

```bash
git clone https://github.com/flessan/303.git
cd 303
python -m http.server 4173
```

Buka http://localhost:4173.
