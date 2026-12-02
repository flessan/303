# 303 Signal Hunt

Tools OSINT ringan buat nyari jejak domain dari satu atau banyak URL.

Tempel link/chat, lihat parameter, certificate logs, DNS, dan peta relasi. Simpan kandidat lalu review manual.

```bash
git clone https://github.com/flessan/303.git
cd 303
python -m http.server 4173
```

Buka http://localhost:4173.

Passive lookup only. Bukan alat scan, hack, atau takedown. Tidak berafiliasi dengan IMPHNEN.

Pilih kandidat sebagai pivot untuk penelusuran bertingkat. Batasnya 3 lapisan, maksimal 5 pivot per batch, dan 15 pivot per sesi agar lookup publik tetap terkendali.
