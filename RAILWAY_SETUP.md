# 🚀 Panduan Setup Distributed Cloud Worker (Railway) & Client Laptop

Arsitektur ini memindahkan seluruh beban **Scraping**, **Deduplikasi**, **Testing Sing-box**, dan **Filter CleanIP.io** dari laptop Anda ke cloud (Railway / VPS). Laptop Anda hanya menjalankan script ringan (`client.py`) yang mengonsumsi **< 15 MB RAM** dan **0% CPU**.

---

## 🏗️ 1. Diagram Cara Kerja

```
[ GitHub Gist / Repo ]  <-- Anda tambah source baru di sini kapan saja (Live Sync)
         │
         ├───> [ Railway Worker 0 ] (Scan genap: hash % 2 == 0) ──┐
         │                                                        │
         └───> [ Railway Worker 1 ] (Scan ganjil: hash % 2 == 1) ──┤
                                                                  ▼
                                                      [ REST API /pool ]
                                                                  │
                                                        (Tarik via HTTP)
                                                                  │
                                                                  ▼
[ Laptop Anda: client.py ] ───> SOCKS5 127.0.0.1:1080 ───> [ Aegis Browser ]
```

### Keunggulan Sistem Ini:
1. **Anti-Duplikasi Mutlak**: Meskipun Anda menjalankan 2 atau lebih akun Railway berbeda dengan sumber feed yang sama, Worker 0 dan Worker 1 **tidak akan pernah menguji proxy yang sama**. Beban kerja dibagi rata secara matematis via hash modulo.
2. **Live Remote Update**: Sumber feed proxy (`sources.txt`) ditaruh di GitHub / Gist. Jika Anda menemukan link langganan VLESS baru, cukup paste di GitHub dari HP/laptop. Semua worker Railway otomatis mendeteksi dan membagi tugasnya di siklus scan berikutnya **tanpa perlu redeploy/restart Railway**!
3. **Filter Khusus Aegis Browser**:
   - Skor Purity CleanIP.io $\ge 50$ (Otomatis buang Grade F dan D yang kotor).
   - Tes kebersihan Google 204 HTTP status = 204 (Bebas captcha/block).
   - Deteksi Timezone, Kota, dan ISP untuk mencocokkan profil browser.
4. **Laptop Dingin & Ringan**: Tidak ada lagi kipas laptop berisik karena benchmark ribuan proxy.

---

## 🌐 2. Menyiapkan Live Remote Sources di GitHub

Agar Anda bisa menambah source kapan saja tanpa menyentuh Railway:

1. Buka [gist.github.com](https://gist.github.com) atau buat file `sources.txt` di repository GitHub Anda.
2. Masukkan URL langganan VLESS/Trojan (1 baris per link).
3. Klik tombol **Raw** pada file tersebut, lalu salin URL-nya.
   - Contoh: `https://raw.githubusercontent.com/username/my-sources/main/sources.txt`
4. URL inilah yang akan dimasukkan ke environment variable `SOURCE_URL` di Railway.

---

## ☁️ 3. Deploy Cloud Worker ke Railway

Anda bisa membuat beberapa akun Railway gratis/berbayar dan mendeploy worker yang sama.

### Langkah 1: Push Folder `vless2socks` ke GitHub
Jika belum menjadi repo Git:
```bash
cd c:\Users\X1\.gemini\antigravity-ide\scratch\vless2socks
git init
git add .
git commit -m "feat: vless2socks cloud worker with live sync and sharding"
# Buat repo di github.com lalu push:
git remote add origin https://github.com/USERNAME/vless2socks.git
git push -u origin main
```

### Langkah 2: Deploy di Railway
1. Buka [railway.app](https://railway.app) dan login.
2. Klik **New Project** -> **Deploy from GitHub repo** -> Pilih repository `vless2socks`.
3. Railway akan otomatis mendeteksi `Dockerfile`, mendownload binary `sing-box` Linux official, dan menjalankan `worker.py`.
4. Masuk ke menu **Settings** pada project Railway Anda:
   - Cari bagian **Networking** -> Klik **Generate Domain**.
   - Anda akan mendapatkan domain publik, contoh: `vless2socks-worker1.up.railway.app`.

### Langkah 3: Konfigurasi Environment Variables di Railway
Buka tab **Variables** di Railway Dashboard, masukkan variabel berikut:

#### Untuk Akun Railway #1 (Worker 0):
| Variable | Value | Keterangan |
| :--- | :--- | :--- |
| `WORKER_ID` | `0` | ID worker pertama |
| `TOTAL_WORKERS` | `2` | Jumlah total worker yang aktif |
| `SOURCE_URL` | `https://raw.githubusercontent.com/.../sources.txt` | Link Raw GitHub sources Anda |
| `TARGET_REGIONS` | `HK,SG,JP,ID` | Negara target (atau `ALL`) |
| `MIN_SCORE` | `50` | Filter CleanIP minimum score (50 = Grade C/B/A) |

#### Untuk Akun Railway #2 (Worker 1):
Deploy repository yang sama di akun Railway kedua, lalu isi variabel:
| Variable | Value | Keterangan |
| :--- | :--- | :--- |
| `WORKER_ID` | `1` | ID worker kedua |
| `TOTAL_WORKERS` | `2` | Jumlah total worker yang aktif |
| `SOURCE_URL` | `https://raw.githubusercontent.com/.../sources.txt` | Link Raw GitHub sources yang sama |
| `TARGET_REGIONS` | `HK,SG,JP,ID` | Negara target |
| `MIN_SCORE` | `50` | Filter CleanIP minimum score |

*(Jika nanti Anda menambah worker ke-3, ubah `TOTAL_WORKERS=3` di semua worker, dan beri `WORKER_ID` 0, 1, 2).*

---

## 💻 4. Menjalankan Client di Laptop

Setelah worker di Railway aktif dan selesai melakukan scan pertamanya (~2 menit), jalankan client di laptop Anda:

### Langkah 1: Masukkan URL Worker ke `workers.txt`
Buka file `c:\Users\X1\.gemini\antigravity-ide\scratch\vless2socks\workers.txt` dan isi domain worker Anda:
```txt
https://vless2socks-worker1.up.railway.app
https://vless2socks-worker2.up.railway.app
```

### Langkah 2: Jalankan Client
Di PowerShell / CMD laptop Anda:
```bash
cd c:\Users\X1\.gemini\antigravity-ide\scratch\vless2socks
python client.py
```

Atau jalankan dengan opsi khusus:
```bash
# Filter khusus Hong Kong saja
python client.py --country HK

# Filter proxy dengan skor kemurnian tinggi (Grade A/B, >= 80)
python client.py --min-score 80
```

### Langkah 3: Hubungkan Aegis Browser
1. Buka browser **Aegis Browser**.
2. Masuk ke pengaturan Proxy pada profil browser:
   - **Type**: `SOCKS5`
   - **Host**: `127.0.0.1`
   - **Port**: `1080`
3. Cek timezone yang tertera pada dashboard `client.py` (misal: `Asia/Hong_Kong`), lalu samakan timezone profil Aegis Browser Anda agar 100% konsisten.
4. Buka situs target atau cek di `https://cleanip.io/en-US` atau `https://ipinfo.io`.

---

## 🎮 5. Kontrol Keyboard di Client

Saat `client.py` berjalan, Anda bisa mengontrol proxy langsung dari keyboard:
- `N` atau `Enter`: Ganti ke proxy berikutnya dalam pool (< 100ms).
- `B`: Blacklist proxy saat ini (jika IP terkena limit/suspend) dan langsung ganti ke proxy berikutnya. IP blacklist tersimpan di `blacklist.json`.
- `R`: Refresh pool (tarik proxy terbaru dari semua worker Railway).
- `C`: Ganti filter negara secara instan (`HK`, `SG`, `JP`, `ID`, `ALL`).
- `Q`: Keluar dan matikan sing-box secara bersih.

---

## 🛡️ 6. Monitoring & Status Worker di Browser

Setiap worker Railway memiliki Web Dashboard bawaan yang bisa Anda buka langsung di browser HP atau laptop:
- Dashboard: `https://vless2socks-worker1.up.railway.app/`
- JSON Pool: `https://vless2socks-worker1.up.railway.app/pool`
- Best Node: `https://vless2socks-worker1.up.railway.app/next`
- Clash/Sub: `https://vless2socks-worker1.up.railway.app/sub`
- Healthcheck: `https://vless2socks-worker1.up.railway.app/health`
