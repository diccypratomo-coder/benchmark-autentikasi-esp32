# Benchmark Skema Autentikasi Ringan dan Key Agreement pada ESP32

Kode program dan data penelitian skripsi **"Benchmark Skema Autentikasi Ringan dan Key Agreement pada ESP32 dengan Evaluasi Kinerja dan Keamanan"**.

Wahyu Diccy Pratomo (2311102441156), Program Studi Teknik Informatika, Universitas Muhammadiyah Kalimantan Timur, 2026.

## Skema yang diuji

| Nama | Isi | Peran |
|---|---|---|
| `hmac_auth` | Autentikasi HMAC-SHA256 dengan PSK | Autentikasi ringan |
| `x25519_ka` | Key agreement X25519 yang diautentikasi dengan HMAC-SHA256 | Key agreement |
| `x25519_anon` | X25519 tanpa autentikasi | Pembanding, tidak aman untuk dipakai |

## Hasil utama (31 Desember 2026)

Median dari 1.000 handshake per skema pada ESP32 DevKitC Type-C 30 pin.

| Skema | Total CPU (ms) | Latensi end-to-end (ms) | Puncak heap (byte) | Ukuran handshake (byte) |
|---|---|---|---|---|
| `hmac_auth` | 0,966 | 11,817 | 276 | 112 |
| `x25519_ka` | 244,492 | 253,772 | 1.288 | 176 |
| `x25519_anon` | 243,975 | 248,898 | 1.252 | 112 |

Uji keamanan memakai 200 percobaan sah per skenario. Rinciannya ada di `results/raw/esp32_security_results.csv`.

## Isi folder

| Folder | Isi |
|---|---|
| `firmware/stage1_test` | Pencocokan kriptografi ESP32 dengan vektor uji |
| `firmware/stage2_wifi` | Firmware uji kinerja dan uji keamanan |
| `firmware/stage3_heap` | Firmware uji heap dan waktu setiap operasi kriptografi |
| `firmware/dht22_baca` | Program pembaca sensor DHT22 |
| `src` | Protokol, server, dan proxy penyerang dalam Python |
| `scripts` | Skrip untuk menjalankan pengujian dan analisis |
| `tests` | 18 pengujian otomatis |
| `test_vectors` | Vektor uji untuk firmware |
| `config` | Pengaturan eksperimen |
| `results` | Data mentah, hasil olahan, dan grafik |

## Persiapan

Di laptop (Python 3):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```

Di ESP32 (Arduino IDE, papan "ESP32 Dev Module"):

1. Salin `config.example.h` menjadi `config.h` di folder `stage2_wifi` dan `stage3_heap`.
2. Isi SSID, kata sandi Wi-Fi, dan alamat IP laptop di `config.h`.
3. Unggah firmware, lalu buka Serial Monitor pada 115200 baud dengan pilihan "New Line".

## Menjalankan pengujian

Data di folder `results` akan ditambah atau diganti saat pengujian dijalankan. Simpan salinannya dulu, lalu jalankan `bash scripts/prepare_final.sh`.

| Pengujian | Firmware | Perintah di laptop | Perintah di Serial Monitor |
|---|---|---|---|
| Kinerja | `stage2_wifi` | `python scripts/run_server.py --port 5050` | `run hmac_auth 1000` |
| Keamanan | `stage2_wifi` | `python scripts/run_attack_proxy.py --trials 200` | `sec hmac_auth` |
| Heap | `stage3_heap` | `python scripts/run_server.py --port 5050 --csv results/raw/esp32_heap_raw.csv` | `heap hmac_auth 1000` |
| Waktu per operasi | `stage3_heap` | tidak perlu | `ops 200` |

Ulangi untuk `x25519_ka` dan `x25519_anon`.

## Mengolah data

```bash
python scripts/check_data.py
python scripts/analyze.py --source esp32
python scripts/analyze_heap.py
python scripts/plot.py --source esp32
```

## Catatan keamanan

- `config.h` tidak diunggah karena memuat kata sandi Wi-Fi.
- PSK di `config/experiment.yaml` dan `config.example.h` hanya contoh untuk pengujian. Jangan dipakai di sistem nyata.
- Data suhu tidak dienkripsi. Penelitian ini hanya menguji autentikasi dan key agreement.
- Proxy penyerang dibuat untuk menguji protokol di repositori ini pada jaringan milik sendiri.
