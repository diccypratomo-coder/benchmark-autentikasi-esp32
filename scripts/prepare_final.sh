#!/bin/bash
# Mengarsipkan data PILOT lalu mengosongkan berkas hasil ESP32 agar data FINAL bersih.
# Jalankan dari folder simulasi:  bash scripts/prepare_final.sh
set -e
cd "$(dirname "$0")/.."
STAMP=$(date +%Y%m%d_%H%M%S)
DEST="results_pilot_$STAMP"
mkdir -p "$DEST"
for f in results/raw/esp32_*.csv results/processed/esp32_* results/figures/esp32_*; do
  [ -e "$f" ] && mv "$f" "$DEST"/ && echo "diarsipkan: $f"
done
echo "Selesai. Data pilot aman di folder: $DEST"
echo "Berkas esp32_* sekarang kosong; data final akan mulai dari nol."
