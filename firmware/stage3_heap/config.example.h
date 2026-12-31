#pragma once
// Salin berkas ini menjadi config.h, lalu isi SSID, kata sandi, dan IP server.
// config.h sudah masuk .gitignore. Jangan mengunggah config.h ke repositori publik.
#define WIFI_SSID   "ISI_SSID"
#define WIFI_PASS   "ISI_KATA_SANDI"
#define SERVER_IP   "192.168.1.11"   // IP laptop server di jaringan pengujian
#define SERVER_PORT 5050

// ====== Bagian di bawah ini HARUS sama dengan config/experiment.yaml ======
#define WARMUP 50                     // handshake pemanasan, tidak dicatat server
static const char ID_D[9] = "ESP32-01";
static const char ID_S[9] = "SRV-0001";
// PSK contoh yang hanya dipakai untuk pengujian. Jangan dipakai di sistem nyata.
static const uint8_t PSK[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
