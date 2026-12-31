/*
 * TAHAP 3 -- benchmark ESP32 <-> server Python (MacBook) lewat Wi-Fi + TCP.
 *
 * Cara pakai:
 *   1. Isi config.h (SSID, password, IP MacBook).
 *   2. Di MacBook:  python scripts/run_server.py --port 5050
 *   3. Upload sketch ini, buka Serial Monitor (115200, "New Line"), lalu ketik perintah:
 *        run hmac_auth 20        <- coba kecil dulu
 *        run x25519_ka 20
 *        run x25519_anon 20
 *        run hmac_auth 1000      <- data final (proposal: 1.000 handshake per skema)
 *      Hasil tersimpan di MacBook: results/raw/esp32_handshake_raw.csv
 *   4. Uji keamanan: jalankan proxy (python scripts/run_attack_proxy.py), lalu ketik: sec hmac_auth
 *
 * Urutan pesan per handshake mengikuti Gambar 2.3 proposal. Waktu CPU device = waktu komputasi
 * saja (tanpa menunggu jaringan); e2e = dari M1 dikirim sampai konfirmasi terakhir diterima.
 */
#include <WiFi.h>
#include "config.h"
#include "crypto_core.h"

// tipe frame (harus sama dengan src/wire.py)
#define T_START 1
#define T_M1 2
#define T_M2 3
#define T_M3 4
#define T_DATA 5
#define T_REPORT 6
#define T_END 7
#define T_SEC_NEXT 8      // mode uji keamanan (proxy penyerang)
#define T_SEC_RESULT 9
#ifndef ATTACK_PORT
#define ATTACK_PORT 5051  // port proxy penyerang di MacBook
#endif
#define T_OK 0x80
#define T_ERR 0x81

WiFiClient client;
static void wifi_connect();   // deklarasi awal (didefinisikan di bawah)
static uint8_t seen_ns[16][16];
static int seen_n = 0, seen_pos = 0;
static uint8_t g_fail = 0;   // kode alasan gagal handshake terakhir (dipakai mode uji keamanan)

// ------------------------------------------------------------------ jaringan
static bool send_frame(uint8_t t, const uint8_t* p, uint16_t n) {
  uint8_t buf[160];
  if (n > sizeof(buf) - 3) return false;
  buf[0] = t; buf[1] = n >> 8; buf[2] = n & 0xff;
  if (n) memcpy(buf + 3, p, n);
  return client.write(buf, n + 3) == (size_t)(n + 3);   // satu write -> satu segmen
}

static bool recv_exact(uint8_t* b, size_t n, uint32_t timeout_ms = 5000) {
  uint32_t t0 = millis(); size_t got = 0;
  while (got < n) {
    if (client.available()) got += client.read(b + got, n - got);
    else if (!client.connected() || millis() - t0 > timeout_ms) return false;
    else delay(0);
  }
  return true;
}

static bool recv_frame(uint8_t& t, uint8_t* buf, uint16_t& len, size_t cap, uint32_t timeout_ms = 5000) {
  uint8_t h[3];
  if (!recv_exact(h, 3, timeout_ms)) return false;
  t = h[0]; len = ((uint16_t)h[1] << 8) | h[2];
  if (len > cap) return false;
  return len == 0 || recv_exact(buf, len, timeout_ms);
}

static bool wait_ok() {
  uint8_t t, b[8]; uint16_t l;
  return recv_frame(t, b, l, sizeof b) && t == T_OK;
}

static bool seen_before(const uint8_t* ns) {
  for (int i = 0; i < seen_n; i++) if (memcmp(seen_ns[i], ns, 16) == 0) return true;
  return false;
}

// ------------------------------------------------------------------ satu handshake
static bool one_rep(int s, RepResult& r) {
  const bool ecdh = uses_ecdh(s), tag = uses_tag(s);
  uint8_t m1[56], rx[128], nd[16], esk[32] = {0}, epk_d[32];
  uint8_t t_type; uint16_t rl;
  int64_t cpu = 0, t, t_e2e = esp_timer_get_time();

  // --- M1
  t = esp_timer_get_time();
  esp_fill_random(nd, 16);
  memcpy(m1, ID_D, 8); memcpy(m1 + 8, nd, 16); size_t l1 = 24;
  if (ecdh) {
    esp_fill_random(esk, 32);
    if (!x25519(esk, NULL, epk_d)) { g_fail = 10; return false; }
    memcpy(m1 + 24, epk_d, 32); l1 = 56;
  }
  cpu += esp_timer_get_time() - t;
  if (!send_frame(T_M1, m1, l1)) { g_fail = 9; return false; }

  // --- M2
  if (!recv_frame(t_type, rx, rl, sizeof rx) || t_type != T_M2) { g_fail = 6; return false; }
  t = esp_timer_get_time();
  size_t exp2 = 24 + (ecdh ? 32 : 0) + (tag ? 32 : 0);
  if (rl != exp2) { g_fail = 1; return false; }
  const uint8_t* id_s = rx;
  const uint8_t* ns = rx + 8;
  const uint8_t* epk_s = ecdh ? rx + 24 : NULL;
  const uint8_t* ts = tag ? rx + rl - 32 : NULL;
  if (memcmp(id_s, ID_S, 8) != 0) { g_fail = 2; return false; }           // reject: ID_S tidak sesuai
  if (seen_before(ns)) { g_fail = 3; return false; }                       // reject: N_S terulang (replay)

  uint8_t z[32]; const uint8_t* ikm = PSK; size_t ilen = 32;
  if (ecdh) { if (!x25519(esk, epk_s, z)) { g_fail = 5; return false; } ikm = z; }

  uint8_t buf[113]; size_t trl = 0;                        // buf[0] = label peran, sisanya transkrip
  memcpy(buf + 1 + trl, ID_D, 8); trl += 8;
  memcpy(buf + 1 + trl, nd, 16); trl += 16;
  if (ecdh) { memcpy(buf + 1 + trl, epk_d, 32); trl += 32; }
  memcpy(buf + 1 + trl, ID_S, 8); trl += 8;
  memcpy(buf + 1 + trl, ns, 16); trl += 16;
  if (ecdh) { memcpy(buf + 1 + trl, epk_s, 32); trl += 32; }

  uint8_t kd[32], m3[32];
  if (tag) {
    uint8_t chk[32]; buf[0] = 'S';
    hmac256(PSK, 32, buf, trl + 1, chk);
    if (!ct_equal(chk, ts, 32)) { g_fail = 4; return false; }              // reject: T_S tidak cocok
    buf[0] = 'D';
    hmac256(PSK, 32, buf, trl + 1, m3);
  }
  derive_k(s, nd, ns, ikm, ilen, ID_D, ID_S, kd);
  memcpy(seen_ns[seen_pos], ns, 16); seen_pos = (seen_pos + 1) % 16; if (seen_n < 16) seen_n++;
  memset(esk, 0, 32);                                      // hapus kunci privat ephemeral
  cpu += esp_timer_get_time() - t;

  // --- M3 + konfirmasi server
  if (tag) {
    if (!send_frame(T_M3, m3, 32)) { g_fail = 9; return false; }
    if (!wait_ok()) { g_fail = 7; return false; }
  }
  r.e2e_us = (uint32_t)(esp_timer_get_time() - t_e2e);
  r.cpu_us = (uint32_t)cpu;

  // --- paket data (di luar jendela e2e/CPU handshake): suhu contoh 25,3 C; sensor DHT22 sengaja tidak dibaca
  t = esp_timer_get_time();
  uint8_t pkt[38];
  pkt[0] = 0; pkt[1] = 0; pkt[2] = 0; pkt[3] = 1;          // seq = 1
  int16_t t10 = 253; pkt[4] = t10 >> 8; pkt[5] = t10 & 0xff;
  hmac256(kd, 32, pkt, 6, pkt + 6);
  r.gen_us = (uint32_t)(esp_timer_get_time() - t);
  if (!send_frame(T_DATA, pkt, 38)) { g_fail = 9; return false; }
  if (!wait_ok()) { g_fail = 8; return false; }
  return true;
}

static void send_report(uint16_t rep, const RepResult& r) {
  uint8_t b[24];
  uint32_t f = heap_caps_get_free_size(MALLOC_CAP_8BIT), m = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
  int16_t rssi = (int16_t)WiFi.RSSI();
  b[0] = rep >> 8; b[1] = rep & 0xff;
  uint32_t v[5] = {r.cpu_us, r.e2e_us, r.gen_us, f, m};
  for (int i = 0; i < 5; i++) { b[2 + 4 * i] = v[i] >> 24; b[3 + 4 * i] = v[i] >> 16; b[4 + 4 * i] = v[i] >> 8; b[5 + 4 * i] = v[i]; }
  b[22] = rssi >> 8; b[23] = rssi & 0xff;
  send_frame(T_REPORT, b, 24);
}

static void run_scheme(int s, uint16_t reps) {
  Serial.printf("Menghubungkan ke server %s:%d ...\n", SERVER_IP, SERVER_PORT);
  if (!client.connect(SERVER_IP, SERVER_PORT)) { Serial.println("GAGAL terhubung ke server. Cek IP/port, dan apakah run_server.py sudah jalan."); return; }
  client.setNoDelay(true);
  seen_n = seen_pos = 0;
  uint8_t st[5] = {(uint8_t)s, (uint8_t)(WARMUP >> 8), (uint8_t)(WARMUP & 0xff), (uint8_t)(reps >> 8), (uint8_t)(reps & 0xff)};
  if (!send_frame(T_START, st, 5) || !wait_ok()) { Serial.println("Server tidak menjawab START."); client.stop(); return; }
  Serial.printf("RSSI sebelum: %d dBm\n", WiFi.RSSI());
  uint32_t total = WARMUP + reps, t0 = millis();
  for (uint32_t i = 0; i < total; i++) {
    RepResult r = {0, 0, 0};
    if (!one_rep(s, r)) { Serial.printf("GAGAL pada handshake ke-%u. Berhenti.\n", (unsigned)i); client.stop(); return; }
    send_report((uint16_t)i, r);
    if ((i + 1) % 20 == 0 || i + 1 == total)
      Serial.printf("  %u/%u (cpu=%u us, e2e=%u us)%s\n", (unsigned)(i + 1), (unsigned)total, r.cpu_us, r.e2e_us, i < WARMUP ? " [warm-up]" : "");
  }
  send_frame(T_END, NULL, 0);
  Serial.printf("RSSI sesudah: %d dBm\nSELESAI %s: %u handshake tercatat dalam %lu detik. Data ada di MacBook.\n",
                WiFi.RSSI(), LABEL[s], (unsigned)reps, (millis() - t0) / 1000);
  delay(200);
  client.stop();
}

// ------------------------------------------------------------------ uji keamanan (proxy penyerang)
// Proxy di MacBook mengatur urutan percobaan: tiap percobaan = satu handshake ESP32, lalu hasilnya
// (kode status g_fail, 0 = sukses) dilaporkan. Penyerang menyadap/mengubah/memutar ulang di kanal.
// Sambung (ulang) ke proxy dan kirim START. Dipakai saat awal dan saat koneksi terganggu.
static bool sec_connect(int s) {
  client.stop();
  if (WiFi.status() != WL_CONNECTED) return false;
  if (!client.connect(SERVER_IP, ATTACK_PORT)) return false;
  client.setNoDelay(true);
  uint8_t st[5] = {(uint8_t)s, 0, 0, 0, 0};
  uint8_t t, b[4]; uint16_t l;
  if (!send_frame(T_START, st, 5)) return false;
  return recv_frame(t, b, l, sizeof b, 30000) && t == T_OK;
}

// Sambung ulang yang gigih: sampai 20 kali (jeda 3 dtk). Bila Wi-Fi ESP32 sendiri terputus, Wi-Fi disambung ulang dulu.
static bool sec_reconnect(int s) {
  for (int i = 0; i < 20; i++) {
    if (WiFi.status() != WL_CONNECTED) {
      Serial.printf("  Wi-Fi ESP32 terputus (status %d), menyambung ulang Wi-Fi ...\n", (int)WiFi.status());
      WiFi.reconnect();
      uint32_t t0 = millis();
      while (WiFi.status() != WL_CONNECTED && millis() - t0 < 10000) delay(250);
    }
    if (WiFi.status() == WL_CONNECTED && sec_connect(s)) return true;
    delay(3000);
  }
  return false;
}

static void run_security(int s) {
  Serial.printf("Menghubungkan ke proxy penyerang %s:%d ...\n", SERVER_IP, ATTACK_PORT);
  seen_n = seen_pos = 0;
  if (!sec_connect(s)) { Serial.println("GAGAL terhubung ke proxy. Jalankan: python scripts/run_attack_proxy.py"); client.stop(); return; }
  uint32_t n = 0, recon = 0, t0 = millis();
  while (true) {
    uint8_t t, b[4]; uint16_t l;
    bool alive = send_frame(T_SEC_NEXT, NULL, 0) && recv_frame(t, b, l, sizeof b, 20000);
    if (alive && t == T_END) break;
    if (alive) {
      RepResult r = {0, 0, 0};
      g_fail = 0;
      bool ok = one_rep(s, r);
      uint8_t res[2] = {(uint8_t)(ok ? 0 : g_fail), 0};
      alive = send_frame(T_SEC_RESULT, res, 2);
      n++;
      if (n % 100 == 0) Serial.printf("  %u handshake diuji\n", (unsigned)n);
    }
    if (!alive) {                                          // koneksi terganggu: sambung ulang, proxy mengulang percobaan
      if (recon >= 30) { Serial.println("Terlalu sering putus. Berhenti."); break; }
      recon++;
      Serial.printf("  koneksi terganggu (status Wi-Fi %d, RSSI %d dBm), menyambung ulang ke proxy (ke-%u) ...\n",
                    (int)WiFi.status(), (int)WiFi.RSSI(), (unsigned)recon);
      if (!sec_reconnect(s)) { Serial.println("Gagal menyambung ulang setelah 20 percobaan. Berhenti."); break; }
      Serial.println("  tersambung ulang.");
    }
  }
  Serial.printf("SELESAI uji keamanan %s: %u handshake, %u kali sambung ulang, %lu detik. Hasil ada di MacBook.\n",
                LABEL[s], (unsigned)n, (unsigned)recon, (millis() - t0) / 1000);
  delay(200);
  client.stop();
}

// ------------------------------------------------------------------ setup / perintah
static const char* status_name(int st) {
  switch (st) {
    case WL_NO_SSID_AVAIL: return "SSID tidak ditemukan (nama salah / tidak ada di 2,4 GHz / terlalu jauh)";
    case WL_CONNECT_FAILED: return "Gagal konek (password salah atau keamanan tidak cocok)";
    case WL_CONNECTION_LOST: return "Koneksi terputus";
    case WL_DISCONNECTED: return "Terputus (sering: password salah)";
    case WL_IDLE_STATUS: return "Idle";
    default: return "Lainnya";
  }
}

static void wifi_connect() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true, true);
  delay(300);
  WiFi.mode(WIFI_STA);                       // nyalakan lagi (disconnect di atas mematikan radio)
  WiFi.setTxPower(WIFI_POWER_8_5dBm);        // daya diturunkan SEBELUM memindai, mencegah brownout
  delay(300);
  Serial.println("Memindai Wi-Fi 2,4 GHz di sekitar ...");
  int n = WiFi.scanNetworks();
  bool found = false;
  for (int i = 0; i < n && i < 15; i++) {
    bool match = WiFi.SSID(i) == String(WIFI_SSID);
    if (match) found = true;
    Serial.printf("  %s \"%s\"  kanal %d  RSSI %d dBm  enkripsi %d\n", match ? ">>" : "  ", WiFi.SSID(i).c_str(), WiFi.channel(i), WiFi.RSSI(i), (int)WiFi.encryptionType(i));
  }
  Serial.printf("Ditemukan %d jaringan. \"%s\" %s.\n", n, WIFI_SSID, found ? "TERLIHAT" : "TIDAK TERLIHAT");
  WiFi.setSleep(false);                                    // mode hemat daya Wi-Fi mati (WIFI_PS_NONE), Tabel 2.4
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);  // 8,5 dBm untuk mencegah brownout, sama dengan stage3_heap
  Serial.printf("Menyambung ke Wi-Fi \"%s\" ", WIFI_SSID);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { delay(500); Serial.print("."); }
  if (WiFi.status() == WL_CONNECTED)
    Serial.printf("\nTersambung. IP ESP32: %s | RSSI: %d dBm | kanal: %d\n", WiFi.localIP().toString().c_str(), WiFi.RSSI(), WiFi.channel());
  else
    Serial.printf("\nGAGAL tersambung Wi-Fi. Status %d: %s\n", (int)WiFi.status(), status_name(WiFi.status()));
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== Tahap 3: benchmark Wi-Fi ESP32 <-> server ===");
  wifi_connect();
  Serial.println("Perintah: run <hmac_auth|x25519_ka|x25519_anon> <jumlah>   contoh: run hmac_auth 20");
  Serial.println("Uji keamanan: sec <hmac_auth|x25519_ka|x25519_anon>   (proxy: python scripts/run_attack_proxy.py)");
}

void loop() {
  if (!Serial.available()) { delay(20); return; }
  String line = Serial.readStringUntil('\n'); line.trim();
  if (line.length() == 0) return;
  char name[24]; int reps = 0;
  if (sscanf(line.c_str(), "sec %23s", name) == 1) {
    int sc = -1;
    for (int i = 0; i < 3; i++) if (strcmp(name, LABEL[i]) == 0) sc = i;
    if (sc < 0) { Serial.println("Nama skema salah."); return; }
    if (WiFi.status() != WL_CONNECTED) wifi_connect();
    if (WiFi.status() == WL_CONNECTED) run_security(sc);
    return;
  }
  if (sscanf(line.c_str(), "run %23s %d", name, &reps) != 2 || reps < 1 || reps > 5000) {
    Serial.println("Format: run <hmac_auth|x25519_ka|x25519_anon> <jumlah 1-5000>");
    return;
  }
  int s = -1;
  for (int i = 0; i < 3; i++) if (strcmp(name, LABEL[i]) == 0) s = i;
  if (s < 0) { Serial.println("Nama skema salah."); return; }
  if (WiFi.status() != WL_CONNECTED) wifi_connect();
  if (WiFi.status() == WL_CONNECTED) run_scheme(s, (uint16_t)reps);
}
