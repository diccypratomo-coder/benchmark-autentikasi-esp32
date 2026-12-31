/*
 * TAHAP 4 -- pengukuran HEAP per handshake (dan waktu tiap operasi kripto) pada ESP32.
 * Turunan dari stage2_wifi.ino. Urutan pesan dan kripto TIDAK diubah. Firmware asli tetap disimpan.
 *
 * Cara pakai:
 *   1. Salin config.example.h menjadi config.h, lalu isi.
 *   2. Di MacBook (berkas CSV TERPISAH agar data kinerja tidak tercampur):
 *        python scripts/run_server.py --port 5050 --csv results/raw/esp32_heap_raw.csv
 *   3. Upload, buka Serial Monitor (115200, New Line), lalu ketik satu per satu:
 *        heap hmac_auth 1000
 *        heap x25519_ka 1000
 *        heap x25519_anon 1000
 *        ops 200
 *
 * Arti kolom CSV pada mode ini:
 *   heap_free_before = sisa heap tepat sebelum operasi kripto handshake itu dimulai
 *   heap_min_after   = heap_free_before dikurangi pemakaian puncak HANYA selama operasi kripto handshake itu
 *   pemakaian puncak = heap_free_before - heap_min_after
 * Kolom waktu pada CSV mode ini jangan dipakai sebagai data kinerja.
 */
#include <WiFi.h>
#include "config.h"
#include "crypto_core.h"

// ------------------------------------------------------------------ pemantau heap per handshake
static bool g_mon = false;                       // true selama jendela kripto terbuka
static uint32_t g_first = 0, g_open = 0, g_peak = 0;   // byte
static void heap_reset() { g_first = g_open = g_peak = 0; }
static void heap_open() {
  g_mon = heap_caps_monitor_local_minimum_free_size_start() == ESP_OK;   // titik terendah dihitung dari sini
  g_open = heap_caps_get_free_size(MALLOC_CAP_8BIT);   // dibaca SESUDAH start, karena start memakai sedikit heap
  if (g_first == 0) g_first = g_open;
}
static void heap_close() {
  if (!g_mon) return;
  uint32_t lo = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
  heap_caps_monitor_local_minimum_free_size_stop();
  g_mon = false;
  uint32_t used = g_open > lo ? g_open - lo : 0;
  if (used > g_peak) g_peak = used;
}

// tipe frame (harus sama dengan src/wire.py)
#define T_START 1
#define T_M1 2
#define T_M2 3
#define T_M3 4
#define T_DATA 5
#define T_REPORT 6
#define T_END 7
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

static bool recv_exact(uint8_t* b, size_t n, uint32_t timeout_ms = 30000) {
  uint32_t t0 = millis(); size_t got = 0;
  while (got < n) {
    if (client.available()) got += client.read(b + got, n - got);
    else if (!client.connected() || millis() - t0 > timeout_ms) return false;
    else delay(0);
  }
  return true;
}

static bool recv_frame(uint8_t& t, uint8_t* buf, uint16_t& len, size_t cap, uint32_t timeout_ms = 30000) {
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
  heap_reset();
  heap_open();
  t = esp_timer_get_time();
  esp_fill_random(nd, 16);
  memcpy(m1, ID_D, 8); memcpy(m1 + 8, nd, 16); size_t l1 = 24;
  if (ecdh) {
    esp_fill_random(esk, 32);
    if (!x25519(esk, NULL, epk_d)) { g_fail = 10; return false; }
    memcpy(m1 + 24, epk_d, 32); l1 = 56;
  }
  cpu += esp_timer_get_time() - t;
  heap_close();
  if (!send_frame(T_M1, m1, l1)) { g_fail = 9; return false; }

  // --- M2
  if (!recv_frame(t_type, rx, rl, sizeof rx) || t_type != T_M2) { g_fail = 6; return false; }
  heap_open();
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
  heap_close();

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
  uint32_t f = g_first, m = g_first - g_peak;
  int16_t rssi = (int16_t)WiFi.RSSI();
  b[0] = rep >> 8; b[1] = rep & 0xff;
  uint32_t v[5] = {r.cpu_us, r.e2e_us, r.gen_us, f, m};
  for (int i = 0; i < 5; i++) { b[2 + 4 * i] = v[i] >> 24; b[3 + 4 * i] = v[i] >> 16; b[4 + 4 * i] = v[i] >> 8; b[5 + 4 * i] = v[i]; }
  b[22] = rssi >> 8; b[23] = rssi & 0xff;
  send_frame(T_REPORT, b, 24);
}

// Handshake dijalankan di task tersendiri supaya puncak stack tiap skema terpisah. Tidak ada
// Serial.printf di dalam task, karena printf ikut memakai stack.
#define TASK_STACK 12288
struct Job { int s; uint32_t total; uint32_t done; bool ok; uint32_t peak_max; uint32_t stack_used; TaskHandle_t caller; };

static void heap_task(void* arg) {
  Job* j = (Job*)arg;
  for (uint32_t i = 0; i < j->total; i++) {
    RepResult r = {0, 0, 0};
    if (!one_rep(j->s, r)) { heap_close(); j->ok = false; break; }
    if (i >= WARMUP && g_peak > j->peak_max) j->peak_max = g_peak;
    send_report((uint16_t)i, r);
    j->done = i + 1;
  }
  j->stack_used = TASK_STACK - uxTaskGetStackHighWaterMark(NULL);   // ESP-IDF: satuan byte
  xTaskNotifyGive(j->caller);
  vTaskDelete(NULL);
}

// Sambungkan (ulang) Wi-Fi bila perlu, lalu server, lalu kirim START untuk sisa handshake.
static bool heap_connect(int s, uint16_t reps) {
  for (int i = 0; i < 10; i++) {
    client.stop();
    if (WiFi.status() != WL_CONNECTED) {
      WiFi.reconnect();
      uint32_t t0 = millis();
      while (WiFi.status() != WL_CONNECTED && millis() - t0 < 10000) delay(250);
    }
    if (WiFi.status() == WL_CONNECTED && client.connect(SERVER_IP, SERVER_PORT)) {
      client.setNoDelay(true);
      uint8_t st[5] = {(uint8_t)s, (uint8_t)(WARMUP >> 8), (uint8_t)(WARMUP & 0xff), (uint8_t)(reps >> 8), (uint8_t)(reps & 0xff)};
      if (send_frame(T_START, st, 5) && wait_ok()) return true;
    }
    delay(2000);
  }
  client.stop();
  return false;
}

static void run_heap(int s, uint16_t reps) {
  uint32_t left = reps, peak = 0, stack = 0, recon = 0;
  seen_n = seen_pos = 0;
  Serial.printf("Menghubungkan ke server %s:%d ...\n", SERVER_IP, SERVER_PORT);
  while (left > 0) {
    if (!heap_connect(s, (uint16_t)left)) { Serial.printf("GAGAL terhubung ke server. Sisa %u handshake belum diukur.\n", (unsigned)left); return; }
    static Job j;
    j = {s, (uint32_t)WARMUP + left, 0, true, 0, 0, xTaskGetCurrentTaskHandle()};
    Serial.printf("Mengukur heap %s, %u handshake, RSSI %d dBm ...\n", LABEL[s], (unsigned)left, (int)WiFi.RSSI());
    if (xTaskCreatePinnedToCore(heap_task, "heap_task", TASK_STACK, &j, 1, NULL, xPortGetCoreID()) != pdPASS) {
      Serial.println("GAGAL membuat task."); client.stop(); return;
    }
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    if (j.peak_max > peak) peak = j.peak_max;
    if (j.stack_used > stack) stack = j.stack_used;
    uint32_t got = j.done > WARMUP ? j.done - WARMUP : 0;
    left -= got;
    if (j.ok) break;
    recon++;
    Serial.printf("  jaringan terganggu (kode %u, status Wi-Fi %d, RSSI %d dBm). %u tercatat, sisa %u. Menyambung ulang ...\n",
                  (unsigned)g_fail, (int)WiFi.status(), (int)WiFi.RSSI(), (unsigned)got, (unsigned)left);
    if (recon >= 20) { Serial.println("Terlalu sering putus. Berhenti."); client.stop(); return; }
  }
  send_frame(T_END, NULL, 0);
  Serial.printf("SELESAI %s: %u handshake, %u kali sambung ulang. Puncak heap kripto terbesar: %u byte. Stack terpakai: %u byte (catat angka stack ini).\n",
                LABEL[s], (unsigned)reps, (unsigned)recon, (unsigned)peak, (unsigned)stack);
  delay(200);
  client.stop();
}

// ------------------------------------------------------------------ waktu tiap operasi kripto (tanpa jaringan)
static int cmp_u32(const void* a, const void* b) {
  uint32_t x = *(const uint32_t*)a, y = *(const uint32_t*)b;
  return x < y ? -1 : x > y;
}
static void run_ops(int n) {
  static uint32_t v[4][500];
  uint8_t esk[32], epk[32], sk2[32], pk2[32], z[32], nd[16], ns[16], buf[113], out[32];
  esp_fill_random(sk2, 32); x25519(sk2, NULL, pk2);
  esp_fill_random(buf, sizeof buf); esp_fill_random(nd, 16); esp_fill_random(ns, 16);
  for (int i = 0; i < n; i++) {
    int64_t t;
    esp_fill_random(esk, 32);
    t = esp_timer_get_time(); x25519(esk, NULL, epk);                                v[0][i] = esp_timer_get_time() - t;
    t = esp_timer_get_time(); x25519(esk, pk2, z);                                   v[1][i] = esp_timer_get_time() - t;
    t = esp_timer_get_time(); hmac256(PSK, 32, buf, 113, out);                       v[2][i] = esp_timer_get_time() - t;
    t = esp_timer_get_time(); derive_k(X25519_KA, nd, ns, z, 32, ID_D, ID_S, out);   v[3][i] = esp_timer_get_time() - t;
    delay(1);
  }
  const char* nm[4] = {"X25519 kunci publik", "X25519 shared secret", "HMAC-SHA256 (113 byte)", "HKDF-SHA256"};
  Serial.printf("Waktu per operasi, median dari %d kali:\n", n);
  for (int k = 0; k < 4; k++) {
    qsort(v[k], n, sizeof(uint32_t), cmp_u32);
    Serial.printf("  %-24s %u us\n", nm[k], (unsigned)((v[k][(n - 1) / 2] + v[k][n / 2]) / 2));
  }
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
  WiFi.setTxPower(WIFI_POWER_8_5dBm);  // 8,5 dBm untuk mencegah brownout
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
  Serial.println("\n=== Tahap 4 (versi 2): pengukuran heap per handshake ===");
  wifi_connect();
  Serial.println("Perintah: heap <hmac_auth|x25519_ka|x25519_anon> <jumlah>   contoh: heap hmac_auth 1000");
  Serial.println("Waktu tiap operasi kripto: ops 200");
}

void loop() {
  if (!Serial.available()) { delay(20); return; }
  String line = Serial.readStringUntil('\n'); line.trim();
  if (line.length() == 0) return;
  char name[24]; int reps = 0;
  if (sscanf(line.c_str(), "ops %d", &reps) == 1) {
    if (reps < 1 || reps > 500) Serial.println("Format: ops <1-500>"); else run_ops(reps);
    return;
  }
  if (sscanf(line.c_str(), "heap %23s %d", name, &reps) != 2 || reps < 1 || reps > 5000) {
    Serial.println("Format: heap <hmac_auth|x25519_ka|x25519_anon> <jumlah 1-5000>   atau: ops <1-500>");
    return;
  }
  int s = -1;
  for (int i = 0; i < 3; i++) if (strcmp(name, LABEL[i]) == 0) s = i;
  if (s < 0) { Serial.println("Nama skema salah."); return; }
  if (WiFi.status() != WL_CONNECTED) wifi_connect();
  if (WiFi.status() == WL_CONNECTED) run_heap(s, (uint16_t)reps);
}
