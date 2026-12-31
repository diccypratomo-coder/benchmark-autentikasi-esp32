/*
 * TAHAP 1 & 2 -- validasi kriptografi di ESP32 (belum pakai Wi-Fi / server)
 *
 * Yang dilakukan sketch ini:
 *   A. Cek primitif dengan vektor standar: HMAC-SHA256 (RFC 4231), HKDF (RFC 5869),
 *      X25519 (RFC 7748) -> harus PASS semua.
 *   B. Jalankan handshake hmac_auth, x25519_ka, x25519_anon dengan nilai acak TETAP,
 *      lalu cocokkan M1, M2, M3, dan K_s dengan hasil simulasi Python (test_vectors.h).
 *   C. Benchmark awal: 200 handshake per skema, device & server dijalankan di chip yang sama
 *      (tanpa jaringan). Hanya untuk melihat perbandingan kasar, BUKAN data final skripsi.
 *
 * Board: "ESP32 Dev Module", Serial Monitor 115200 baud.
 * Catatan: test_vectors.h dihasilkan oleh  python scripts/gen_firmware_header.py
 */
#include <Arduino.h>
#include <string.h>
#include "mbedtls/md.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "esp_system.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "types.h"
#include "test_vectors.h"

// ------------------------------------------------------------------ primitif
static void hmac256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, klen, msg, mlen, out);
}

// HKDF-Extract: PRK = HMAC(salt, IKM)  (Pers. 4 / 10)
static void hkdf_extract(const uint8_t* salt, size_t slen, const uint8_t* ikm, size_t ilen, uint8_t prk[32]) {
  hmac256(salt, slen, ikm, ilen, prk);
}
// HKDF-Expand satu blok: K = HMAC(PRK, info || 0x01)  (Pers. 5 / 11)
static void hkdf_expand1(const uint8_t prk[32], const uint8_t* info, size_t ilen, uint8_t out[32]) {
  uint8_t buf[64];
  memcpy(buf, info, ilen);
  buf[ilen] = 0x01;
  hmac256(prk, 32, buf, ilen + 1, out);
}

static bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

static int rng_cb(void*, unsigned char* buf, size_t len) {
  esp_fill_random(buf, len);
  return 0;
}

// X25519 lewat mbedTLS. peer == NULL -> hitung kunci publik (titik dasar G, u=9).
// Skalar di-clamp sesuai RFC 7748. Semua byte-order little-endian.
static bool x25519(const uint8_t sk[32], const uint8_t* peer, uint8_t out[32]) {
  uint8_t k[32];
  memcpy(k, sk, 32);
  k[0] &= 248; k[31] &= 127; k[31] |= 64;

  mbedtls_ecp_group grp; mbedtls_ecp_point P, R; mbedtls_mpi d;
  mbedtls_ecp_group_init(&grp); mbedtls_ecp_point_init(&P); mbedtls_ecp_point_init(&R); mbedtls_mpi_init(&d);
  bool ok = false;
  do {
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) != 0) break;
    if (mbedtls_mpi_read_binary_le(&d, k, 32) != 0) break;
    uint8_t base[32] = {9};                 // titik dasar Curve25519: u = 9 (little-endian)
    if (mbedtls_ecp_point_read_binary(&grp, &P, peer ? peer : base, 32) != 0) break;
    if (mbedtls_ecp_mul(&grp, &R, &d, &P, rng_cb, NULL) != 0) break;
    size_t olen = 0;                        // API publik: untuk Curve25519 menulis u little-endian
    if (mbedtls_ecp_point_write_binary(&grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 32) != 0 || olen != 32) break;
    ok = true;
  } while (0);
  mbedtls_ecp_group_free(&grp); mbedtls_ecp_point_free(&P); mbedtls_ecp_point_free(&R); mbedtls_mpi_free(&d);
  if (ok && peer) {                       // tolak hasil nol semua (Tabel 2.6 no.3)
    uint8_t z = 0; for (int i = 0; i < 32; i++) z |= out[i];
    if (z == 0) ok = false;
  }
  return ok;
}

// ------------------------------------------------------------------ handshake
enum Scheme { HMAC_AUTH = 0, X25519_KA = 1, X25519_ANON = 2 };
static const char* LABEL[] = {"hmac_auth", "x25519_ka", "x25519_anon"};

static void derive_k(int s, const uint8_t nd[16], const uint8_t ns[16],
                     const uint8_t* ikm, size_t ilen, uint8_t out[32]) {
  uint8_t salt[32], prk[32], info[48];
  memcpy(salt, nd, 16); memcpy(salt + 16, ns, 16);
  hkdf_extract(salt, 32, ikm, ilen, prk);
  size_t ll = strlen(LABEL[s]), p = 0;
  memcpy(info, LABEL[s], ll); p += ll;
  memcpy(info + p, ID_D, 8); p += 8;
  memcpy(info + p, ID_S, 8); p += 8;
  hkdf_expand1(prk, info, p, out);
}

// Menjalankan peran device dan server berurutan di chip yang sama.
static void handshake(int s, const uint8_t nd[16], const uint8_t esk_d[32],
                      const uint8_t ns[16], const uint8_t esk_s[32], Out& o) {
  const bool ecdh = (s != HMAC_AUTH), tag = (s != X25519_ANON);
  uint8_t epk_d[32], epk_s[32], zs[32], zd[32], tr[112], ts[32], td[32];
  size_t trl = 0;
  o.ok = false; o.l3 = 0; o.t_dev_us = o.t_srv_us = 0;
  int64_t t;

  // --- device: bangun M1
  t = esp_timer_get_time();
  memcpy(o.m1, ID_D, 8); memcpy(o.m1 + 8, nd, 16); o.l1 = 24;
  if (ecdh) { x25519(esk_d, NULL, epk_d); memcpy(o.m1 + 24, epk_d, 32); o.l1 = 56; }
  o.t_dev_us += esp_timer_get_time() - t;

  // --- server: proses M1, bangun M2
  t = esp_timer_get_time();
  memcpy(o.m2, ID_S, 8); memcpy(o.m2 + 8, ns, 16); o.l2 = 24;
  memcpy(tr, ID_D, 8); memcpy(tr + 8, nd, 16); trl = 24;
  if (ecdh) {
    memcpy(tr + trl, epk_d, 32); trl += 32;
    x25519(esk_s, NULL, epk_s); memcpy(o.m2 + 24, epk_s, 32); o.l2 = 56;
  }
  memcpy(tr + trl, ID_S, 8); trl += 8;
  memcpy(tr + trl, ns, 16); trl += 16;
  if (ecdh) { memcpy(tr + trl, epk_s, 32); trl += 32; }
  if (ecdh) { if (!x25519(esk_s, epk_d, zs)) return; derive_k(s, nd, ns, zs, 32, o.ks); }
  else derive_k(s, nd, ns, PSK, 32, o.ks);
  if (tag) {
    uint8_t buf[113]; buf[0] = 'S'; memcpy(buf + 1, tr, trl);
    hmac256(PSK, 32, buf, trl + 1, ts);
    memcpy(o.m2 + o.l2, ts, 32); o.l2 += 32;
  }
  o.t_srv_us += esp_timer_get_time() - t;

  // --- device: proses M2, verifikasi T_S, bangun M3
  t = esp_timer_get_time();
  if (ecdh) { if (!x25519(esk_d, epk_s, zd)) return; derive_k(s, nd, ns, zd, 32, o.kd); }
  else derive_k(s, nd, ns, PSK, 32, o.kd);
  if (tag) {
    uint8_t buf[113]; buf[0] = 'S'; memcpy(buf + 1, tr, trl);
    uint8_t chk[32]; hmac256(PSK, 32, buf, trl + 1, chk);
    if (!ct_equal(chk, o.m2 + o.l2 - 32, 32)) return;
    buf[0] = 'D'; hmac256(PSK, 32, buf, trl + 1, td);
    memcpy(o.m3, td, 32); o.l3 = 32;
  }
  o.t_dev_us += esp_timer_get_time() - t;

  // --- server: verifikasi T_D
  t = esp_timer_get_time();
  if (tag) {
    uint8_t buf[113]; buf[0] = 'D'; memcpy(buf + 1, tr, trl);
    uint8_t chk[32]; hmac256(PSK, 32, buf, trl + 1, chk);
    if (!ct_equal(chk, o.m3, 32)) return;
  }
  o.t_srv_us += esp_timer_get_time() - t;
  o.ok = ct_equal(o.kd, o.ks, 32);
}

// ------------------------------------------------------------------ tes
static void print_hex(const uint8_t* b, size_t n) { for (size_t i = 0; i < n; i++) Serial.printf("%02x", b[i]); }
static int fails = 0;
static void report(const char* name, bool pass) {
  Serial.printf("  [%s] %s\n", pass ? "PASS" : "FAIL", name);
  if (!pass) fails++;
}
static void unhex(const char* h, uint8_t* out, size_t n) {
  for (size_t i = 0; i < n; i++) { char b[3] = {h[2 * i], h[2 * i + 1], 0}; out[i] = (uint8_t)strtoul(b, NULL, 16); }
}

static void test_primitives() {
  Serial.println("A. Primitif (vektor standar RFC)");
  uint8_t key[20], out[32], exp[32];
  memset(key, 0x0b, 20);
  hmac256(key, 20, (const uint8_t*)"Hi There", 8, out);
  unhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", exp, 32);
  report("HMAC-SHA256 RFC 4231 case 1", ct_equal(out, exp, 32));

  uint8_t ikm[22], salt[13], info[10], prk[32];
  memset(ikm, 0x0b, 22);
  for (int i = 0; i < 13; i++) salt[i] = i;
  for (int i = 0; i < 10; i++) info[i] = 0xf0 + i;
  hkdf_extract(salt, 13, ikm, 22, prk);
  hkdf_expand1(prk, info, 10, out);
  unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf", exp, 32);
  report("HKDF RFC 5869 case 1 (blok pertama)", ct_equal(out, exp, 32));

  uint8_t a[32], bpub[32];
  unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a, 32);
  unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bpub, 32);
  unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp, 32);
  bool ok = x25519(a, bpub, out);
  report("X25519 RFC 7748 (shared secret)", ok && ct_equal(out, exp, 32));
  if (!(ok && ct_equal(out, exp, 32))) { Serial.print("     dapat: "); print_hex(out, 32); Serial.println(); }

  uint8_t zero[32] = {0};
  report("X25519 menolak titik nol", !x25519(a, zero, out));
}

static void test_vectors() {
  Serial.println("B. Cocokkan dengan simulasi Python (test_vectors.h)");
  for (int i = 0; i < TV_COUNT; i++) {
    const TV& v = TVS[i];
    int s = (strcmp(v.name, "hmac_auth") == 0) ? HMAC_AUTH : (strcmp(v.name, "x25519_ka") == 0) ? X25519_KA : X25519_ANON;
    Out o; handshake(s, v.nd, v.esk_d, v.ns, v.esk_s, o);
    char n[64];
    snprintf(n, sizeof n, "%s: handshake selesai", v.name);  report(n, o.ok);
    snprintf(n, sizeof n, "%s: M1 sama", v.name);  report(n, o.l1 == v.l1 && ct_equal(o.m1, v.m1, v.l1));
    snprintf(n, sizeof n, "%s: M2 sama", v.name);  report(n, o.l2 == v.l2 && ct_equal(o.m2, v.m2, v.l2));
    snprintf(n, sizeof n, "%s: M3 sama", v.name);  report(n, o.l3 == v.l3 && (v.l3 == 0 || ct_equal(o.m3, v.m3, v.l3)));
    snprintf(n, sizeof n, "%s: K_s sama", v.name); report(n, ct_equal(o.kd, v.k, 32));
  }
}

static int cmp64(const void* a, const void* b) { int64_t x = *(int64_t*)a, y = *(int64_t*)b; return (x > y) - (x < y); }

static void bench() {
  const int N = 200;
  Serial.printf("C. Benchmark awal (%d handshake/skema, tanpa jaringan, CPU %d MHz)\n", N, getCpuFrequencyMhz());
  static int64_t dev[N], srv[N];
  for (int s = 0; s < 3; s++) {
    size_t minheap = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    for (int i = 0; i < N; i++) {
      uint8_t nd[16], ns[16], ed[32], es[32];
      esp_fill_random(nd, 16); esp_fill_random(ns, 16); esp_fill_random(ed, 32); esp_fill_random(es, 32);
      Out o; handshake(s, nd, ed, ns, es, o);
      dev[i] = o.t_dev_us; srv[i] = o.t_srv_us;
      if (!o.ok) { Serial.printf("  %s: handshake GAGAL pada i=%d\n", LABEL[s], i); return; }
    }
    qsort(dev, N, sizeof(int64_t), cmp64); qsort(srv, N, sizeof(int64_t), cmp64);
    Serial.printf("  %-12s median device=%lld us, server=%lld us, total=%lld us | heap min bebas: %u -> %u B\n",
                  LABEL[s], dev[N / 2], srv[N / 2], dev[N / 2] + srv[N / 2], (unsigned)minheap,
                  (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
  }
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== Tahap 1-2: validasi kripto ESP32 ===");
  test_primitives();
  test_vectors();
  Serial.printf("\nHASIL VALIDASI: %s (%d gagal)\n\n", fails == 0 ? "SEMUA PASS" : "ADA YANG GAGAL", fails);
  if (fails == 0) bench();
  Serial.println("\nSelesai. Tekan tombol EN untuk mengulang.");
}

void loop() {}
