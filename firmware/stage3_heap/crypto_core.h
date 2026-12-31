#pragma once
// Primitif kripto yang SUDAH tervalidasi di tahap 1 (semua [PASS]). Jangan diubah tanpa menjalankan ulang tahap 1.
#include <Arduino.h>
#include <string.h>
#include "mbedtls/md.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"

enum { HMAC_AUTH = 0, X25519_KA = 1, X25519_ANON = 2 };
static const char* LABEL[] = {"hmac_auth", "x25519_ka", "x25519_anon"};
static inline bool uses_ecdh(int s) { return s != HMAC_AUTH; }
static inline bool uses_tag(int s) { return s != X25519_ANON; }

struct RepResult {            // didefinisikan di header agar dikenali prototipe otomatis Arduino
  uint32_t cpu_us, e2e_us, gen_us;
};

static void hmac256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, uint8_t out[32]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, klen, msg, mlen, out);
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

// X25519 (RFC 7748, little-endian). peer == NULL -> kunci publik dari titik dasar u=9.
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
    uint8_t base[32] = {9};
    if (mbedtls_ecp_point_read_binary(&grp, &P, peer ? peer : base, 32) != 0) break;
    if (mbedtls_ecp_mul(&grp, &R, &d, &P, rng_cb, NULL) != 0) break;
    size_t olen = 0;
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

// K_s = HKDF(salt = N_D||N_S, IKM) dengan label skema  (Pers. 4-5 / 10-11)
static void derive_k(int s, const uint8_t nd[16], const uint8_t ns[16], const uint8_t* ikm, size_t ilen,
                     const char* id_d, const char* id_s, uint8_t out[32]) {
  uint8_t salt[32], prk[32], info[48];
  memcpy(salt, nd, 16); memcpy(salt + 16, ns, 16);
  hmac256(salt, 32, ikm, ilen, prk);
  size_t ll = strlen(LABEL[s]), p = 0;
  memcpy(info, LABEL[s], ll); p += ll;
  memcpy(info + p, id_d, 8); p += 8;
  memcpy(info + p, id_s, 8); p += 8;
  info[p++] = 0x01;
  hmac256(prk, 32, info, p, out);
}
