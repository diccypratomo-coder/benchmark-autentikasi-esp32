#pragma once
// Dipisah ke header supaya prototipe otomatis Arduino melihat tipe ini lebih dulu.
#include <stdint.h>
#include <stddef.h>

struct Out {
  uint8_t m1[56], m2[88], m3[32];
  size_t l1, l2, l3;
  uint8_t kd[32], ks[32];
  bool ok;
  int64_t t_dev_us, t_srv_us;
};
