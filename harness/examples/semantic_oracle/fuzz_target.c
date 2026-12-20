#include <stdint.h>
#include <stddef.h>
#include <signal.h>
#include <string.h>

#include "aifuzz/fzdata.h"

#define MAX_RECS 16
#define ENC_CAP 64

typedef struct {
  uint16_t key;
  uint16_t val;
} Rec;

/* Parse a sequence of (key,val) uint16le records. */
static size_t parse_records(const uint8_t *buf, size_t n, Rec *out, size_t cap) {
  size_t count = 0;
  size_t i = 0;
  while (i + 4 <= n && count < cap) {
    out[count].key = (uint16_t)(buf[i] | ((uint16_t)buf[i + 1] << 8));
    out[count].val = (uint16_t)(buf[i + 2] | ((uint16_t)buf[i + 3] << 8));
    count++;
    i += 4;
  }
  return count;
}

/* Encode records. Planted semantic bug: records with val == 0xFFFF are
 * silently dropped, so encode() is not injective and the round-trip oracle
 * below fails. */
static size_t encode_records(const Rec *in, size_t n, uint8_t *out, size_t cap) {
  size_t i;
  size_t k = 0;
  for (i = 0; i < n && k + 4 <= cap; i++) {
    if (in[i].val == 0xFFFFu) {
      continue; /* BUG: dropped record breaks decode(encode(x)) == x */
    }
    out[k + 0] = (uint8_t)(in[i].key & 0xff);
    out[k + 1] = (uint8_t)(in[i].key >> 8);
    out[k + 2] = (uint8_t)(in[i].val & 0xff);
    out[k + 3] = (uint8_t)(in[i].val >> 8);
    k += 4;
  }
  return k;
}

/* Semantic oracle: round-trip invariant decode(encode(xs)) == xs. */
static int oracle_roundtrip(const Rec *in, size_t n) {
  uint8_t buf[ENC_CAP];
  Rec dec[MAX_RECS];
  size_t k = encode_records(in, n, buf, sizeof(buf));
  size_t m = parse_records(buf, k, dec, MAX_RECS);
  size_t i;
  if (m != n) {
    return 0;
  }
  for (i = 0; i < n; i++) {
    if (dec[i].key != in[i].key || dec[i].val != in[i].val) {
      return 0;
    }
  }
  return 1;
}

/* Semantic failures are turned into a crash so coverage-guided fuzzers can
 * find them without a memory-safety bug. Under ASan this becomes an ASan SEGV
 * report (the oracle is the invariant, not memory corruption). */
static void oracle_fail(void) {
  raise(SIGSEGV);
  volatile int *p = (volatile int *)(size_t)0;
  *p = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FzData d = fz_init(data, size);
  Rec recs[MAX_RECS];
  size_t n = 0;
  while (!fz_empty(&d) && n < MAX_RECS) {
    Rec r;
    r.key = fz_u16le(&d);
    r.val = fz_u16le(&d);
    recs[n++] = r;
  }
  if (n == 0) {
    return 0;
  }
  if (!oracle_roundtrip(recs, n)) {
    oracle_fail();
  }
  return 0;
}
