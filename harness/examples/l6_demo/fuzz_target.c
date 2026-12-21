#include <stdint.h>
#include <stddef.h>

int parse_packet(const uint8_t *d, size_t s);

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {
  return parse_packet(d, s) ? 0 : 0;
}
