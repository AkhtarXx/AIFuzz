#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

int parse_packet(const uint8_t *d, size_t s) {
  if (s >= 4 && d[0] == 'B' && d[1] == 'O' && d[2] == 'O' && d[3] == 'M') {
    char *p = (char *)malloc(8);
    if (!p) return 0;
    /* Planted heap-buffer-overflow: 16 bytes past an 8-byte allocation. */
    *(volatile char *)(p + 16) = 1;
    free(p);
    return 1;
  }
  return 0;
}
