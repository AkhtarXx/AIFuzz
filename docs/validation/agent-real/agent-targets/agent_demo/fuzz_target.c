#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include "aifuzz/fzdata.h"

volatile bool volatile_flag = false;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || memcmp(data, "AGNT", 4)) {
        return 0;
    }

    FzData d = fz_init(data, size);
    size_t remaining = fz_remaining(&d);

    while (!fz_empty(&d)) {
        uint8_t type = fz_u8(&d);
        uint16_t length = fz_u16le(&d);

        if (length > remaining) {
            break;
        }

        if (type == 0x99 && length > 1000) {
            volatile_flag = true;
        }

        remaining -= length;
    }

    return 0;
}
