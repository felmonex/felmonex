#include "felmonex/core.h"
#include "felmonex/governance.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 4096) return 0;
    char *buf = calloc(size + 1U, 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    (void)fmx_is_safe_host(buf);
    free(buf);
    return 0;
}
