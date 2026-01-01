#include "cJSON.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536) return 0;
    char *buf = calloc(size + 1U, 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    cJSON *root = cJSON_Parse(buf);
    if (root) {
        cJSON_Delete(root);
    }
    free(buf);
    return 0;
}
