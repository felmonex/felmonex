#include "felmonex/core.h"
#include <string.h>

static const char *const k_allowed_binaries[] = {
    "/bin/echo",
    "/bin/sleep",
    "/bin/true",
    "/usr/bin/ping",
    "/usr/bin/dig",
    "/usr/bin/openssl"
};

bool fmx_exec_is_allowed_binary(const char *path) {
    if (!path || *path != '/') return false;
    for (size_t i = 0; i < sizeof(k_allowed_binaries) / sizeof(k_allowed_binaries[0]); i++) {
        if (strcmp(path, k_allowed_binaries[i]) == 0) return true;
    }
    return false;
}
