#include "felmonex/security.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int fmx_license_get_hwid(char *out_hex, size_t max_len) {
    if (!out_hex || max_len < 65) return -1;
    char *raw = calloc(512, 1);
    unsigned char *md = calloc(32, 1);
    if (!raw || !md) { free(raw); free(md); return -1; }

    FILE *fp = fopen("/etc/machine-id", "r");
    if (!fp) fp = fopen("/var/lib/dbus/machine-id", "r");
    if (fp) {
        char *mid = calloc(128, 1);
        if (mid && fgets(mid, 128, fp)) {
            *(mid + strcspn(mid, "\r\n ")) = '\0';
            snprintf(raw, 256, "%s", mid);
        }
        free(mid);
        fclose(fp);
    }

    char *host = calloc(128, 1);
    if (host && gethostname(host, 127) == 0) {
        size_t cur = strlen(raw);
        snprintf(raw + cur, 512 - cur, "|%s", host);
    }
    free(host);

    if (*raw == '\0') snprintf(raw, 512, "FELMONEX-OPENCORE-NODE");

    unsigned int md_len = 0;
    int ok = EVP_Digest(raw, strlen(raw), md, &md_len, EVP_sha256(), NULL);
    free(raw);
    if (ok != 1 || md_len != 32) { free(md); return -1; }

    for (unsigned int i = 0; i < 32; i++) {
        snprintf(out_hex + (i * 2), 3, "%02x", *(md + i));
    }
    *(out_hex + 64) = '\0';
    free(md);
    return 0;
}

int fmx_license_verify(fmx_license_info_t *out_info) {
    if (!out_info) return -1;
    memset(out_info, 0, sizeof(*out_info));
    out_info->hwid = calloc(68, 1);
    out_info->tier = strdup("OPEN-CORE (AGPLv3)");
    out_info->holder = strdup("Community Edition");
    if (!out_info->hwid || !out_info->tier || !out_info->holder ||
        fmx_license_get_hwid(out_info->hwid, 68) != 0) {
        fmx_license_free(out_info);
        return -1;
    }
    out_info->valid = 1;
    return 0;
}

void fmx_license_free(fmx_license_info_t *info) {
    if (!info) return;
    free(info->tier);
    free(info->holder);
    free(info->hwid);
    memset(info, 0, sizeof(*info));
}
