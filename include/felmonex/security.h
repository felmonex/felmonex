#ifndef FELMONEX_SECURITY_H
#define FELMONEX_SECURITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    int   valid;
    char *tier;
    char *holder;
    char *hwid;
    long  expires_at;
} fmx_license_info_t;

int  fmx_security_harden_process(void);
int  fmx_license_get_hwid(char *out_hex, size_t max_len);
int  fmx_license_verify(fmx_license_info_t *out_info);
void fmx_license_free(fmx_license_info_t *info);

/* === Audit chain (H-003) === */

typedef enum {
    FMX_ANCHOR_NONE    = 0,
    FMX_ANCHOR_SYSLOG  = 1,
    FMX_ANCHOR_STDOUT  = 2,
    FMX_ANCHOR_FILE    = 3
} fmx_anchor_kind_t;

typedef struct {
    fmx_anchor_kind_t kind;
    char target[256];      /* host:port, "stdout", o path según kind */
    int  allow_legacy;     /* aceptar registros sin hmac (pre-HMAC) */
} fmx_audit_config_t;

/* Nueva API. Si cfg == NULL o cfg->kind == FMX_ANCHOR_NONE, devuelve -EINVAL
 * (fail-closed): sin anclaje externo no hay garantía contra reescritura. */
int  fmx_audit_chain_init_cfg(const fmx_audit_config_t *cfg, const char *path);

/* Wrapper deprecado: equivale a cfg = { FMX_ANCHOR_STDOUT, "stdout", 1 }.
 * Emite warning en stderr. Se retira en v1.3. */
int  fmx_audit_chain_init(const char *path);

int  fmx_audit_append(FILE *log, const char *json_entry);
int  fmx_audit_verify_chain(const char *path, uint64_t *out_verified_records);
int  fmx_audit_verify_chain_ex(const char *path, int allow_legacy,
                               uint64_t *out_verified_records);
void fmx_audit_chain_close(void);

#endif
