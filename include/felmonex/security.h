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

int  fmx_audit_chain_init(const char *path);
int  fmx_audit_append(FILE *log, const char *json_entry);
int  fmx_audit_verify_chain(const char *path, uint64_t *out_verified_records);
void fmx_audit_chain_close(void);

#endif
