#ifndef FELMONEX_TOOLS_H
#define FELMONEX_TOOLS_H

#include "felmonex/governance.h"
#include <stddef.h>

#define FMX_MAX_TOOLS 32

typedef int (*fmx_tool_fn)(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

typedef struct {
    char       *name;
    char       *description;
    fmx_risk_t  default_risk;
    fmx_tool_fn execute;
} fmx_tool_t;

typedef struct {
    fmx_tool_t *items;
    size_t      count;
    size_t      capacity;
} fmx_tool_registry_t;

int  fmx_tools_init(fmx_tool_registry_t *reg);
int  fmx_tools_register(fmx_tool_registry_t *reg, const char *name,
                        const char *desc, fmx_risk_t risk, fmx_tool_fn fn);
int  fmx_tools_run(const fmx_tool_registry_t *reg, fmx_shm_handle_t *shm,
                   const char *allowed_csv, const char *name,
                   const char *args, char *out_buf, size_t out_len, fmx_policy_t *pol);
int  fmx_tools_agent_bridge(fmx_shm_handle_t *shm, const char *tool_name,
                            const char *args, char *out_buf, size_t out_len, void *ud);
void fmx_tools_free(fmx_tool_registry_t *reg);

/* Escaneo y Red (fmx_scan.c) */
int fmx_tool_nextscan(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_nextscan_fast(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_net_discover(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_net_sniff(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

/* Superficie Web y API (fmx_web.c) */
int fmx_tool_web_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_waf_probe(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_api_fuzz(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

/* Protocolos, Cripto y DNS (fmx_crypto_net.c) */
int fmx_tool_tls_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_ssh_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_smb_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_dns_enum(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_dns_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_mail_sec_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

/* OSINT, CVEs, Hashes y Postura (fmx_osint_vuls.c) */
int fmx_tool_recon_full(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_osint_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_shodan_recon(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_my_vuls(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_cve_lookup(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_auth_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_hash_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_post_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

/* Gobernanza, VOI, Sync y Reportes (fmx_report.c) */
int fmx_tool_scope_guard(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_voi_plan(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_team_sync(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_export_report(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);
int fmx_tool_export_sarif(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

/* Exportacion PDF 1.4 Nativo */
int fmx_tool_export_pdf(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len);

#endif
