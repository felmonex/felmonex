#include "felmonex/tools.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool tool_allowed(const char *csv, const char *name) {
    if (!csv || !name) return false;
    if (strcmp(csv, "*") == 0) return true;
    char *copy = strdup(csv);
    if (!copy) return false;
    bool ok = false;
    char *save = NULL;
    char *tok = strtok_r(copy, ",", &save);
    while (tok) {
        while (*tok == ' ' || *tok == '\t') tok++;
        if (strcmp(tok, name) == 0) { ok = true; break; }
        tok = strtok_r(NULL, ",", &save);
    }
    free(copy);
    return ok;
}

int fmx_tools_register(fmx_tool_registry_t *reg, const char *name,
                       const char *desc, fmx_risk_t risk, fmx_tool_fn fn) {
    if (!reg || !name || !fn) return -1;
    if (reg->count >= reg->capacity) {
        size_t next = reg->capacity == 0 ? 32 : reg->capacity * 2;
        fmx_tool_t *p = realloc(reg->items, next * sizeof(fmx_tool_t));
        if (!p) return -1;
        reg->items = p;
        reg->capacity = next;
    }
    fmx_tool_t *t = reg->items + reg->count;
    t->name = strdup(name);
    t->description = strdup(desc ? desc : "");
    if (!t->name || !t->description) {
        free(t->name); free(t->description); return -1;
    }
    t->default_risk = risk;
    t->execute = fn;
    reg->count++;
    return 0;
}

int fmx_tools_init(fmx_tool_registry_t *reg) {
    if (!reg) return -1;
    memset(reg, 0, sizeof(*reg));

    fmx_tools_register(reg, "tcp_scan",       "Escaneo TCP epoll no bloqueante",     FMX_RISK_MEDIUM, fmx_tool_tcp_scan);
    fmx_tools_register(reg, "tcp_scan_fast",  "Escaneo TCP rapido epoll",            FMX_RISK_LOW,    fmx_tool_tcp_scan_fast);
    fmx_tools_register(reg, "net_discover",   "Descubrimiento ARP y ping CIDR",      FMX_RISK_LOW,    fmx_tool_net_discover);
    fmx_tools_register(reg, "net_sniff",      "Captura de paquetes AF_PACKET",       FMX_RISK_HIGH,   fmx_tool_net_sniff);
    fmx_tools_register(reg, "web_audit",      "Auditoria de cabeceras y rutas HTTP", FMX_RISK_MEDIUM, fmx_tool_web_audit);
    fmx_tools_register(reg, "waf_probe",      "Deteccion de WAF y rate-limit",       FMX_RISK_LOW,    fmx_tool_waf_probe);
    fmx_tools_register(reg, "api_fuzz",       "Inspeccion de rutas REST y GraphQL",  FMX_RISK_MEDIUM, fmx_tool_api_fuzz);
    fmx_tools_register(reg, "tls_audit",      "Auditoria TLS/SSL y certificados",    FMX_RISK_LOW,    fmx_tool_tls_audit);
    fmx_tools_register(reg, "ssh_audit",      "Auditoria de banner y cifrados SSH",  FMX_RISK_LOW,    fmx_tool_ssh_audit);
    fmx_tools_register(reg, "smb_audit",      "Auditoria SMB y NetBIOS",             FMX_RISK_MEDIUM, fmx_tool_smb_audit);
    fmx_tools_register(reg, "dns_enum",       "Enumeracion de registros DNS",        FMX_RISK_LOW,    fmx_tool_dns_enum);
    fmx_tools_register(reg, "dns_audit",      "Auditoria DNSSEC, CAA y AXFR",        FMX_RISK_LOW,    fmx_tool_dns_audit);
    fmx_tools_register(reg, "mail_sec_audit", "Auditoria SPF, DKIM y DMARC",         FMX_RISK_LOW,    fmx_tool_mail_sec_audit);
    fmx_tools_register(reg, "recon_full",     "Reconocimiento integral automatizado",FMX_RISK_MEDIUM, fmx_tool_recon_full);
    fmx_tools_register(reg, "osint_audit",    "Correlacion OSINT y Certificate Transparency", FMX_RISK_LOW, fmx_tool_osint_audit);
    fmx_tools_register(reg, "shodan_recon",   "Consulta Shodan InternetDB sin clave",FMX_RISK_LOW,    fmx_tool_shodan_recon);
    fmx_tools_register(reg, "my_vuls",        "Motor nativo de vulnerabilidades",    FMX_RISK_MEDIUM, fmx_tool_my_vuls);
    fmx_tools_register(reg, "cve_lookup",     "Busqueda de CVEs por servicio",       FMX_RISK_LOW,    fmx_tool_cve_lookup);
    fmx_tools_register(reg, "auth_audit",     "Auditoria de autenticacion web",      FMX_RISK_HIGH,   fmx_tool_auth_audit);
    fmx_tools_register(reg, "hash_audit",     "Auditoria de hashes y entropia",      FMX_RISK_LOW,    fmx_tool_hash_audit);
    fmx_tools_register(reg, "post_audit",     "Verificacion de endurecimiento local",FMX_RISK_MEDIUM, fmx_tool_post_audit);
    fmx_tools_register(reg, "scope_guard",    "Validacion estricta de alcance CIDR", FMX_RISK_LOW,    fmx_tool_scope_guard);
    fmx_tools_register(reg, "audit_summary",  "Resumen ejecutado desde SHM",         FMX_RISK_LOW,    fmx_tool_audit_summary);
    fmx_tools_register(reg, "export_report",  "Exportacion JSON de hallazgos",       FMX_RISK_LOW,    fmx_tool_export_report);
    fmx_tools_register(reg, "export_pdf",     "Informe ejecutivo PDF 1.4 vectorial", FMX_RISK_LOW,    fmx_tool_export_pdf);
    fmx_tools_register(reg, "export_md",      "Informe tecnico en Markdown",         FMX_RISK_LOW,    fmx_tool_export_md);
    fmx_tools_register(reg, "export_sarif",   "Exportacion SARIF 2.1.0 para CI/CD",   FMX_RISK_LOW,    fmx_tool_export_sarif);
    return 0;
}

int fmx_tools_run(const fmx_tool_registry_t *reg, fmx_shm_handle_t *shm,
                  const char *allowed_csv, const char *name,
                  const char *args, char *out_buf, size_t out_len, fmx_policy_t *pol) {
    if (!reg || !name || !out_buf || out_len == 0) return -1;
    if (!tool_allowed(allowed_csv, name)) {
        snprintf(out_buf, out_len, "Herramienta '%s' no permitida por perfil", name);
        return -2;
    }
    const fmx_tool_t *found = NULL;
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp((reg->items + i)->name, name) == 0) { found = reg->items + i; break; }
    }
    if (!found) {
        snprintf(out_buf, out_len, "Herramienta '%s' no registrada", name);
        return -3;
    }
    fmx_risk_t risk = found->default_risk;
    if (risk < found->default_risk) risk = found->default_risk;
    if (pol) { fmx_action_t act = { .tool_name = name, .target = args, .agent_id = "core", .declared_risk = risk }; fmx_policy_result_t pr = fmx_policy_evaluate(pol, &act); bool ok = (pr.decision == FMX_POLICY_ALLOW); char rsn[256]; snprintf(rsn, sizeof(rsn), "%s", pr.reason ? pr.reason : "denegado"); fmx_policy_result_free(&pr); if (!ok) {
        snprintf(out_buf, out_len, "Ejecucion bloqueada por politica: %s", rsn); return -4; }
    }
    int rc = found->execute(shm, args, out_buf, out_len);
    if (pol) { fmx_action_t act = { .tool_name = name, .target = args, .agent_id = "core", .declared_risk = risk }; fmx_policy_result_t pr = { .decision = FMX_POLICY_ALLOW, .effective_risk = risk }; (void)fmx_policy_record_execution(pol, &act, &pr, rc == 0, rc == 0 ? "ok" : "error"); }
    return rc;
}

void fmx_tools_free(fmx_tool_registry_t *reg) {
    if (!reg) return;
    for (size_t i = 0; i < reg->count; i++) {
        free((reg->items + i)->name);
        free((reg->items + i)->description);
    }
    free(reg->items);
    memset(reg, 0, sizeof(*reg));
}
