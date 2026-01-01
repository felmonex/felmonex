#include "felmonex/tools.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool is_tool_in_csv(const char *csv, const char *name) {
    if (!csv || !*csv || strcmp(csv, "*") == 0) return true;
    char *copy = strdup(csv);
    if (!copy) return false;
    char *save = NULL;
    char *tok = strtok_r(copy, ", ", &save);
    bool ok = false;
    while (tok) {
        if (strcmp(tok, "*") == 0 || strcmp(tok, name) == 0) { ok = true; break; }
        tok = strtok_r(NULL, ", ", &save);
    }
    free(copy);
    return ok;
}

int fmx_tools_register(fmx_tool_registry_t *reg, const char *name,
                       const char *desc, fmx_risk_t risk, fmx_tool_fn fn) {
    if (!reg || !reg->items || !name || !fn || reg->count >= reg->capacity) return -1;
    fmx_tool_t *t = reg->items + reg->count;
    t->name         = strdup(name);
    t->description  = strdup(desc ? desc : "");
    t->default_risk = risk;
    t->execute      = fn;
    if (!t->name || !t->description) {
        free(t->name); free(t->description);
        return -1;
    }
    reg->count++;
    return 0;
}

int fmx_tools_init(fmx_tool_registry_t *reg) {
    if (!reg) return -1;
    memset(reg, 0, sizeof(*reg));
    reg->items = calloc(FMX_MAX_TOOLS, sizeof(fmx_tool_t));
    if (!reg->items) return -1;
    reg->capacity = FMX_MAX_TOOLS;

    (void)fmx_tools_register(reg, "nextscan",       "Escaneo TCP epoll completo con banner grabbing y fingerprinting", FMX_RISK_MEDIUM, fmx_tool_nextscan);
    (void)fmx_tools_register(reg, "nextscan_fast",  "Escaneo rapido de puertos criticos con epoll asincrono", FMX_RISK_LOW, fmx_tool_nextscan_fast);
    (void)fmx_tools_register(reg, "net_discover",   "Descubrimiento de hosts vivos ARP/ICMP en subred local", FMX_RISK_LOW, fmx_tool_net_discover);
    (void)fmx_tools_register(reg, "net_sniff",      "Captura pasiva e inspeccion de paquetes en interfaz", FMX_RISK_HIGH, fmx_tool_net_sniff);
    (void)fmx_tools_register(reg, "web_audit",      "Auditoria de seguridad HTTP/HTTPS, cabeceras y metodos", FMX_RISK_LOW, fmx_tool_web_audit);
    (void)fmx_tools_register(reg, "waf_probe",      "Deteccion activa de WAF/CDN mediante firmas HTTP", FMX_RISK_LOW, fmx_tool_waf_probe);
    (void)fmx_tools_register(reg, "api_fuzz",       "Enumeracion controlada de endpoints REST/GraphQL/OpenAPI", FMX_RISK_MEDIUM, fmx_tool_api_fuzz);
    (void)fmx_tools_register(reg, "tls_audit",      "Inspeccion criptografica TLS/SSL, cipher suites y certificados", FMX_RISK_LOW, fmx_tool_tls_audit);
    (void)fmx_tools_register(reg, "ssh_audit",      "Auditoria de banner SSH, algoritmos KEX y autenticacion", FMX_RISK_LOW, fmx_tool_ssh_audit);
    (void)fmx_tools_register(reg, "smb_audit",      "Verificacion de exposicion SMB/NetBIOS y firma de paquetes", FMX_RISK_MEDIUM, fmx_tool_smb_audit);
    (void)fmx_tools_register(reg, "dns_enum",       "Enumeracion DNS nativa (A, AAAA, MX, NS, TXT, subdominios)", FMX_RISK_LOW, fmx_tool_dns_enum);
    (void)fmx_tools_register(reg, "dns_audit",      "Auditoria de higiene DNS, transferencia AXFR y DNSSEC", FMX_RISK_LOW, fmx_tool_dns_audit);
    (void)fmx_tools_register(reg, "mail_sec_audit", "Analisis de postura SPF, DMARC y DKIM de dominio", FMX_RISK_LOW, fmx_tool_mail_sec_audit);
    (void)fmx_tools_register(reg, "recon_full",     "Reconocimiento integral multi-vector (DNS + Puertos + Web)", FMX_RISK_MEDIUM, fmx_tool_recon_full);
    (void)fmx_tools_register(reg, "osint_audit",    "Inteligencia pasiva de superficie publica y metadatos", FMX_RISK_LOW, fmx_tool_osint_audit);
    (void)fmx_tools_register(reg, "shodan_recon",   "Consulta de exposicion externa via API Shodan/InternetDB", FMX_RISK_LOW, fmx_tool_shodan_recon);
    (void)fmx_tools_register(reg, "my_vuls",        "Correlacion de servicios detectados en SHM con vulnerabilidades", FMX_RISK_LOW, fmx_tool_my_vuls);
    (void)fmx_tools_register(reg, "cve_lookup",     "Busqueda de detalles y severidad CVSS de identificadores CVE", FMX_RISK_LOW, fmx_tool_cve_lookup);
    (void)fmx_tools_register(reg, "auth_audit",     "Auditoria de mecanismos de autenticacion y politicas locales", FMX_RISK_MEDIUM, fmx_tool_auth_audit);
    (void)fmx_tools_register(reg, "hash_audit",     "Analisis criptografico, entropia e identificacion de hashes", FMX_RISK_LOW, fmx_tool_hash_audit);
    (void)fmx_tools_register(reg, "post_audit",     "Auditoria de endurecimiento local, permisos SUID y secretos", FMX_RISK_MEDIUM, fmx_tool_post_audit);
    (void)fmx_tools_register(reg, "scope_guard",    "Control y verificacion de alcance autorizado (fail-closed)", FMX_RISK_LOW, fmx_tool_scope_guard);
    (void)fmx_tools_register(reg, "voi_plan",       "Planificacion tactica por Valor de Informacion (VOI + Neuronas)", FMX_RISK_LOW, fmx_tool_voi_plan);
    (void)fmx_tools_register(reg, "team_sync",      "Sincronizacion forense SHA-256 de hallazgos entre operadores", FMX_RISK_LOW, fmx_tool_team_sync);
    (void)fmx_tools_register(reg, "export_report",  "Generacion de informe tecnico consolidado en Markdown/TXT", FMX_RISK_LOW, fmx_tool_export_report);
    (void)fmx_tools_register(reg, "export_sarif",   "Exportacion estandar SARIF 2.1.0 para pipelines CI/CD", FMX_RISK_LOW, fmx_tool_export_sarif);
    (void)fmx_tools_register(reg, "export_pdf",     "Generacion nativa de informe ejecutivo en formato PDF 1.4", FMX_RISK_LOW, fmx_tool_export_pdf);
    return (int)reg->count;
}

int fmx_tools_run(const fmx_tool_registry_t *reg, fmx_shm_handle_t *shm,
                  const char *allowed_csv, const char *name,
                  const char *args, char *out_buf, size_t out_len, fmx_policy_t *pol) {
    if (!reg || !reg->items || !name || !out_buf || out_len == 0) return -1;
    *out_buf = '\0';

    if (!is_tool_in_csv(allowed_csv, name)) {
        snprintf(out_buf, out_len, "[BLOCKED] Herramienta '%s' no permitida para la skill activa.", name);
        return -2;
    }

    const fmx_tool_t *found = NULL;
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp((reg->items + i)->name, name) == 0) { found = reg->items + i; break; }
    }
    if (!found) {
        snprintf(out_buf, out_len, "[ERROR] Herramienta '%s' no registrada.", name);
        return -3;
    }

    if (pol) {
        fmx_action_t act = {
            .tool_name = name,
            .target = args,
            .agent_id = "fmx_tools",
            .declared_risk = found->default_risk,
            .estimated_requests = 1U
        };
        fmx_policy_result_t pres = fmx_policy_evaluate(pol, &act);
        if (pres.decision != FMX_POLICY_ALLOW) {
            snprintf(out_buf, out_len, "[BLOCKED_POLICY] %s: %s", name, pres.reason ? pres.reason : "denegado");
            fmx_policy_result_free(&pres);
            return -4;
        }
        fmx_policy_result_free(&pres);
    }

    return found->execute(shm, args ? args : "", out_buf, out_len);
}

int fmx_tools_agent_bridge(fmx_shm_handle_t *shm, const char *tool_name,
                           const char *args, char *out_buf, size_t out_len, void *ud) {
    const fmx_tool_registry_t *reg = (const fmx_tool_registry_t *)ud;
    if (!reg) return -1;
    return fmx_tools_run(reg, shm, "*", tool_name, args, out_buf, out_len, NULL);
}

void fmx_tools_free(fmx_tool_registry_t *reg) {
    if (!reg) return;
    if (reg->items) {
        for (size_t i = 0; i < reg->count; i++) {
            free((reg->items + i)->name);
            free((reg->items + i)->description);
        }
        free(reg->items);
    }
    memset(reg, 0, sizeof(*reg));
}
