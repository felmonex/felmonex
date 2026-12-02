#include "felmonex/core.h"
#include "felmonex/security.h"
#include "felmonex/governance.h"
#include "felmonex/net.h"
#include "felmonex/ai.h"
#include "felmonex/tools.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void ensure_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) (void)mkdir(path, 0700);
}

static void write_if_missing(const char *path, const char *content) {
    struct stat st;
    if (stat(path, &st) == 0) return;
    FILE *f = fopen(path, "w");
    if (f) { fputs(content, f); fclose(f); }
}

static void bootstrap_runtime_assets(char *out_gov, char *out_scope, char *out_skills, char *out_chain) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";

    char *base = calloc(512, 1);
    char *data = calloc(512, 1);
    char *fbuf = calloc(600, 1);
    if (!base || !data || !fbuf) { free(base); free(data); free(fbuf); return; }

    snprintf(base, 512, "%s/.felmonex", home);
    snprintf(data, 512, "%s/.felmonex/data", home);
    snprintf(out_skills, 512, "%s/.felmonex/skills", home);
    snprintf(out_gov, 512, "%s/governance.json", data);
    snprintf(out_scope, 512, "%s/scope.txt", data);
    snprintf(out_chain, 512, "%s/audit_chain.jsonl", data);

    ensure_dir(base);
    ensure_dir(data);
    ensure_dir(out_skills);

    write_if_missing(out_scope,
                     "# felmonex Fail-Closed Scope\n"
                     "127.0.0.1\n"
                     "localhost\n");

    write_if_missing(out_gov,
                     "{\n"
                     "  \"policy_id\": \"felmonex-enterprise-v2\",\n"
                     "  \"defaults\": { \"require_human_approval\": true },\n"
                     "  \"rate_limits\": { \"max_actions_per_minute\": 120 },\n"
                     "  \"tool_policies\": {\n"
                     "    \"nextscan\": { \"allowed\": true, \"risk\": \"medium\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"nextscan_fast\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"net_discover\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"net_sniff\": { \"allowed\": true, \"risk\": \"high\", \"requires_scope_match\": false, \"require_human_approval\": true },\n"
                     "    \"web_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"waf_probe\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"api_fuzz\": { \"allowed\": true, \"risk\": \"medium\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"tls_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"ssh_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"smb_audit\": { \"allowed\": true, \"risk\": \"medium\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"dns_enum\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"dns_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"mail_sec_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"recon_full\": { \"allowed\": true, \"risk\": \"medium\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"osint_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"shodan_recon\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": true, \"require_human_approval\": false },\n"
                     "    \"my_vuls\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"cve_lookup\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"auth_audit\": { \"allowed\": true, \"risk\": \"medium\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"hash_audit\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"post_audit\": { \"allowed\": true, \"risk\": \"medium\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"scope_guard\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"voi_plan\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"team_sync\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"export_report\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"export_sarif\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false },\n"
                     "    \"export_pdf\": { \"allowed\": true, \"risk\": \"low\", \"requires_scope_match\": false, \"require_human_approval\": false }\n"
                     "  }\n"
                     "}\n");

    snprintf(fbuf, 600, "%s/agent_web_sec.json", out_skills);
    write_if_missing(fbuf, "{\"name\":\"agent_web_sec\",\"description\":\"Especialista en auditoria web, WAF, cabeceras HTTP y APIs\",\"allowed_tools\":\"web_audit,waf_probe,api_fuzz,tls_audit,export_report\",\"default_risk\":\"low\",\"priority\":70}");

    snprintf(fbuf, 600, "%s/agent_nextscan.json", out_skills);
    write_if_missing(fbuf, "{\"name\":\"agent_nextscan\",\"description\":\"Especialista en escaneo TCP epoll, descubrimiento LAN y servicios\",\"allowed_tools\":\"nextscan,nextscan_fast,net_discover,net_sniff,ssh_audit,smb_audit\",\"default_risk\":\"low\",\"priority\":65}");

    snprintf(fbuf, 600, "%s/agent_osint.json", out_skills);
    write_if_missing(fbuf, "{\"name\":\"agent_osint\",\"description\":\"Especialista en inteligencia pasiva OSINT, DNS, correo SPF/DMARC y Shodan\",\"allowed_tools\":\"recon_full,osint_audit,shodan_recon,dns_enum,dns_audit,mail_sec_audit\",\"default_risk\":\"low\",\"priority\":60}");

    snprintf(fbuf, 600, "%s/agent_my_vuls.json", out_skills);
    write_if_missing(fbuf, "{\"name\":\"agent_my_vuls\",\"description\":\"Analista de vulnerabilidades, correlacion CVE y planificacion VOI\",\"allowed_tools\":\"my_vuls,cve_lookup,voi_plan,export_report,export_sarif,export_pdf\",\"default_risk\":\"low\",\"priority\":65}");

    snprintf(fbuf, 600, "%s/agent_crypto_post.json", out_skills);
    write_if_missing(fbuf, "{\"name\":\"agent_crypto_post\",\"description\":\"Auditor de criptografia TLS/hashes, autenticacion y endurecimiento\",\"allowed_tools\":\"tls_audit,hash_audit,auth_audit,post_audit\",\"default_risk\":\"medium\",\"priority\":55}");

    free(base); free(data); free(fbuf);
}
static void print_banner(const fmx_license_info_t *lic) {
    printf("\n"
           "========================================================================\n"
           "  FELMONEX v2.0.0 - Autonomous Cognitive Security & Audit Engine (C11)\n"
           "  Licencia: %s | HWID: %.16s...\n"
           "========================================================================\n",
           (lic && lic->tier) ? lic->tier : "OPEN-CORE (AGPLv3)",
           (lic && lic->hwid) ? lic->hwid : "LOCAL-NODE");
}

static void print_help(void) {
    printf("Comandos disponibles en consola:\n"
           "  /status                  Ver telemetria SHM y estado neuronal Hebbiano\n"
           "  /skills                  Ver skills cargadas y aprendizaje acumulado (EMA/episodios)\n"
           "  /tools                   Listar las 27 herramientas nativas disponibles\n"
           "  /tool <nombre> [args]    Ejecutar una herramienta directamente bajo gobernanza\n"
           "  /swarm <objetivo>        Desplegar 4 agentes especialistas en paralelo sobre SHM\n"
           "  /approve <tool> <target> Aprobar temporalmente (5 min) una accion de alto riesgo\n"
           "  /audit                   Verificar integridad criptografica SHA-256 de audit_chain\n"
           "  /help                    Mostrar esta ayuda\n"
           "  /exit                    Cerrar sesion de forma segura\n"
           "  <objetivo en espanol>    Ejecutar mision autonoma con Agente ReAct + Neuronas GRU\n\n"
           "Opciones de linea de comandos (CLI):\n"
           "  felmonex --webui [port]          Iniciar interfaz web local (por defecto 127.0.0.1:8080)\n"
           "  felmonex --tool <nombre> [args]  Ejecutar una herramienta sin entrar al modo interactivo\n"
           "  felmonex --help                  Mostrar este listado de comandos\n\n");
}

int main(int argc, char **argv) {
    fmx_watchdog_init_signals();
    int exit_code = 0;

    char *gov_path   = calloc(512, 1);
    char *scope_path = calloc(512, 1);
    char *skill_dir  = calloc(512, 1);
    char *chain_path = calloc(512, 1);
    char *report_buf = calloc(32768, 1);
    char *line_buf   = calloc(2048, 1);
    if (!gov_path || !scope_path || !skill_dir || !chain_path || !report_buf || !line_buf) {
        free(gov_path); free(scope_path); free(skill_dir);
        free(chain_path); free(report_buf); free(line_buf);
        return 1;
    }

    bootstrap_runtime_assets(gov_path, scope_path, skill_dir, chain_path);
    (void)fmx_audit_chain_init(chain_path);
    (void)fmx_audit_append(NULL, "{\"event\":\"felmonex_boot\",\"version\":\"2.0.0\"}");

    fmx_license_info_t lic;
    (void)fmx_license_verify(&lic);

    fmx_shm_handle_t shm;
    if (fmx_shm_init(&shm, true) != 0) {
        fprintf(stderr, "[FATAL] No se pudo inicializar Memoria Compartida Cognitiva.\n");
        return 1;
    }

    fmx_policy_t *pol = fmx_policy_load(gov_path, scope_path);
    fmx_tool_registry_t tools;
    (void)fmx_tools_init(&tools);

    fmx_skill_registry_t skills;
    (void)fmx_skills_load_dir(&skills, skill_dir);

    const char *llm_ep = getenv("FELMONEX_LLM_URL");
    fmx_agent_cfg_t acfg = {
        .llm_endpoint = llm_ep,
        .registry     = &skills,
        .policy       = pol,
        .shm          = &shm,
        .exec_cb      = fmx_tools_agent_bridge,
        .exec_ud      = &tools,
        .max_steps    = 4
    };

    if (argc >= 2 && strcmp(*(argv + 1), "--webui") == 0) {
        int port = (argc >= 3) ? atoi(*(argv + 2)) : 8090;
        exit_code = (fmx_webui_serve("127.0.0.1", port, &acfg, &tools) == 0) ? 0 : 1;
        goto cleanup;
    }

    if (argc >= 3 && strcmp(*(argv + 1), "--swarm") == 0) {
        exit_code = (fmx_swarm_execute(&acfg, *(argv + 2), report_buf, 32768) == 0) ? 0 : 1;
        printf("%s\n", report_buf);
        (void)fmx_audit_append(NULL, "{\"event\":\"cli_swarm_exec\"}");
        goto cleanup;
    }

    if (argc >= 3 && strcmp(*(argv + 1), "--tool") == 0) {
        const char *tname = *(argv + 2);
        const char *targs = (argc >= 4) ? *(argv + 3) : "";
        exit_code = (fmx_tools_run(&tools, &shm, "*", tname, targs, report_buf, 32768, pol) == 0) ? 0 : 1;
        printf("%s\n", report_buf);
        (void)fmx_audit_append(NULL, "{\"event\":\"cli_tool_exec\"}");
        goto cleanup;
    }

    if (argc >= 2 && strcmp(*(argv + 1), "--help") != 0) {
        exit_code = (fmx_agent_run(&acfg, *(argv + 1), report_buf, 32768) == 0) ? 0 : 1;
        printf("%s\n", report_buf);
        (void)fmx_audit_append(NULL, "{\"event\":\"cli_mission_exec\"}");
        goto cleanup;
    }

    print_banner(&lic);
    print_help();

    while (1) {
        printf("felmonex> ");
        fflush(stdout);
        if (!fgets(line_buf, 2048, stdin)) break;
        *(line_buf + strcspn(line_buf, "\r\n")) = '\0';
        if (*line_buf == '\0') continue;

        if (strcmp(line_buf, "/exit") == 0 || strcmp(line_buf, "exit") == 0 || strcmp(line_buf, "quit") == 0) {
            break;
        } else if (strcmp(line_buf, "/help") == 0) {
            print_help();
        } else if (strcmp(line_buf, "/status") == 0) {
            (void)fmx_tool_voi_plan(&shm, "", report_buf, 32768);
            printf("\n%s\n", report_buf);
        } else if (strcmp(line_buf, "/skills") == 0) {
            printf("\n=== SKILLS ESPECIALISTAS CON APRENDIZAJE HEBBIANO (%zu) ===\n", skills.count);
            for (size_t i = 0; i < skills.count; i++) {
                const fmx_skill_t *s = skills.items + i;
                printf("  - %-18s | Episodios: %u | Exitos: %u | EMA Reward: %.3f | Tools: %s\n",
                       s->name, s->episodes, s->successes, (double)s->ema_reward, s->allowed_tools);
            }
            printf("\n");
        } else if (strcmp(line_buf, "/tools") == 0) {
            printf("\n=== HERRAMIENTAS NATIVAS CERTIFICADAS (%zu) ===\n", tools.count);
            for (size_t i = 0; i < tools.count; i++) {
                const fmx_tool_t *t = tools.items + i;
                printf("  %2zu. %-16s -> %s\n", i + 1U, t->name, t->description);
            }
            printf("\n");
        } else if (strcmp(line_buf, "/audit") == 0) {
            uint64_t recs = 0;
            int vrc = fmx_audit_verify_chain(chain_path, &recs);
            printf("\n[AUDIT_CHAIN] Verificacion SHA-256: %s (%llu registros validados)\n\n",
                   vrc == 0 ? "INTEGRA (SIN ALTERACIONES)" : "ALERTA: CADENA CORRUPTA",
                   (unsigned long long)recs);
        } else if (strncmp(line_buf, "/swarm ", 7) == 0) {
            const char *tgt = line_buf + 7;
            while (*tgt == ' ') tgt++;
            if (*tgt) {
                (void)fmx_swarm_execute(&acfg, tgt, report_buf, 32768);
                printf("\n%s\n\n", report_buf);
                (void)fmx_audit_append(NULL, "{\"event\":\"repl_swarm_exec\"}");
            }
        } else if (strncmp(line_buf, "/approve ", 9) == 0) {
            char *tname = calloc(64, 1);
            char *ttgt  = calloc(256, 1);
            if (tname && ttgt && sscanf(line_buf + 9, "%63s %255s", tname, ttgt) >= 1) {
                fmx_action_t act = { .tool_name = tname, .target = ttgt };
                (void)fmx_policy_approve(pol, &act, "console_operator", 300);
                printf("[GOBERNANZA] Aprobacion concedida por 300s para %s -> %s\n\n", tname, *ttgt ? ttgt : "*");
            }
            free(tname); free(ttgt);
        } else if (strncmp(line_buf, "/tool ", 6) == 0) {
            char *tname = calloc(64, 1);
            if (tname) {
                const char *p = line_buf + 6;
                while (*p == ' ') p++;
                size_t l = strcspn(p, " \t");
                if (l > 0 && l < 64) {
                    memcpy(tname, p, l);
                    const char *targs = p + l;
                    while (*targs == ' ') targs++;
                    (void)fmx_tools_run(&tools, &shm, "*", tname, targs, report_buf, 32768, pol);
                    printf("\n%s\n\n", report_buf);
                }
                free(tname);
            }
        } else {
            (void)fmx_agent_run(&acfg, line_buf, report_buf, 32768);
            printf("\n%s\n\n", report_buf);
            (void)fmx_audit_append(NULL, "{\"event\":\"repl_mission_exec\"}");
        }
    }

cleanup:
    (void)fmx_audit_append(NULL, "{\"event\":\"felmonex_shutdown\"}");
    fmx_audit_chain_close();
    fmx_skills_free(&skills);
    fmx_tools_free(&tools);
    fmx_policy_free(pol);
    fmx_shm_destroy(&shm);
    fmx_license_free(&lic);
    free(gov_path); free(scope_path); free(skill_dir);
    free(chain_path); free(report_buf); free(line_buf);
    return exit_code;
}
