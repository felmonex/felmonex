#include "felmonex/ai.h"
#include "felmonex/core.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_HIST_BYTES 32768U
#define MAX_TOOL_BYTES 16384U

__attribute__((format(printf, 4, 5)))
static void append_bounded(char *buf, size_t cap, size_t *used, const char *fmt, ...) {
    if (!buf || !used || !fmt || *used + 1 >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t adv = (size_t)n;
        *used = (*used + adv < cap) ? (*used + adv) : (cap - 1);
    }
}

static void extract_target_from_goal(const char *goal, char *out_tgt, size_t max_len) {
    if (!out_tgt || max_len == 0) return;
    *out_tgt = '\0';
    if (!goal || !*goal) return;

    char *copy = strdup(goal);
    if (!copy) return;
    char *save = NULL;
    char *tok = strtok_r(copy, " \t\r\n,;\"'()<>", &save);
    while (tok) {
        const char *p = tok;
        if (strncmp(p, "https://", 8) == 0) p += 8;
        else if (strncmp(p, "http://", 7) == 0) p += 7;
        size_t clen = strcspn(p, "/:");
        if (clen > 0 && clen < max_len) {
            char *cand = calloc(clen + 1, 1);
            if (cand) {
                memcpy(cand, p, clen);
                if ((strchr(cand, '.') != NULL || strcasecmp(cand, "localhost") == 0) &&
                    fmx_is_safe_host(cand)) {
                    snprintf(out_tgt, max_len, "%s", cand);
                    free(cand);
                    break;
                }
                free(cand);
            }
        }
        tok = strtok_r(NULL, " \t\r\n,;\"'()<>", &save);
    }
    free(copy);
}

static bool is_pure_chat(const char *goal) {
    if (!goal || !*goal) return true;
    char *host_chk = calloc(256, 1);
    if (host_chk) {
        extract_target_from_goal(goal, host_chk, 256);
        bool has_host = (*host_chk != '\0');
        free(host_chk);
        if (has_host) return false;
    }
    const char *kw[] = {
        "audit", "escan", "scan", "red", "lan", "puerto", "port", "vuls",
        "cve", "pdf", "reporte", "informe", "hash", "waf", "tls", "ssl",
        "ssh", "smb", "dns", "osint", "shodan", "scope", "sniff", "trafico",
        "auth", "credencial", "fuzzer", "fuzz", "correo", "spf", "dmarc",
        "sarif", "voi", "equipo", "sync", "host", "sistema", "kernel"
    };
    for (size_t i = 0; i < sizeof(kw) / sizeof(*kw); i++) {
        if (strcasestr(goal, *(kw + i)) != NULL) return false;
    }
    return true;
}

static float compute_observation_reward(const char *obs, int exec_rc) {
    if (exec_rc != 0 || !obs || !*obs) return -0.45f;
    if (strcasestr(obs, "[BLOCKED") || strcasestr(obs, "Error:")) return -0.35f;
    float r = 0.25f;
    if (strcasestr(obs, "CRITICAL") || strcasestr(obs, "CRITICO") || strcasestr(obs, "CVE-")) r += 0.55f;
    else if (strcasestr(obs, "HIGH") || strcasestr(obs, "ALTO") || strcasestr(obs, "OPEN") || strcasestr(obs, "ABIERTO")) r += 0.35f;
    if (strlen(obs) > 120U) r += 0.15f;
    return (r > 1.0f) ? 1.0f : r;
}
#include <ifaddrs.h>
#include <arpa/inet.h>

static void detect_local_cidr(char *out_cidr, size_t cap) {
    if (!out_cidr || cap < 20) return;
    snprintf(out_cidr, cap, "192.168.1.0/24");
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, "lo") == 0) continue;
        const struct sockaddr_in *sa = (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
        uint32_t ip = ntohl(sa->sin_addr.s_addr);
        unsigned int a = (ip >> 24) & 0xFFU;
        unsigned int b = (ip >> 16) & 0xFFU;
        unsigned int c = (ip >> 8) & 0xFFU;
        if (a == 192 && b == 168) {
            snprintf(out_cidr, cap, "%u.%u.%u.0/24", a, b, c);
            break;
        }
        if (a == 10 || (a == 172 && b >= 16 && b <= 31)) {
            snprintf(out_cidr, cap, "%u.%u.%u.0/24", a, b, c);
        }
    }
    freeifaddrs(ifap);
}

static int is_web_osint_intent(const char *goal, const char *target) {
    if (!goal || !target || !*target) return 0;
    if (strcmp(target, "127.0.0.1") == 0 || strcmp(target, "localhost") == 0) return 0;
    const char *keys[] = {"osint", "web", "sitio", "pagina", "dominio", "vulnerabilidad", "vuln", "audita", "investiga", "http", "https", "subdominio", "shodan"};
    char buf[512];
    size_t i = 0;
    while (*(goal + i) && i < sizeof(buf) - 1) {
        char c = *(goal + i);
        *(buf + i) = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        i++;
    }
    *(buf + i) = '\0';
    for (size_t k = 0; k < sizeof(keys) / sizeof(*(keys + 0)); k++) {
        if (strstr(buf, *(keys + k)) != NULL) return 1;
    }
    return 0;
}

static int is_lan_discovery_intent(const char *goal) {
    if (!goal) return 0;
    const char *keys[] = {"red", "dispositivo", "conectado", "lan", "equipo", "wifi", "vecino", "host", "subred"};
    char buf[512];
    size_t i = 0;
    while (*(goal + i) && i < sizeof(buf) - 1) {
        char c = *(goal + i);
        *(buf + i) = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        i++;
    }
    *(buf + i) = '\0';
    for (size_t k = 0; k < sizeof(keys) / sizeof(*(keys + 0)); k++) {
        if (strstr(buf, *(keys + k)) != NULL) return 1;
    }
    return 0;
}

static size_t extract_discovered_ips(const char *text, char ips[][32], size_t max_ips) {
    if (!text || !ips || max_ips == 0) return 0;
    size_t count = 0;
    const char *p = text;
    while (*p && count < max_ips) {
        if (*p >= '0' && *p <= '9') {
            unsigned int a = 0, b = 0, c = 0, d = 0;
            int consumed = 0;
            if (sscanf(p, "%u.%u.%u.%u%n", &a, &b, &c, &d, &consumed) == 4 &&
                a <= 255 && b <= 255 && c <= 255 && d <= 255 && consumed >= 7) {
                char cand[32];
                snprintf(cand, sizeof(cand), "%u.%u.%u.%u", a, b, c, d);
                if (strcmp(cand, "127.0.0.1") != 0 && strcmp(cand, "0.0.0.0") != 0 && d != 0 && d != 255) {
                    int dup = 0;
                    for (size_t j = 0; j < count; j++) {
                        if (strcmp(*(ips + j), cand) == 0) { dup = 1; break; }
                    }
                    if (!dup) {
                        snprintf(*(ips + count), 32, "%s", cand);
                        count++;
                    }
                }
                p += consumed;
                continue;
            }
        }
        p++;
    }
    return count;
}

int fmx_agent_run(const fmx_agent_cfg_t *cfg, const char *goal,
                  char *final_report, size_t report_len) {
    if (!cfg || !goal || !final_report || report_len == 0) return -1;
    *final_report = '\0';

    const fmx_skill_t *skill = cfg->active_skill;
    if (!skill && cfg->registry) {
        skill = fmx_skills_match_best(cfg->registry, goal);
    }

    if (is_pure_chat(goal)) {
        if (cfg->llm_endpoint && *(cfg->llm_endpoint)) {
            fmx_llm_response_t chat_r;
            if (fmx_llm_query(cfg->llm_endpoint,
                              "Eres felmonex, asistente experto en ciberseguridad. Responde claro en espanol sin JSON.",
                              goal, &chat_r) == 0 && chat_r.content && *(chat_r.content)) {
                snprintf(final_report, report_len, "%s", chat_r.content);
                fmx_llm_response_free(&chat_r);
                return 0;
            }
            fmx_llm_response_free(&chat_r);
        }
        snprintf(final_report, report_len,
                 "felmonex listo. Indica un objetivo autorizado (IP, dominio o CIDR) y la operacion de auditoria.");
        return 0;
    }

    fmx_neural_brain_t *brain = fmx_neural_create();
    char *history  = calloc(1, MAX_HIST_BYTES);
    char *tool_out = calloc(1, MAX_TOOL_BYTES);
    char *target   = calloc(256, 1);
    char *last_sig = calloc(600, 1);
    if (!brain || !history || !tool_out || !target || !last_sig) {
        fmx_neural_destroy(brain);
        free(history); free(tool_out); free(target); free(last_sig);
        return -1;
    }

    extract_target_from_goal(goal, target, 256);
    if (*target && cfg->shm) (void)fmx_shm_set_target(cfg->shm, target);

    size_t hist_used = 0;
    append_bounded(history, MAX_HIST_BYTES, &hist_used, "Mision: %s\nObjetivo detectado: %s\n",
                   goal, *target ? target : "local");

    int max_steps = (cfg->max_steps > 0 && cfg->max_steps <= 12) ? cfg->max_steps : (((!*target && is_lan_discovery_intent(goal)) || is_web_osint_intent(goal, target)) ? 10 : 4);
    float total_reward = 0.0f;
    int executed_steps = 0;
    bool llm_online = (cfg->llm_endpoint && *(cfg->llm_endpoint));

    for (int step = 0; step < max_steps; step++) {
        fmx_neural_decision_t ndec;
        memset(&ndec, 0, sizeof(ndec));
        (void)fmx_neural_infer_next(brain, goal, tool_out, skill, cfg->shm, &ndec);

        char *chosen_tool = NULL;
        char *chosen_args = NULL;

        if (llm_online) {
            char *sys_ctx = calloc(4096, 1);
            if (sys_ctx) {
                snprintf(sys_ctx, 4096,
                         "%s\n[Sugerencia Neuronal GRU]: tool=%s (%s). "
                         "Responde con JSON {\"tool\":\"nombre\",\"args\":\"param\"} o texto final.",
                         skill && skill->system_prompt ? skill->system_prompt : "Agente autonomo felmonex.",
                         ndec.tool_name ? ndec.tool_name : "nextscan_fast",
                         ndec.rationale ? ndec.rationale : "");
                fmx_llm_response_t lresp;
                if (fmx_llm_query(cfg->llm_endpoint, sys_ctx, history, &lresp) == 0) {
                    if (!lresp.is_tool_call && lresp.content && *(lresp.content)) {
                        snprintf(final_report, report_len, "%s", lresp.content);
                        fmx_llm_response_free(&lresp);
                        fmx_neural_decision_free(&ndec);
                        free(sys_ctx);
                        goto finish;
                    }
                    if (lresp.is_tool_call && lresp.tool_name) {
                        chosen_tool = strdup(lresp.tool_name);
                        chosen_args = strdup(lresp.tool_args ? lresp.tool_args : target);
                    }
                } else {
                    llm_online = false;
                }
                fmx_llm_response_free(&lresp);
                free(sys_ctx);
            }
        }

        if (!chosen_tool) {
            if (!*target && is_lan_discovery_intent(goal)) {
                char cidr[32];
                detect_local_cidr(cidr, sizeof(cidr));
                if (step == 0) {
                    chosen_tool = strdup("net_discover");
                    chosen_args = strdup(cidr);
                } else if (step == 1) {
                    chosen_tool = strdup("net_discover");
                    chosen_args = strdup("local");
                } else {
                    char lan_ips[16][32];
                    size_t n_ips = extract_discovered_ips(history, lan_ips, 16);
                    size_t idx = (size_t)(step - 2);
                    if (idx < n_ips) {
                        chosen_tool = strdup("nextscan");
                        chosen_args = strdup(*(lan_ips + idx));
                    } else {
                        fmx_neural_decision_free(&ndec);
                        break;
                    }
                }
            } else if (*target != '\0' || is_web_osint_intent(goal, target)) {
                const char *pipeline[] = {
                    "nextscan_fast", "osint_audit", "dns_enum", "tls_audit",
                    "web_audit", "waf_probe", "shodan_recon", "my_vuls"
                };
                size_t pipe_len = sizeof(pipeline) / sizeof(*(pipeline + 0));
                if ((size_t)step < pipe_len) {
                    const char *t_sel = *(pipeline + step);
                    chosen_tool = strdup(t_sel);
                    chosen_args = strdup(strcmp(t_sel, "my_vuls") == 0 ? "" : target);
                } else {
                    fmx_neural_decision_free(&ndec);
                    break;
                }
            } else {
                if (!ndec.tool_name || ndec.confidence < 0.16f) {
                    fmx_neural_decision_free(&ndec);
                    break;
                }
                chosen_tool = strdup(ndec.tool_name);
                chosen_args = strdup(*target ? target : "127.0.0.1");
            }
        }

        char *sig = calloc(600, 1);
        if (sig) {
            snprintf(sig, 600, "%s:%s", chosen_tool, chosen_args ? chosen_args : "");
            if (strcmp(sig, last_sig) == 0) {
                free(sig); free(chosen_tool); free(chosen_args);
                fmx_neural_decision_free(&ndec);
                break;
            }
            snprintf(last_sig, 600, "%s", sig);
            free(sig);
        }

        if (skill && fmx_skill_allows_tool(skill, chosen_tool)) { fmx_neural_reinforce(brain, ndec.tool_index, 0.05f);
        }

        if (cfg->policy && !(!*target && is_lan_discovery_intent(goal))) {
            fmx_action_t act = {
                .tool_name = chosen_tool,
                .target = chosen_args,
                .agent_id = (skill && skill->name) ? skill->name : "fmx_agent",
                .declared_risk = (!*target && is_lan_discovery_intent(goal)) ? FMX_RISK_LOW : (skill ? skill->default_risk : FMX_RISK_MEDIUM),
                .estimated_requests = 1U
            };
            fmx_policy_result_t pres = fmx_policy_evaluate(cfg->policy, &act);
            if (pres.decision != FMX_POLICY_ALLOW) {
                append_bounded(history, MAX_HIST_BYTES, &hist_used, "[Gobernanza]: Bloqueado (%s).\n", pres.reason);
                fmx_policy_result_free(&pres);
                fmx_neural_reinforce(brain, ndec.tool_index, -0.5f);
                free(chosen_tool); free(chosen_args);
                fmx_neural_decision_free(&ndec);
                continue;
            }
            fmx_policy_result_free(&pres);
        }

        memset(tool_out, 0, MAX_TOOL_BYTES);
        int exec_rc = -1;
        if (cfg->exec_cb) {
            exec_rc = cfg->exec_cb(cfg->shm, chosen_tool, chosen_args ? chosen_args : "",
                                   tool_out, MAX_TOOL_BYTES, cfg->exec_ud);
        } else {
            snprintf(tool_out, MAX_TOOL_BYTES, "[SIM] %s ejecutado sobre %s", chosen_tool, chosen_args ? chosen_args : "");
            exec_rc = 0;
        }

        float step_reward = compute_observation_reward(tool_out, exec_rc);
        total_reward += step_reward;
        executed_steps++;

        int t_idx = fmx_neural_index_by_tool(chosen_tool);
        if (t_idx >= 0) fmx_neural_reinforce(brain, t_idx, step_reward);

        append_bounded(history, MAX_HIST_BYTES, &hist_used, "\n[Paso %s]:\n%s\n", chosen_tool, tool_out);
        if (cfg->shm && *tool_out && strcmp(chosen_tool, "export_pdf") != 0 && strcmp(chosen_tool, "my_vuls") != 0) {
            fmx_risk_t step_sev = (strstr(tool_out, "[CRITICO]") || strstr(tool_out, "[CRITICAL]")) ? FMX_RISK_CRITICAL :
                                  ((strstr(tool_out, "[ALTO]") || strstr(tool_out, "[HIGH]")) ? FMX_RISK_HIGH :
                                  ((strstr(tool_out, "[MEDIO]") || strstr(tool_out, "[MEDIUM]")) ? FMX_RISK_MEDIUM : FMX_RISK_LOW));
            (void)fmx_shm_add_report_sev(cfg->shm, (skill && skill->name) ? skill->name : "fmx_agent", chosen_tool, chosen_args ? chosen_args : "target", tool_out, step_sev);
        }
        free(chosen_tool);
        free(chosen_args);
        fmx_neural_decision_free(&ndec);

        if (!llm_online && !(!*target && is_lan_discovery_intent(goal)) && !is_web_osint_intent(goal, target) && step_reward >= 0.75f && executed_steps >= 2) break;
    }

    if (cfg->exec_cb && (strstr(goal, "pdf") || strstr(goal, "PDF") || strstr(goal, "escritorio") || strstr(goal, "Escritorio"))) {
        const char *fmx_h = getenv("HOME");
        if (!fmx_h || !*fmx_h) fmx_h = "/tmp";
        char fmx_pdf[600];
        snprintf(fmx_pdf, sizeof(fmx_pdf), "%s/Escritorio/felmonex_report.pdf", fmx_h);
        FILE *fmx_fp = fopen(fmx_pdf, "ab");
        if (fmx_fp) { fclose(fmx_fp); } else { snprintf(fmx_pdf, sizeof(fmx_pdf), "%s/felmonex_report.pdf", fmx_h); }
        memset(tool_out, 0, MAX_TOOL_BYTES);
        (void)cfg->exec_cb(cfg->shm, "export_pdf", fmx_pdf, tool_out, MAX_TOOL_BYTES, cfg->exec_ud);
        append_bounded(history, MAX_HIST_BYTES, &hist_used, "\n[Reporte PDF]: %s\n", *tool_out ? tool_out : fmx_pdf);
    }
    if (*final_report == '\0') {
        fmx_cognitive_state_t cog;
        memset(&cog, 0, sizeof(cog));
        bool has_cog = (cfg->shm && fmx_shm_get_cognitive_state(cfg->shm, &cog) == 0);
        snprintf(final_report, report_len,
                 "=== SINTESIS AUTONOMA FELMONEX ===\n"
                 "Skill Especialista: %s | Pasos Ejecutados: %d | Recompensa Neuronal: %.2f\n"
                 "Vector Dominante: %s | Nivel de Amenaza: %.1f%%\n"
                 "Recomendacion Tactica: %s\n\n%s",
                 (skill && skill->name) ? skill->name : "autonomous_core",
                 executed_steps, (double)total_reward,
                 (has_cog && cog.vector_label) ? cog.vector_label : "EVALUATED",
                 has_cog ? (double)cog.threat_score : 0.0,
                 (has_cog && cog.recommended_action) ? cog.recommended_action : "Revisar hallazgos",
                 *history ? history : tool_out);
        if (has_cog) fmx_cognitive_state_free(&cog);
    }

finish:
    if (cfg->registry && skill && skill->name) {
        float avg_r = (executed_steps > 0) ? (total_reward / (float)executed_steps) : 0.1f;
        fmx_skills_record_outcome(cfg->registry, skill->name, goal, avg_r);
        (void)fmx_skills_save_state(cfg->registry);
    }

    fmx_neural_destroy(brain);
    free(history); free(tool_out); free(target); free(last_sig);
    return 0;
}
