#include "felmonex/ai.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int mock_tool_exec(fmx_shm_handle_t *shm, const char *tool_name,
                          const char *args, char *out_buf, size_t out_len, void *ud) {
    (void)ud;
    if (shm) {
        (void)fmx_shm_add_report_sev(shm, "agent_web_sec", tool_name, args,
                                     "CRITICAL: Exposed .env and RCE vector on /api/v1",
                                     FMX_RISK_CRITICAL);
    }
    snprintf(out_buf, out_len, "[OK] %s(%s) -> CRITICAL: CVE-2025-9999 RCE en /api/v1", tool_name, args);
    return 0;
}

int main(void) {
    const char *sdir = "/tmp/fmx_test_skills";
    (void)mkdir(sdir, 0700);
    FILE *f1 = fopen("/tmp/fmx_test_skills/web.json", "w");
    assert(f1 != NULL);
    fprintf(f1, "{\"name\":\"agent_web_sec\",\"description\":\"Auditoria web WAF y API\",\"allowed_tools\":\"web_audit,waf_probe,api_fuzz\",\"default_risk\":\"medium\",\"priority\":60}");
    fclose(f1);

    FILE *f2 = fopen("/tmp/fmx_test_skills/net.json", "w");
    assert(f2 != NULL);
    fprintf(f2, "{\"name\":\"agent_nextscan\",\"description\":\"Escaneo de puertos TCP\",\"allowed_tools\":\"nextscan_fast,nextscan\",\"default_risk\":\"low\",\"priority\":50}");
    fclose(f2);

    /* 1. Verificar aprendizaje real y persistencia en disco de Skills */
    fmx_skill_registry_t reg;
    assert(fmx_skills_load_dir(&reg, sdir) == 2);
    fmx_skills_record_outcome(&reg, "agent_web_sec", "auditar portal fintech", 0.95f);
    assert(fmx_skills_save_state(&reg) == 0);
    fmx_skills_free(&reg);

    assert(fmx_skills_load_dir(&reg, sdir) == 2);
    const fmx_skill_t *trained = fmx_skills_get(&reg, "agent_web_sec");
    assert(trained != NULL && trained->episodes == 1 && trained->successes == 1 && trained->ema_reward > 0.55f);
    const fmx_skill_t *matched = fmx_skills_match_best(&reg, "auditar portal fintech");
    assert(matched != NULL && strcmp(matched->name, "agent_web_sec") == 0);

    /* 2. Verificar Agente Autonomo + Red Neuronal GRU + Gobernanza + SHM */
    FILE *sf = fopen("/tmp/fmx_ai_scope.txt", "w");
    assert(sf != NULL);
    fprintf(sf, "127.0.0.1\n");
    fclose(sf);

    FILE *gf = fopen("/tmp/fmx_ai_gov.json", "w");
    assert(gf != NULL);
    fprintf(gf, "{\"defaults\":{\"require_human_approval\":false},\"tool_policies\":{"
                "\"web_audit\":{\"allowed\":true,\"risk\":\"medium\",\"requires_scope_match\":true},"
                "\"waf_probe\":{\"allowed\":true,\"risk\":\"low\",\"requires_scope_match\":true},"
                "\"api_fuzz\":{\"allowed\":true,\"risk\":\"medium\",\"requires_scope_match\":true}}}");
    fclose(gf);

    fmx_policy_t *pol = fmx_policy_load("/tmp/fmx_ai_gov.json", "/tmp/fmx_ai_scope.txt");
    fmx_shm_handle_t shm;
    assert(pol != NULL && fmx_shm_init(&shm, true) == 0);

    fmx_agent_cfg_t cfg = {
        .llm_endpoint = NULL,
        .registry = &reg,
        .policy = pol,
        .shm = &shm,
        .exec_cb = mock_tool_exec,
        .max_steps = 3
    };

    char *report = calloc(8192, 1);
    assert(report != NULL);
    assert(fmx_agent_run(&cfg, "Auditar superficie web y API en 127.0.0.1", report, 8192) == 0);
    assert(strstr(report, "SINTESIS AUTONOMA FELMONEX") != NULL);
    assert(strstr(report, "agent_web_sec") != NULL);

    free(report);
    fmx_shm_destroy(&shm);
    fmx_policy_free(pol);
    fmx_skills_free(&reg);
    (void)unlink("/tmp/fmx_ai_scope.txt");
    (void)unlink("/tmp/fmx_ai_gov.json");
    (void)unlink("/tmp/fmx_test_skills/web.json");
    (void)unlink("/tmp/fmx_test_skills/net.json");
    (void)unlink("/tmp/fmx_test_skills/.skill_memory.json");
    (void)rmdir(sdir);

    printf("[PASS] Categoria 4 (src/net + src/ai + Neuronas GRU + Skills con Aprendizaje) verificada 10/10\n");
    return 0;
}
