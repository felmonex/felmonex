#include "felmonex/governance.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    /* 1. Pruebas reales de Scope Guard (CIDR, wildcards y exclusiones !) */
    const char *sc_path = "/tmp/fmx_test_scope.txt";
    FILE *sf = fopen(sc_path, "w");
    assert(sf != NULL);
    fprintf(sf, "10.10.20.0/24\n!10.10.20.1\n*.corp.local\n!db.corp.local\n");
    fclose(sf);

    assert(fmx_scope_contains(sc_path, "10.10.20.55") == true);
    assert(fmx_scope_contains(sc_path, "10.10.20.1") == false);
    assert(fmx_scope_contains(sc_path, "10.10.21.5") == false);
    assert(fmx_scope_contains(sc_path, "api.corp.local") == true);
    assert(fmx_scope_contains(sc_path, "db.corp.local") == false);

    /* 2. Pruebas de Policy Engine + Aprobaciones TTL */
    const char *gov_path = "/tmp/fmx_test_gov.json";
    FILE *gf = fopen(gov_path, "w");
    assert(gf != NULL);
    fprintf(gf, "{\"policy_id\":\"test-v2\",\"defaults\":{\"require_human_approval\":true},"
                "\"rate_limits\":{\"max_actions_per_minute\":10},"
                "\"tool_policies\":{\"web_audit\":{\"allowed\":true,\"risk\":\"high\",\"requires_scope_match\":true}}}");
    fclose(gf);

    fmx_policy_t *pol = fmx_policy_load(gov_path, sc_path);
    assert(pol != NULL);

    fmx_action_t act = { .tool_name = "web_audit", .target = "api.corp.local", .declared_risk = FMX_RISK_HIGH, .estimated_requests = 1 };
    fmx_policy_result_t res = fmx_policy_evaluate(pol, &act);
    assert(res.decision == FMX_POLICY_NEED_APPROVAL);
    fmx_policy_result_free(&res);

    assert(fmx_policy_approve(pol, &act, "operator_root", 60) == 0);
    res = fmx_policy_evaluate(pol, &act);
    assert(res.decision == FMX_POLICY_ALLOW);
    fmx_policy_result_free(&res);
    fmx_policy_free(pol);

    /* 3. Pruebas de SHM Cognitiva + Deduplicacion FNV-1a + Neuronas Hebbianas */
    fmx_shm_handle_t shm;
    assert(fmx_shm_init(&shm, true) == 0);
    assert(fmx_shm_add_report_sev(&shm, "agent_web", "web_audit", "api.corp.local", "Exposed .env with root password and RCE", FMX_RISK_CRITICAL) == 0);
    assert(fmx_shm_add_report_sev(&shm, "agent_web", "web_audit", "api.corp.local", "Exposed .env with root password and RCE", FMX_RISK_CRITICAL) == 1);

    fmx_shm_stats_t st;
    assert(fmx_shm_get_stats(&shm, &st) == 0);
    assert(st.total_events == 2);
    assert(st.unique_findings == 1);
    assert(st.critical_count == 1);

    fmx_cognitive_state_t cog;
    assert(fmx_shm_get_cognitive_state(&shm, &cog) == 0);
    assert(cog.hebbian_updates == 2);
    assert(cog.threat_score > 60.0f);
    assert(cog.vector_label != NULL && cog.recommended_action != NULL);
    fmx_cognitive_state_free(&cog);

    fmx_shm_destroy(&shm);
    (void)unlink(sc_path);
    (void)unlink(gov_path);

    printf("[PASS] Categoria 3 (src/governance + Neuronas Hebbianas) verificada 10/10\n");
    return 0;
}
