#include "felmonex/ai.h"
#include "felmonex/core.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SWARM_WORKERS 4U

typedef struct {
    fmx_agent_cfg_t cfg;
    char           *mission;
    char           *output;
    size_t          out_cap;
    int             rc;
} swarm_worker_ctx_t;

static void *swarm_worker_thread(void *arg) {
    swarm_worker_ctx_t *w = (swarm_worker_ctx_t *)arg;
    if (!w || !w->mission || !w->output) return NULL;
    w->rc = fmx_agent_run(&w->cfg, w->mission, w->output, w->out_cap);
    return NULL;
}

int fmx_swarm_execute(const fmx_agent_cfg_t *base_cfg, const char *target,
                      char *final_report, size_t report_len) {
    if (!base_cfg || !target || !*target || !final_report || report_len == 0) return -1;
    *final_report = '\0';

    static const char *roles[] = {
        "agent_nextscan",
        "agent_web_sec",
        "agent_osint",
        "agent_crypto_post"
    };
    static const char *prefixes[] = {
        "Escaneo rapido de puertos TCP y servicios",
        "Auditoria web, cabeceras HTTP y WAF",
        "Inteligencia pasiva OSINT y enumeracion DNS",
        "Auditoria criptografica TLS y endurecimiento"
    };

    if (base_cfg->shm) (void)fmx_shm_set_target(base_cfg->shm, target);

    swarm_worker_ctx_t *workers = calloc(SWARM_WORKERS, sizeof(swarm_worker_ctx_t));
    pthread_t          *tids    = calloc(SWARM_WORKERS, sizeof(pthread_t));
    if (!workers || !tids) {
        free(workers);
        free(tids);
        return -1;
    }

    uint64_t t0 = fmx_now_ms();
    size_t spawned = 0;

    for (size_t i = 0; i < SWARM_WORKERS; i++) {
        swarm_worker_ctx_t *w = workers + i;
        w->cfg = *base_cfg;
        w->cfg.max_steps = 2;
        if (base_cfg->registry) {
            w->cfg.active_skill = fmx_skills_get(base_cfg->registry, *(roles + i));
        }
        w->mission = calloc(512, 1);
        w->output  = calloc(8192, 1);
        w->out_cap = 8192;
        if (!w->mission || !w->output) continue;

        snprintf(w->mission, 512, "%s en %s", *(prefixes + i), target);
        if (pthread_create(tids + spawned, NULL, swarm_worker_thread, w) == 0) {
            spawned++;
        }
    }

    for (size_t i = 0; i < spawned; i++) {
        (void)pthread_join(*(tids + i), NULL);
    }
    uint64_t elapsed = fmx_now_ms() - t0;

    fmx_shm_stats_t st;
    fmx_cognitive_state_t cog;
    memset(&st, 0, sizeof(st));
    memset(&cog, 0, sizeof(cog));
    bool has_st  = (base_cfg->shm && fmx_shm_get_stats(base_cfg->shm, &st) == 0);
    bool has_cog = (base_cfg->shm && fmx_shm_get_cognitive_state(base_cfg->shm, &cog) == 0);

    size_t pos = (size_t)snprintf(
        final_report, report_len,
        "========================================================================\n"
        "  SINTESIS DE ENJAMBRE COGNITIVO PARALELO (4 AGENTES EN %llu ms)\n"
        "========================================================================\n"
        "Objetivo:         %s\n"
        "Eventos SHM:      %llu | Hallazgos Unicos: %zu (Criticos=%zu, Altos=%zu)\n"
        "Estado Neuronal:  %u/24 neuronas activas | Amenaza: %.1f%% | Vector: %s\n"
        "Accion Sugerida:  %s\n\n",
        (unsigned long long)elapsed, target,
        has_st ? (unsigned long long)st.total_events : 0ULL,
        has_st ? st.unique_findings : 0U,
        has_st ? st.critical_count : 0U,
        has_st ? st.high_count : 0U,
        has_cog ? cog.active_neurons : 0U,
        has_cog ? (double)cog.threat_score : 0.0,
        (has_cog && cog.vector_label) ? cog.vector_label : "EVALUATED",
        (has_cog && cog.recommended_action) ? cog.recommended_action : "Revisar hallazgos");

    for (size_t i = 0; i < SWARM_WORKERS; i++) {
        swarm_worker_ctx_t *w = workers + i;
        if (w->output && *(w->output) && pos + 256 < report_len) {
            pos += (size_t)snprintf(final_report + pos, report_len - pos,
                                    "--- [WORKER %zu: %s] ---\n%s\n\n",
                                    i + 1U, *(roles + i), w->output);
        }
        free(w->mission);
        free(w->output);
    }

    if (has_cog) fmx_cognitive_state_free(&cog);
    free(workers);
    free(tids);
    return 0;
}
