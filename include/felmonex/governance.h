#ifndef FELMONEX_GOVERNANCE_H
#define FELMONEX_GOVERNANCE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define FMX_MAX_FINDINGS 512

typedef enum {
    FMX_RISK_LOW = 0,
    FMX_RISK_MEDIUM,
    FMX_RISK_HIGH,
    FMX_RISK_CRITICAL,
    FMX_RISK_UNKNOWN
} fmx_risk_t;

typedef struct {
    char      *worker_agent;
    char      *tool;
    char      *target;
    char      *detail;
    fmx_risk_t severity;
    uint32_t   hit_count;
    uint64_t   first_seen;
    uint64_t   last_seen;
    uint64_t   fingerprint;
} fmx_finding_t;

typedef struct {
    float    threat_score;        /* 0.0 a 100.0 */
    float    breach_probability;  /* 0.0 a 1.0 */
    float    synaptic_energy;     /* Activacion media de neuronas ocultas */
    uint32_t active_neurons;      /* Neuronas activas sobre umbral */
    uint64_t hebbian_updates;     /* Ciclos de aprendizaje sinaptico */
    int      dominant_vector;     /* 0..5 vector tactico dominante */
    char    *vector_label;        /* Etiqueta legible del vector */
    char    *recommended_action;  /* Siguiente paso tactico inferido */
} fmx_cognitive_state_t;

typedef struct {
    uint64_t total_events;
    size_t   unique_findings;
    size_t   critical_count;
    size_t   high_count;
    uint32_t recovered_crashes;
    bool     active_scan;
} fmx_shm_stats_t;

typedef struct {
    int   fd;
    void *ctx;
    char *shm_name;
    bool  is_owner;
} fmx_shm_handle_t;

int    fmx_shm_init(fmx_shm_handle_t *handle, bool create);
int    fmx_shm_set_target(fmx_shm_handle_t *handle, const char *target);
int    fmx_shm_add_report_sev(fmx_shm_handle_t *handle, const char *worker_agent,
                              const char *tool, const char *target,
                              const char *detail, fmx_risk_t severity);
int    fmx_shm_add_report(fmx_shm_handle_t *handle, const char *worker_agent,
                          const char *tool, const char *target, const char *detail);
size_t fmx_shm_query_findings(fmx_shm_handle_t *handle, const char *target_filter,
                              fmx_risk_t min_severity, fmx_finding_t *out_buffer, size_t max_items);
int    fmx_shm_get_stats(fmx_shm_handle_t *handle, fmx_shm_stats_t *out_stats);
int    fmx_shm_get_cognitive_state(fmx_shm_handle_t *handle, fmx_cognitive_state_t *out_cog);
void   fmx_cognitive_state_free(fmx_cognitive_state_t *cog);
void   fmx_shm_free_findings(fmx_finding_t *items, size_t count);
void   fmx_shm_destroy(fmx_shm_handle_t *handle);

bool fmx_scope_contains(const char *scope_file, const char *target);

typedef enum {
    FMX_POLICY_ALLOW = 0,
    FMX_POLICY_DENY,
    FMX_POLICY_NEED_APPROVAL,
    FMX_POLICY_ERROR
} fmx_policy_decision_t;

typedef struct {
    const char *tool_name;
    const char *target;
    const char *agent_id;
    const char *skill_name;
    fmx_risk_t  declared_risk;
    size_t      estimated_requests;
} fmx_action_t;

typedef struct {
    fmx_policy_decision_t decision;
    fmx_risk_t            effective_risk;
    char                 *reason;
    char                 *policy_id;
    bool                  requires_scope_match;
    int                   timeout_sec;
    int                   max_attempts;
} fmx_policy_result_t;

typedef struct fmx_policy fmx_policy_t;

fmx_policy_t *fmx_policy_load(const char *gov_json_path, const char *scope_path);
void          fmx_policy_free(fmx_policy_t *p);
fmx_policy_result_t fmx_policy_evaluate(fmx_policy_t *p, const fmx_action_t *action);
void          fmx_policy_result_free(fmx_policy_result_t *r);
int           fmx_policy_approve(fmx_policy_t *p, const fmx_action_t *act,
                                 const char *approver_id, time_t ttl_sec);
int           fmx_policy_record_execution(fmx_policy_t *p, const fmx_action_t *act,
                                          const fmx_policy_result_t *r, bool executed,
                                          const char *outcome);
bool          fmx_policy_target_in_scope(fmx_policy_t *p, const char *target);
const char   *fmx_policy_last_error(fmx_policy_t *p);

#endif
