#ifndef FELMONEX_GOVERNANCE_H
#define FELMONEX_GOVERNANCE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define FMX_MAX_FINDINGS 512

typedef enum {
    FMX_RISK_INFO = 0,
    FMX_RISK_LOW,
    FMX_RISK_MEDIUM,
    FMX_RISK_HIGH,
    FMX_RISK_CRITICAL,
    FMX_RISK_UNKNOWN
} fmx_risk_t;

typedef enum {
    FMX_POLICY_ALLOW = 0,
    FMX_POLICY_DENY,
    FMX_POLICY_NEED_APPROVAL,
    FMX_POLICY_ERROR
} fmx_decision_t;

typedef struct fmx_policy fmx_policy_t;

typedef struct {
    const char *tool_name;
    const char *target;
    const char *agent_id;
    fmx_risk_t  declared_risk;
    size_t      estimated_requests;
} fmx_action_t;

typedef struct {
    fmx_decision_t decision;
    fmx_risk_t     effective_risk;
    char          *reason;
    char          *policy_id;
    bool           requires_scope_match;
    int            timeout_sec;
    int            max_attempts;
} fmx_policy_result_t;

typedef struct {
    int   fd;
    void *ctx;
    char *shm_name;
    bool  is_owner;
} fmx_shm_handle_t;

typedef struct {
    char       *module_name;
    char       *tool;
    char       *target;
    char       *detail;
    fmx_risk_t  severity;
    uint32_t    hit_count;
    uint64_t    first_seen;
    uint64_t    last_seen;
    uint64_t    fingerprint;
} fmx_finding_t;

typedef struct {
    uint64_t total_events;
    size_t   unique_findings;
    uint32_t recovered_crashes;
    bool     active_scan;
    size_t   critical_count;
    size_t   high_count;
} fmx_shm_stats_t;

static inline const char *fmx_risk_to_str(fmx_risk_t r) {
    switch (r) {
        case FMX_RISK_INFO:     return "info";
        case FMX_RISK_LOW:      return "low";
        case FMX_RISK_MEDIUM:   return "medium";
        case FMX_RISK_HIGH:     return "high";
        case FMX_RISK_CRITICAL: return "critical";
        default:                return "unknown";
    }
}

bool fmx_scope_contains(const char *scope_file, const char *target);

fmx_policy_t       *fmx_policy_load(const char *gov_json_path, const char *scope_path);
void                fmx_policy_free(fmx_policy_t *p);
void                fmx_policy_result_free(fmx_policy_result_t *r);
bool                fmx_policy_target_in_scope(fmx_policy_t *p, const char *target);
fmx_policy_result_t fmx_policy_evaluate(fmx_policy_t *p, const fmx_action_t *act);
int                 fmx_policy_approve(fmx_policy_t *p, const fmx_action_t *act,
                                       const char *approver_id, time_t ttl_sec);
int                 fmx_policy_record_execution(fmx_policy_t *p, const fmx_action_t *act,
                                                const fmx_policy_result_t *r, bool executed,
                                                const char *outcome);
const char         *fmx_policy_last_error(fmx_policy_t *p);

int    fmx_shm_init(fmx_shm_handle_t *handle, bool create);
int    fmx_shm_set_target(fmx_shm_handle_t *handle, const char *target);
int    fmx_shm_add_report(fmx_shm_handle_t *handle, const char *module_name,
                          const char *tool, const char *target, const char *detail);
int    fmx_shm_add_report_sev(fmx_shm_handle_t *handle, const char *module_name,
                              const char *tool, const char *target,
                              const char *detail, fmx_risk_t severity);
size_t fmx_shm_query_findings(fmx_shm_handle_t *handle, const char *tool_filter,
                              fmx_risk_t min_sev, fmx_finding_t *out_items, size_t max_items);
int    fmx_shm_get_stats(fmx_shm_handle_t *handle, fmx_shm_stats_t *out_stats);
void   fmx_shm_free_findings(fmx_finding_t *items, size_t count);
void   fmx_shm_destroy(fmx_shm_handle_t *handle);

#endif
