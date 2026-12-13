#include "felmonex/governance.h"
#include "felmonex/core.h"
#include "felmonex/security.h"
#include "cJSON.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MAX_POLICY_BYTES (1024L * 1024L)

struct approval {
    char            *tool_name;
    char            *target;
    char            *approver;
    uint64_t         expires_ms;
    struct approval *next;
};

struct fmx_policy {
    pthread_mutex_t  lock;
    cJSON           *gov;
    char            *gov_path;
    char            *scope_path;
    char            *last_error;
    uint64_t         window_start_ms;
    size_t           actions_in_window;
    struct approval *approvals;
};

static void set_error(fmx_policy_t *p, const char *msg) {
    if (!p) return;
    free(p->last_error);
    p->last_error = strdup(msg ? msg : "unknown error");
}

static fmx_risk_t risk_from_str(const char *s) {
    if (!s) return FMX_RISK_UNKNOWN;
    if (strcmp(s, "low") == 0 || strcmp(s, "bajo") == 0)      return FMX_RISK_LOW;
    if (strcmp(s, "medium") == 0 || strcmp(s, "medio") == 0)   return FMX_RISK_MEDIUM;
    if (strcmp(s, "high") == 0 || strcmp(s, "alto") == 0)     return FMX_RISK_HIGH;
    if (strcmp(s, "critical") == 0 || strcmp(s, "critico") == 0) return FMX_RISK_CRITICAL;
    return FMX_RISK_UNKNOWN;
}

static const char *risk_to_str(fmx_risk_t r) {
    switch (r) {
        case FMX_RISK_LOW:      return "low";
        case FMX_RISK_MEDIUM:   return "medium";
        case FMX_RISK_HIGH:     return "high";
        case FMX_RISK_CRITICAL: return "critical";
        default:                return "unknown";
    }
}

static char *read_bounded_file(const char *path) {
    if (!path) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > MAX_POLICY_BYTES) {
        fclose(f);
        return NULL;
    }
    size_t n = (size_t)st.st_size;
    char *buf = calloc(n + 1, 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, n, f);
    *(buf + rd) = '\0';
    fclose(f);
    return buf;
}

fmx_policy_t *fmx_policy_load(const char *gov_json_path, const char *scope_path) {
    fmx_policy_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    pthread_mutex_init(&p->lock, NULL);

    char *raw = read_bounded_file(gov_json_path);
    if (!raw) { pthread_mutex_destroy(&p->lock); free(p); return NULL; }
    p->gov = cJSON_Parse(raw);
    free(raw);
    if (!p->gov) { pthread_mutex_destroy(&p->lock); free(p); return NULL; }

    p->gov_path        = gov_json_path ? strdup(gov_json_path) : NULL;
    p->scope_path      = scope_path    ? strdup(scope_path)    : NULL;
    p->window_start_ms = fmx_now_ms();
    return p;
}

void fmx_policy_free(fmx_policy_t *p) {
    if (!p) return;
    cJSON_Delete(p->gov);
    free(p->gov_path);
    free(p->scope_path);
    free(p->last_error);
    struct approval *a = p->approvals;
    while (a) {
        struct approval *nx = a->next;
        free(a->tool_name);
        free(a->target);
        free(a->approver);
        free(a);
        a = nx;
    }
    pthread_mutex_destroy(&p->lock);
    free(p);
}

void fmx_policy_result_free(fmx_policy_result_t *r) {
    if (!r) return;
    free(r->reason);
    free(r->policy_id);
    r->reason = NULL;
    r->policy_id = NULL;
}
static bool target_in_scope_locked(fmx_policy_t *p, const char *target) {
    if (!p || !target || !*target) return false;
    const char *scope_file = p->scope_path;
    if (!scope_file || !*scope_file) {
        cJSON *scope = cJSON_GetObjectItemCaseSensitive(p->gov, "scope");
        if (!scope) return false;
        cJSON *file = cJSON_GetObjectItemCaseSensitive(scope, "file");
        scope_file = cJSON_IsString(file) ? file->valuestring : NULL;
    }
    if (!scope_file) return false;

    if (strchr(target, ',')) {
        char *copy = strdup(target);
        if (!copy) return false;
        char *save = NULL;
        char *tok = strtok_r(copy, ",", &save);
        int count = 0;
        while (tok) {
            while (*tok == ' ' || *tok == '\t') tok++;
            if (*tok) {
                if (!fmx_scope_contains(scope_file, tok)) { free(copy); return false; }
                count++;
            }
            tok = strtok_r(NULL, ",", &save);
        }
        free(copy);
        return count > 0;
    }
    return fmx_scope_contains(scope_file, target);
}

bool fmx_policy_target_in_scope(fmx_policy_t *p, const char *target) {
    if (!p) return false;
    pthread_mutex_lock(&p->lock);
    bool ok = target_in_scope_locked(p, target);
    pthread_mutex_unlock(&p->lock);
    return ok;
}

static bool has_valid_approval_locked(fmx_policy_t *p, const char *tool_name, const char *target) {
    uint64_t now = fmx_now_ms();
    struct approval **cur = &p->approvals;
    bool found = false;
    const char *eff_tgt = target ? target : "";

    while (*cur) {
        struct approval *a = *cur;
        if (a->expires_ms <= now) {
            *cur = a->next;
            free(a->tool_name); free(a->target); free(a->approver); free(a);
            continue;
        }
        if (!found && strcmp(a->tool_name, tool_name) == 0 &&
            (*(a->target) == '\0' || strcmp(a->target, eff_tgt) == 0)) {
            found = true;
        }
        cur = &a->next;
    }
    return found;
}

static bool check_and_reserve_rate_locked(fmx_policy_t *p, size_t n) {
    cJSON *rl = cJSON_GetObjectItemCaseSensitive(p->gov, "rate_limits");
    if (!rl) return true;
    uint64_t now = fmx_now_ms();
    if (now - p->window_start_ms >= 60000ULL) {
        p->window_start_ms = now;
        p->actions_in_window = 0;
    }
    cJSON *max = cJSON_GetObjectItemCaseSensitive(rl, "max_actions_per_minute");
    if (cJSON_IsNumber(max) && max->valueint > 0) {
        if (p->actions_in_window + n > (size_t)max->valueint) return false;
    }
    p->actions_in_window += n;
    return true;
}

fmx_policy_result_t fmx_policy_evaluate(fmx_policy_t *p, const fmx_action_t *act) {
    fmx_policy_result_t r;
    memset(&r, 0, sizeof(r));
    r.decision = FMX_POLICY_DENY;
    r.effective_risk = FMX_RISK_UNKNOWN;
    r.timeout_sec = 15;
    r.max_attempts = -1;

    if (!p || !act || !act->tool_name || !*(act->tool_name)) {
        r.decision = FMX_POLICY_ERROR;
        r.reason = strdup("argumentos invalidos");
        r.policy_id = strdup("error");
        return r;
    }

    pthread_mutex_lock(&p->lock);

    cJSON *pid = cJSON_GetObjectItemCaseSensitive(p->gov, "policy_id");
    r.policy_id = strdup(cJSON_IsString(pid) ? pid->valuestring : "felmonex-gov-v2");

    cJSON *defaults = cJSON_GetObjectItemCaseSensitive(p->gov, "defaults");
    bool default_approval = true;
    if (defaults) {
        cJSON *ap = cJSON_GetObjectItemCaseSensitive(defaults, "require_human_approval");
        default_approval = cJSON_IsBool(ap) ? cJSON_IsTrue(ap) : true;
    }

    cJSON *tools = cJSON_GetObjectItemCaseSensitive(p->gov, "tool_policies");
    cJSON *tp = tools ? cJSON_GetObjectItemCaseSensitive(tools, act->tool_name) : NULL;
    if (!tp) {
        r.reason = strdup("tool no declarada en politica (fail-closed)");
        pthread_mutex_unlock(&p->lock);
        return r;
    }

    cJSON *allowed = cJSON_GetObjectItemCaseSensitive(tp, "allowed");
    if (!cJSON_IsTrue(allowed)) {
        r.reason = strdup("tool deshabilitada por politica");
        pthread_mutex_unlock(&p->lock);
        return r;
    }

    cJSON *risk_j = cJSON_GetObjectItemCaseSensitive(tp, "risk");
    fmx_risk_t policy_risk = risk_from_str(cJSON_IsString(risk_j) ? risk_j->valuestring : NULL);
    fmx_risk_t decl = (act->declared_risk >= FMX_RISK_LOW && act->declared_risk <= FMX_RISK_CRITICAL)
                      ? act->declared_risk : FMX_RISK_LOW;
    if (policy_risk == FMX_RISK_UNKNOWN) policy_risk = FMX_RISK_HIGH;
    r.effective_risk = (decl > policy_risk) ? decl : policy_risk;

    cJSON *sm = cJSON_GetObjectItemCaseSensitive(tp, "requires_scope_match");
    r.requires_scope_match = cJSON_IsTrue(sm);
    if (r.requires_scope_match) {
        if (!act->target || !*(act->target) || !target_in_scope_locked(p, act->target)) {
            r.reason = strdup("objetivo ausente o fuera de scope autorizado");
            pthread_mutex_unlock(&p->lock);
            return r;
        }
    }

    cJSON *t = cJSON_GetObjectItemCaseSensitive(tp, "timeout_sec");
    if (cJSON_IsNumber(t) && t->valueint > 0) r.timeout_sec = t->valueint;
    cJSON *ma = cJSON_GetObjectItemCaseSensitive(tp, "max_attempts");
    if (cJSON_IsNumber(ma)) r.max_attempts = ma->valueint;

    cJSON *ap = cJSON_GetObjectItemCaseSensitive(tp, "require_human_approval");
    bool need = cJSON_IsBool(ap) ? cJSON_IsTrue(ap) : (default_approval && r.effective_risk >= FMX_RISK_HIGH);

    if (r.effective_risk == FMX_RISK_CRITICAL) {
        r.reason = strdup("riesgo critico bloqueado por politica");
        r.decision = FMX_POLICY_DENY;
        pthread_mutex_unlock(&p->lock);
        return r;
    }

    if (need && !has_valid_approval_locked(p, act->tool_name, act->target)) {
        r.reason = strdup("requiere aprobacion humana vigente");
        r.decision = FMX_POLICY_NEED_APPROVAL;
        pthread_mutex_unlock(&p->lock);
        return r;
    }

    size_t cost = act->estimated_requests ? act->estimated_requests : 1U;
    if (!check_and_reserve_rate_locked(p, cost)) {
        r.reason = strdup("rate limit monotonico excedido");
        r.decision = FMX_POLICY_DENY;
        pthread_mutex_unlock(&p->lock);
        return r;
    }

    r.decision = FMX_POLICY_ALLOW;
    r.reason = strdup("permitido");
    pthread_mutex_unlock(&p->lock);
    return r;
}

int fmx_policy_approve(fmx_policy_t *p, const fmx_action_t *act,
                       const char *approver_id, time_t ttl_sec) {
    if (!p || !act || !act->tool_name || !approver_id) return -1;
    pthread_mutex_lock(&p->lock);
    struct approval *a = calloc(1, sizeof(*a));
    if (!a) { pthread_mutex_unlock(&p->lock); return -1; }
    a->tool_name  = strdup(act->tool_name);
    a->target     = strdup(act->target ? act->target : "");
    a->approver   = strdup(approver_id);
    uint64_t ttl_ms = (uint64_t)((ttl_sec > 0) ? ttl_sec : 300) * 1000ULL;
    a->expires_ms = fmx_now_ms() + ttl_ms;
    a->next       = p->approvals;
    p->approvals  = a;
    pthread_mutex_unlock(&p->lock);
    return 0;
}

int fmx_policy_record_execution(fmx_policy_t *p, const fmx_action_t *act,
                                const fmx_policy_result_t *r, bool executed,
                                const char *outcome) {
    if (!p || !act || !r) return -1;
    pthread_mutex_lock(&p->lock);
    cJSON *audit = cJSON_GetObjectItemCaseSensitive(p->gov, "audit");
    cJSON *path = audit ? cJSON_GetObjectItemCaseSensitive(audit, "log_path") : NULL;
    if (!cJSON_IsString(path)) { cJSON *obj = cJSON_CreateObject(); cJSON_AddNumberToObject(obj, "ts", (double)time(NULL)); cJSON_AddStringToObject(obj, "tool", act->tool_name ? act->tool_name : ""); cJSON_AddStringToObject(obj, "target", act->target ? act->target : ""); cJSON_AddBoolToObject(obj, "executed", executed); char *ln = cJSON_PrintUnformatted(obj); cJSON_Delete(obj); if (ln) { (void)fmx_audit_append(NULL, ln); free(ln); } pthread_mutex_unlock(&p->lock); return 0; }

    cJSON *obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(obj, "ts", (double)time(NULL));
    cJSON_AddStringToObject(obj, "tool", act->tool_name ? act->tool_name : "");
    cJSON_AddStringToObject(obj, "target", act->target ? act->target : "");
    cJSON_AddStringToObject(obj, "agent", act->agent_id ? act->agent_id : "");
    cJSON_AddNumberToObject(obj, "decision", (double)r->decision);
    cJSON_AddStringToObject(obj, "risk", risk_to_str(r->effective_risk));
    cJSON_AddBoolToObject(obj, "executed", executed);
    cJSON_AddStringToObject(obj, "outcome", outcome ? outcome : "");
    char *line = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    if (!line) { set_error(p, "OOM al serializar audit log"); pthread_mutex_unlock(&p->lock); return -1; }

    FILE *f = fopen(path->valuestring, "a");
    if (!f) { free(line); set_error(p, "no se pudo abrir audit log"); pthread_mutex_unlock(&p->lock); return -1; }
    if (line) { (void)fmx_audit_append(NULL, line); fprintf(f, "%s\n", line); free(line); }
    fclose(f);
    pthread_mutex_unlock(&p->lock);
    return 0;
}

const char *fmx_policy_last_error(fmx_policy_t *p) {
    return (p && p->last_error) ? p->last_error : "ok";
}
