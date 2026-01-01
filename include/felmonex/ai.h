#ifndef FELMONEX_AI_H
#define FELMONEX_AI_H

#include "felmonex/governance.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FMX_MAX_SKILLS 32
#define FMX_MAX_TOOLS_INDEX 26
#define FMX_SKILL_SYNAPSES 64

typedef struct {
    char       *name;
    char       *description;
    char       *system_prompt;
    char       *allowed_tools;
    fmx_risk_t  default_risk;
    int         priority;
    uint32_t    episodes;
    uint32_t    successes;
    float       ema_reward;
    float      *synapse_weights;
} fmx_skill_t;

typedef struct {
    fmx_skill_t *items;
    size_t       count;
    size_t       capacity;
    char        *state_path;
} fmx_skill_registry_t;

typedef struct {
    int   tool_index;
    char *tool_name;
    float confidence;
    float expected_voi;
    char *rationale;
} fmx_neural_decision_t;

typedef struct fmx_neural_brain fmx_neural_brain_t;

typedef struct {
    bool  is_tool_call;
    char *tool_name;
    char *tool_args;
    char *thought;
    char *content;
} fmx_llm_response_t;

typedef int (*fmx_tool_exec_cb)(fmx_shm_handle_t *shm, const char *tool_name,
                                const char *args, char *out_buf, size_t out_len, void *ud);

typedef struct {
    const char           *llm_endpoint;
    const fmx_skill_t    *active_skill;
    fmx_skill_registry_t *registry;
    fmx_policy_t         *policy;
    fmx_shm_handle_t     *shm;
    fmx_tool_exec_cb      exec_cb;
    void                 *exec_ud;
    int                   max_steps;
} fmx_agent_cfg_t;

fmx_neural_brain_t *fmx_neural_create(void);
void                fmx_neural_destroy(fmx_neural_brain_t *brain);
int                 fmx_neural_infer_next(fmx_neural_brain_t *brain, const char *goal,
                                          const char *last_observation, const fmx_skill_t *skill,
                                          fmx_shm_handle_t *shm, fmx_neural_decision_t *out_decision);
void                fmx_neural_reinforce(fmx_neural_brain_t *brain, int tool_index, float reward);
void                fmx_neural_decision_free(fmx_neural_decision_t *dec);
const char         *fmx_neural_tool_by_index(int idx);
int                 fmx_neural_index_by_tool(const char *name);

int                fmx_skills_load_dir(fmx_skill_registry_t *reg, const char *dir_path);
const fmx_skill_t *fmx_skills_get(const fmx_skill_registry_t *reg, const char *name);
const fmx_skill_t *fmx_skills_match_best(const fmx_skill_registry_t *reg, const char *goal);
void               fmx_skills_record_outcome(fmx_skill_registry_t *reg, const char *skill_name,
                                             const char *goal, float reward);
int                fmx_skills_save_state(const fmx_skill_registry_t *reg);
bool               fmx_skill_allows_tool(const fmx_skill_t *skill, const char *tool_name);
void               fmx_skills_free(fmx_skill_registry_t *reg);

int  fmx_llm_query(const char *endpoint, const char *sys_prompt,
                   const char *user_prompt, fmx_llm_response_t *out_resp);
void fmx_llm_response_free(fmx_llm_response_t *resp);

int  fmx_agent_run(const fmx_agent_cfg_t *cfg, const char *goal,
                   char *final_report, size_t report_len);

/* Enjambre Paralelo Multi-Worker sobre SHM Cognitiva */
int  fmx_swarm_execute(const fmx_agent_cfg_t *base_cfg, const char *target,
                       char *final_report, size_t report_len);

#endif
