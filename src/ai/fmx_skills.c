#include "felmonex/ai.h"
#include "cJSON.h"
#include <ctype.h>
#include <dirent.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

static uint32_t fnv1a_tok(const char *s, size_t len) {
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)tolower((unsigned char)*(s + i));
        h *= 16777619U;
    }
    return h;
}

static fmx_risk_t parse_skill_risk(const char *s) {
    if (!s) return FMX_RISK_MEDIUM;
    if (strcasecmp(s, "low") == 0)      return FMX_RISK_LOW;
    if (strcasecmp(s, "medium") == 0)   return FMX_RISK_MEDIUM;
    if (strcasecmp(s, "high") == 0)     return FMX_RISK_HIGH;
    if (strcasecmp(s, "critical") == 0) return FMX_RISK_CRITICAL;
    return FMX_RISK_MEDIUM;
}

static int parse_skill_json(const char *filepath, fmx_skill_t *out) {
    FILE *f = fopen(filepath, "rb");
    if (!f) return -1;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 262144L) {
        fclose(f);
        return -1;
    }
    size_t len = (size_t)st.st_size;
    char *raw = calloc(len + 1, 1);
    if (!raw) { fclose(f); return -1; }
    size_t rd = fread(raw, 1, len, f);
    *(raw + rd) = '\0';
    fclose(f);

    cJSON *root = cJSON_Parse(raw);
    free(raw);
    if (!root) return -1;

    cJSON *name = cJSON_GetObjectItemCaseSensitive(root, "name");
    if (!cJSON_IsString(name) || !*(name->valuestring)) {
        cJSON_Delete(root);
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->synapse_weights = calloc(FMX_SKILL_SYNAPSES, sizeof(float));
    if (!out->synapse_weights) { cJSON_Delete(root); return -1; }

    out->name = strdup(name->valuestring);
    cJSON *desc = cJSON_GetObjectItemCaseSensitive(root, "description");
    out->description = strdup(cJSON_IsString(desc) ? desc->valuestring : "");

    cJSON *sys = cJSON_GetObjectItemCaseSensitive(root, "system_prompt");
    out->system_prompt = strdup(cJSON_IsString(sys) ? sys->valuestring : "Eres un agente especialista de felmonex.");

    cJSON *tools = cJSON_GetObjectItemCaseSensitive(root, "allowed_tools");
    if (cJSON_IsString(tools)) {
        out->allowed_tools = strdup(tools->valuestring);
    } else if (cJSON_IsArray(tools)) {
        char *joined = calloc(2048, 1);
        size_t pos = 0;
        cJSON *it = NULL;
        cJSON_ArrayForEach(it, tools) {
            if (cJSON_IsString(it) && pos + strlen(it->valuestring) + 4 < 2048) {
                pos += (size_t)snprintf(joined + pos, 2048 - pos, "%s%s", pos > 0 ? "," : "", it->valuestring);
            }
        }
        out->allowed_tools = joined;
    } else {
        out->allowed_tools = strdup("*");
    }

    cJSON *risk = cJSON_GetObjectItemCaseSensitive(root, "default_risk");
    out->default_risk = parse_skill_risk(cJSON_IsString(risk) ? risk->valuestring : NULL);

    cJSON *prio = cJSON_GetObjectItemCaseSensitive(root, "priority");
    out->priority   = cJSON_IsNumber(prio) ? prio->valueint : 50;
    out->ema_reward = 0.5f;

    cJSON_Delete(root);
    return 0;
}

static void load_persisted_weights(fmx_skill_registry_t *reg) {
    if (!reg || !reg->state_path) return;
    FILE *f = fopen(reg->state_path, "rb");
    if (!f) return;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size <= 0 || st.st_size > 524288L) { fclose(f); return; }
    size_t n = (size_t)st.st_size;
    char *raw = calloc(n + 1, 1);
    if (!raw) { fclose(f); return; }
    size_t rd = fread(raw, 1, n, f);
    *(raw + rd) = '\0';
    fclose(f);

    cJSON *root = cJSON_Parse(raw);
    free(raw);
    if (!root) return;

    for (size_t i = 0; i < reg->count; i++) {
        fmx_skill_t *s = reg->items + i;
        cJSON *entry = cJSON_GetObjectItemCaseSensitive(root, s->name);
        if (!entry) continue;
        cJSON *ep = cJSON_GetObjectItemCaseSensitive(entry, "episodes");
        cJSON *su = cJSON_GetObjectItemCaseSensitive(entry, "successes");
        cJSON *em = cJSON_GetObjectItemCaseSensitive(entry, "ema_reward");
        cJSON *sy = cJSON_GetObjectItemCaseSensitive(entry, "synapses");
        if (cJSON_IsNumber(ep)) s->episodes   = (uint32_t)ep->valuedouble;
        if (cJSON_IsNumber(su)) s->successes  = (uint32_t)su->valuedouble;
        if (cJSON_IsNumber(em)) s->ema_reward = (float)em->valuedouble;
        if (cJSON_IsArray(sy)) {
            int idx = 0;
            cJSON *w = NULL;
            cJSON_ArrayForEach(w, sy) {
                if (idx < FMX_SKILL_SYNAPSES && cJSON_IsNumber(w)) {
                    *(s->synapse_weights + idx) = (float)w->valuedouble;
                }
                idx++;
            }
        }
    }
    cJSON_Delete(root);
}
int fmx_skills_load_dir(fmx_skill_registry_t *reg, const char *dir_path) {
    if (!reg || !dir_path) return -1;
    memset(reg, 0, sizeof(*reg));

    DIR *dir = opendir(dir_path);
    if (!dir) return -1;

    reg->items = calloc(FMX_MAX_SKILLS, sizeof(fmx_skill_t));
    if (!reg->items) { closedir(dir); return -1; }
    reg->capacity = FMX_MAX_SKILLS;

    char *sp = calloc(1024, 1);
    if (sp) {
        snprintf(sp, 1024, "%s/.skill_memory.json", dir_path);
        reg->state_path = sp;
    }

    struct dirent *entry;
    char *fullpath = calloc(1024, 1);
    if (!fullpath) { closedir(dir); fmx_skills_free(reg); return -1; }

    while ((entry = readdir(dir)) != NULL && reg->count < reg->capacity) {
        if (*(entry->d_name) == '.') continue;
        const char *ext = strrchr(entry->d_name, '.');
        if (ext && strcmp(ext, ".json") == 0) {
            snprintf(fullpath, 1024, "%s/%s", dir_path, entry->d_name);
            if (parse_skill_json(fullpath, reg->items + reg->count) == 0) {
                reg->count++;
            }
        }
    }

    free(fullpath);
    closedir(dir);
    load_persisted_weights(reg);
    return (int)reg->count;
}

const fmx_skill_t *fmx_skills_get(const fmx_skill_registry_t *reg, const char *name) {
    if (!reg || !reg->items || !name) return NULL;
    for (size_t i = 0; i < reg->count; i++) {
        const fmx_skill_t *s = reg->items + i;
        if (s->name && strcasecmp(s->name, name) == 0) return s;
    }
    return NULL;
}

bool fmx_skill_allows_tool(const fmx_skill_t *skill, const char *tool_name) {
    if (!tool_name || !*tool_name) return false;
    if (!skill || !skill->allowed_tools || !*(skill->allowed_tools)) return true;
    if (strcmp(skill->allowed_tools, "*") == 0) return true;

    char *copy = strdup(skill->allowed_tools);
    if (!copy) return false;
    char *save = NULL;
    char *tok = strtok_r(copy, ", ", &save);
    bool allowed = false;
    while (tok) {
        if (strcmp(tok, "*") == 0 || strcmp(tok, tool_name) == 0) {
            allowed = true;
            break;
        }
        tok = strtok_r(NULL, ", ", &save);
    }
    free(copy);
    return allowed;
}

static float eval_skill_affinity(const fmx_skill_t *s, const char *goal) {
    float score = (float)(s->priority) * 0.1f + (s->ema_reward * 6.0f);
    if (!goal || !*goal) return score;

    char *gcopy = strdup(goal);
    if (!gcopy) return score;
    char *save = NULL;
    char *tok = strtok_r(gcopy, " ,.;:/\\-_?!()\"\n\t", &save);
    while (tok) {
        size_t tlen = strlen(tok);
        if (tlen >= 3) {
            if (s->name && strcasestr(s->name, tok)) score += (float)tlen * 3.0f;
            if (s->description && strcasestr(s->description, tok)) score += (float)tlen * 2.0f;
            if (s->allowed_tools && strcasestr(s->allowed_tools, tok)) score += (float)tlen * 2.0f;
            uint32_t syn = fnv1a_tok(tok, tlen) % FMX_SKILL_SYNAPSES;
            score += (*(s->synapse_weights + syn)) * 8.0f;
        }
        tok = strtok_r(NULL, " ,.;:/\\-_?!()\"\n\t", &save);
    }
    free(gcopy);
    return score;
}

const fmx_skill_t *fmx_skills_match_best(const fmx_skill_registry_t *reg, const char *goal) {
    if (!reg || !reg->items || reg->count == 0) return NULL;
    const fmx_skill_t *best = reg->items;
    float best_score = -1e9f;

    for (size_t i = 0; i < reg->count; i++) {
        const fmx_skill_t *s = reg->items + i;
        float sc = eval_skill_affinity(s, goal);
        if (sc > best_score) {
            best_score = sc;
            best = s;
        }
    }
    return best;
}

void fmx_skills_record_outcome(fmx_skill_registry_t *reg, const char *skill_name,
                               const char *goal, float reward) {
    if (!reg || !reg->items || !skill_name) return;
    fmx_skill_t *target_skill = NULL;
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp((reg->items + i)->name, skill_name) == 0) {
            target_skill = reg->items + i;
            break;
        }
    }
    if (!target_skill) return;

    float clamped = (reward > 1.0f) ? 1.0f : ((reward < -1.0f) ? -1.0f : reward);
    target_skill->episodes++;
    if (clamped > 0.0f) target_skill->successes++;

    float norm_r = (clamped + 1.0f) * 0.5f;
    target_skill->ema_reward = (0.80f * target_skill->ema_reward) + (0.20f * norm_r);

    if (goal && *goal) {
        char *gcopy = strdup(goal);
        if (gcopy) {
            char *save = NULL;
            char *tok = strtok_r(gcopy, " ,.;:/\\-_?!()\"\n\t", &save);
            const float lr = 0.18f;
            while (tok) {
                size_t tlen = strlen(tok);
                if (tlen >= 3) {
                    uint32_t syn = fnv1a_tok(tok, tlen) % FMX_SKILL_SYNAPSES;
                    float *w = target_skill->synapse_weights + syn;
                    *w = (*w * 0.96f) + (lr * clamped);
                    if (*w > 3.0f) *w = 3.0f;
                    if (*w < -3.0f) *w = -3.0f;
                }
                tok = strtok_r(NULL, " ,.;:/\\-_?!()\"\n\t", &save);
            }
            free(gcopy);
        }
    }
}

int fmx_skills_save_state(const fmx_skill_registry_t *reg) {
    if (!reg || !reg->items || !reg->state_path) return -1;
    cJSON *root = cJSON_CreateObject();
    if (!root) return -1;

    for (size_t i = 0; i < reg->count; i++) {
        const fmx_skill_t *s = reg->items + i;
        cJSON *entry = cJSON_CreateObject();
        cJSON_AddNumberToObject(entry, "episodes", (double)s->episodes);
        cJSON_AddNumberToObject(entry, "successes", (double)s->successes);
        cJSON_AddNumberToObject(entry, "ema_reward", (double)s->ema_reward);
        cJSON *arr = cJSON_CreateArray();
        for (size_t k = 0; k < FMX_SKILL_SYNAPSES; k++) {
            cJSON_AddItemToArray(arr, cJSON_CreateNumber((double)*(s->synapse_weights + k)));
        }
        cJSON_AddItemToObject(entry, "synapses", arr);
        cJSON_AddItemToObject(root, s->name, entry);
    }

    char *serialized = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!serialized) return -1;

    FILE *f = fopen(reg->state_path, "w");
    if (!f) { free(serialized); return -1; }
    fputs(serialized, f);
    fclose(f);
    free(serialized);
    return 0;
}

void fmx_skills_free(fmx_skill_registry_t *reg) {
    if (!reg) return;
    if (reg->items) {
        for (size_t i = 0; i < reg->count; i++) {
            fmx_skill_t *s = reg->items + i;
            free(s->name);
            free(s->description);
            free(s->system_prompt);
            free(s->allowed_tools);
            free(s->synapse_weights);
        }
        free(reg->items);
    }
    free(reg->state_path);
    memset(reg, 0, sizeof(*reg));
}
