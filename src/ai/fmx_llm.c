#include "felmonex/ai.h"
#include "felmonex/net.h"
#include "cJSON.h"
#include <stdlib.h>
#include <string.h>

static void parse_model_text(const char *raw, fmx_llm_response_t *out) {
    if (!raw || !*raw) {
        out->content = strdup("");
        return;
    }

    const char *body = raw;
    const char *t_start = strstr(raw, "<thought>");
    const char *t_end   = t_start ? strstr(t_start + 9, "</thought>") : NULL;
    if (t_start && t_end) {
        size_t tlen = (size_t)(t_end - (t_start + 9));
        out->thought = calloc(tlen + 1, 1);
        if (out->thought) memcpy(out->thought, t_start + 9, tlen);
        body = t_end + 10;
    }

    const char *j_start = strchr(body, '{');
    const char *j_end   = j_start ? strrchr(j_start, '}') : NULL;
    if (j_start && j_end && j_end > j_start) {
        size_t jlen = (size_t)(j_end - j_start + 1);
        char *jbuf = calloc(jlen + 1, 1);
        if (jbuf) {
            memcpy(jbuf, j_start, jlen);
            cJSON *call = cJSON_Parse(jbuf);
            free(jbuf);
            if (call) {
                cJSON *tn = cJSON_GetObjectItemCaseSensitive(call, "tool");
                if (!cJSON_IsString(tn)) tn = cJSON_GetObjectItemCaseSensitive(call, "tool_name");
                cJSON *ta = cJSON_GetObjectItemCaseSensitive(call, "args");
                if (!cJSON_IsString(ta)) ta = cJSON_GetObjectItemCaseSensitive(call, "arguments");
                if (cJSON_IsString(tn) && *(tn->valuestring)) {
                    out->is_tool_call = true;
                    out->tool_name = strdup(tn->valuestring);
                    out->tool_args = strdup(cJSON_IsString(ta) ? ta->valuestring : "");
                    out->content   = strdup(body);
                    cJSON_Delete(call);
                    return;
                }
                cJSON_Delete(call);
            }
        }
    }

    out->content = strdup(body);
}

int fmx_llm_query(const char *endpoint, const char *sys_prompt,
                  const char *user_prompt, fmx_llm_response_t *out_resp) {
    if (!out_resp) return -1;
    memset(out_resp, 0, sizeof(*out_resp));
    if (!endpoint || !*endpoint || !user_prompt) return -1;

    cJSON *root = cJSON_CreateObject();
    if (!root) return -1;
    cJSON_AddStringToObject(root, "model", "local-model");
    cJSON_AddNumberToObject(root, "temperature", 0.15);

    cJSON *msgs = cJSON_CreateArray();
    if (sys_prompt && *sys_prompt) {
        cJSON *m_sys = cJSON_CreateObject();
        cJSON_AddStringToObject(m_sys, "role", "system");
        cJSON_AddStringToObject(m_sys, "content", sys_prompt);
        cJSON_AddItemToArray(msgs, m_sys);
    }
    cJSON *m_usr = cJSON_CreateObject();
    cJSON_AddStringToObject(m_usr, "role", "user");
    cJSON_AddStringToObject(m_usr, "content", user_prompt);
    cJSON_AddItemToArray(msgs, m_usr);
    cJSON_AddItemToObject(root, "messages", msgs);

    char *payload = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!payload) return -1;

    char *raw_resp = NULL;
    int rc = fmx_http_post_json(endpoint, payload, 15000, &raw_resp);
    free(payload);
    if (rc != 0 || !raw_resp) {
        free(raw_resp);
        return -1;
    }

    cJSON *json = cJSON_Parse(raw_resp);
    free(raw_resp);
    if (!json) return -1;

    const char *assistant_txt = NULL;
    cJSON *choices = cJSON_GetObjectItemCaseSensitive(json, "choices");
    if (cJSON_IsArray(choices) && cJSON_GetArraySize(choices) > 0) {
        cJSON *c0 = cJSON_GetArrayItem(choices, 0);
        cJSON *msg = cJSON_GetObjectItemCaseSensitive(c0, "message");
        cJSON *cnt = msg ? cJSON_GetObjectItemCaseSensitive(msg, "content") : NULL;
        if (cJSON_IsString(cnt)) assistant_txt = cnt->valuestring;
    }
    if (!assistant_txt) {
        cJSON *msg = cJSON_GetObjectItemCaseSensitive(json, "message");
        cJSON *cnt = msg ? cJSON_GetObjectItemCaseSensitive(msg, "content") : NULL;
        if (cJSON_IsString(cnt)) assistant_txt = cnt->valuestring;
    }
    if (!assistant_txt) {
        cJSON *resp = cJSON_GetObjectItemCaseSensitive(json, "response");
        if (cJSON_IsString(resp)) assistant_txt = resp->valuestring;
    }

    if (!assistant_txt) {
        cJSON_Delete(json);
        return -1;
    }

    parse_model_text(assistant_txt, out_resp);
    cJSON_Delete(json);
    return 0;
}

void fmx_llm_response_free(fmx_llm_response_t *resp) {
    if (!resp) return;
    free(resp->tool_name);
    free(resp->tool_args);
    free(resp->thought);
    free(resp->content);
    memset(resp, 0, sizeof(*resp));
}
