#include "felmonex/ai.h"
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define B_IN  32U
#define B_HID 48U
#define B_GRU 32U
#define B_OUT FMX_MAX_TOOLS_INDEX

struct fmx_neural_brain {
    float   *w_ih;        /* B_IN * B_HID */
    float   *b_h;         /* B_HID */
    float   *w_hg;        /* B_HID * B_GRU */
    float   *w_gg;        /* B_GRU * B_GRU (recurrencia temporal) */
    float   *h_state;     /* B_GRU (memoria oculta entre pasos) */
    float   *w_go;        /* B_GRU * B_OUT */
    float   *b_o;         /* B_OUT */
    float   *last_hidden; /* B_GRU (para backprop/refuerzo) */
    uint32_t *tool_uses;  /* B_OUT (contador de usos en sesion) */
    uint64_t step_count;
};

static const char *g_tool_catalog[] = {
    "nextscan", "nextscan_fast", "net_discover", "dns_enum",
    "dns_audit", "shodan_recon", "osint_audit", "recon_full",
    "tls_audit", "ssh_audit", "smb_audit", "mail_sec_audit",
    "net_sniff", "web_audit", "api_fuzz", "waf_probe",
    "my_vuls", "cve_lookup", "auth_audit", "hash_audit",
    "post_audit", "scope_guard", "voi_plan", "team_sync",
    "export_report", "export_sarif"
};

const char *fmx_neural_tool_by_index(int idx) {
    if (idx < 0 || idx >= (int)B_OUT) return NULL;
    return *(g_tool_catalog + idx);
}

int fmx_neural_index_by_tool(const char *name) {
    if (!name) return -1;
    for (int i = 0; i < (int)B_OUT; i++) {
        if (strcmp(*(g_tool_catalog + i), name) == 0) return i;
    }
    return -1;
}

static float swish(float x) {
    if (x > 12.0f) return x;
    if (x < -12.0f) return 0.0f;
    return x / (1.0f + expf(-x));
}

static float sigmoidf(float x) {
    if (x > 12.0f) return 1.0f;
    if (x < -12.0f) return 0.0f;
    return 1.0f / (1.0f + expf(-x));
}

static uint32_t hash_ngram(const char *s, size_t len) {
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)tolower((unsigned char)*(s + i));
        h *= 16777619U;
    }
    return h;
}

static void encode_text_features(const char *txt, float *vec, float scale) {
    if (!txt || !*txt) return;
    size_t n = strlen(txt);
    for (size_t i = 0; i < n; i++) {
        if (i + 3 <= n) {
            uint32_t idx = hash_ngram(txt + i, 3) % 20U;
            *(vec + idx) += scale * 0.22f;
        }
        if (i + 5 <= n) {
            uint32_t idx = hash_ngram(txt + i, 5) % 20U;
            *(vec + idx) += scale * 0.30f;
        }
    }
}

fmx_neural_brain_t *fmx_neural_create(void) {
    fmx_neural_brain_t *b = calloc(1, sizeof(*b));
    if (!b) return NULL;

    b->w_ih        = calloc(B_IN * B_HID, sizeof(float));
    b->b_h         = calloc(B_HID, sizeof(float));
    b->w_hg        = calloc(B_HID * B_GRU, sizeof(float));
    b->w_gg        = calloc(B_GRU * B_GRU, sizeof(float));
    b->h_state     = calloc(B_GRU, sizeof(float));
    b->w_go        = calloc(B_GRU * B_OUT, sizeof(float));
    b->b_o         = calloc(B_OUT, sizeof(float));
    b->last_hidden = calloc(B_GRU, sizeof(float));
    b->tool_uses   = calloc(B_OUT, sizeof(uint32_t));

    if (!b->w_ih || !b->b_h || !b->w_hg || !b->w_gg || !b->h_state ||
        !b->w_go || !b->b_o || !b->last_hidden || !b->tool_uses) {
        fmx_neural_destroy(b);
        return NULL;
    }

    for (size_t i = 0; i < B_IN * B_HID; i++) {
        *(b->w_ih + i) = sinf((float)((i + 1U) * 11U)) * 0.28f;
    }
    for (size_t i = 0; i < B_HID * B_GRU; i++) {
        *(b->w_hg + i) = cosf((float)((i + 3U) * 7U)) * 0.25f;
    }
    for (size_t i = 0; i < B_GRU; i++) {
        for (size_t j = 0; j < B_GRU; j++) {
            *(b->w_gg + (i * B_GRU) + j) = (i == j) ? 0.55f : (sinf((float)(i * 19U + j)) * 0.12f);
        }
    }
    for (size_t g = 0; g < B_GRU; g++) {
        for (size_t o = 0; o < B_OUT; o++) {
            *(b->w_go + (g * B_OUT) + o) = ((g % B_OUT) == o) ? 0.50f : (cosf((float)(g + o * 3U)) * 0.15f);
        }
    }
    return b;
}

void fmx_neural_destroy(fmx_neural_brain_t *b) {
    if (!b) return;
    free(b->w_ih); free(b->b_h); free(b->w_hg); free(b->w_gg);
    free(b->h_state); free(b->w_go); free(b->b_o);
    free(b->last_hidden); free(b->tool_uses);
    free(b);
}
static void apply_domain_priors(const char *goal, const char *obs, float *logits) {
    if (goal) {
        if (strcasestr(goal, "puerto") || strcasestr(goal, "port") || strcasestr(goal, "escan") || strcasestr(goal, "scan")) {
            *(logits + 1) += 1.45f; /* nextscan_fast */
            *(logits + 0) += 1.15f; /* nextscan */
        }
        if (strcasestr(goal, "red") || strcasestr(goal, "lan") || strcasestr(goal, "descubr") || strcasestr(goal, "arp")) {
            *(logits + 2) += 1.50f; /* net_discover */
        }
        if (strcasestr(goal, "dns") || strcasestr(goal, "subdom")) {
            *(logits + 3) += 1.45f; /* dns_enum */
            *(logits + 4) += 1.25f; /* dns_audit */
        }
        if (strcasestr(goal, "osint") || strcasestr(goal, "shodan") || strcasestr(goal, "recon")) {
            *(logits + 7) += 1.50f; /* recon_full */
            *(logits + 6) += 1.30f; /* osint_audit */
            *(logits + 5) += 1.20f; /* shodan_recon */
        }
        if (strcasestr(goal, "tls") || strcasestr(goal, "ssl") || strcasestr(goal, "cert")) *(logits + 8) += 1.60f;
        if (strcasestr(goal, "ssh")) *(logits + 9) += 1.60f;
        if (strcasestr(goal, "smb") || strcasestr(goal, "samba")) *(logits + 10) += 1.60f;
        if (strcasestr(goal, "correo") || strcasestr(goal, "mail") || strcasestr(goal, "spf") || strcasestr(goal, "dmarc")) *(logits + 11) += 1.60f;
        if (strcasestr(goal, "sniff") || strcasestr(goal, "trafico") || strcasestr(goal, "pcap")) *(logits + 12) += 1.55f;
        if (strcasestr(goal, "web") || strcasestr(goal, "http") || strcasestr(goal, "ruta") || strcasestr(goal, "api") || strcasestr(goal, "waf")) {
            *(logits + 13) += 1.55f; /* web_audit */
            *(logits + 15) += 1.30f; /* waf_probe */
            *(logits + 14) += 1.25f; /* api_fuzz */
        }
        if (strcasestr(goal, "cve") || strcasestr(goal, "vuln") || strcasestr(goal, "vuls")) {
            *(logits + 16) += 1.55f; /* my_vuls */
            *(logits + 17) += 1.45f; /* cve_lookup */
        }
        if (strcasestr(goal, "auth") || strcasestr(goal, "cred") || strcasestr(goal, "pass")) *(logits + 18) += 1.55f;
        if (strcasestr(goal, "hash")) *(logits + 19) += 1.65f;
        if (strcasestr(goal, "post") || strcasestr(goal, "priv") || strcasestr(goal, "local")) *(logits + 20) += 1.55f;
        if (strcasestr(goal, "scope") || strcasestr(goal, "alcance")) *(logits + 21) += 1.70f;
        if (strcasestr(goal, "plan") || strcasestr(goal, "voi")) *(logits + 22) += 1.65f;
        if (strcasestr(goal, "reporte") || strcasestr(goal, "informe") || strcasestr(goal, "pdf")) *(logits + 24) += 1.65f;
        if (strcasestr(goal, "sarif")) *(logits + 25) += 1.70f;
    }
    if (obs && *obs) {
        if (strstr(obs, ":80") || strstr(obs, ":443") || strstr(obs, ":8080")) {
            *(logits + 13) += 1.35f;
            *(logits + 15) += 1.15f;
        }
        if (strstr(obs, ":22")) *(logits + 9) += 1.35f;
        if (strstr(obs, ":445") || strstr(obs, ":139")) *(logits + 10) += 1.35f;
        if (strcasestr(obs, "cve-")) *(logits + 17) += 1.45f;
    }
}

int fmx_neural_infer_next(fmx_neural_brain_t *b, const char *goal,
                          const char *last_observation, const fmx_skill_t *skill,
                          fmx_shm_handle_t *shm, fmx_neural_decision_t *out_dec) {
    if (!b || !out_dec) return -1;
    memset(out_dec, 0, sizeof(*out_dec));

    float *in_v     = calloc(B_IN, sizeof(float));
    float *hid_v    = calloc(B_HID, sizeof(float));
    float *next_gru = calloc(B_GRU, sizeof(float));
    float *logits   = calloc(B_OUT, sizeof(float));
    if (!in_v || !hid_v || !next_gru || !logits) {
        free(in_v); free(hid_v); free(next_gru); free(logits);
        return -1;
    }

    encode_text_features(goal, in_v, 1.0f);
    encode_text_features(last_observation, in_v, 0.85f);
    for (size_t i = 0; i < 20U; i++) *(in_v + i) = tanhf(*(in_v + i));

    /* Acoplamiento con neuronas Hebbianas de la SHM */
    fmx_cognitive_state_t cog;
    memset(&cog, 0, sizeof(cog));
    bool has_cog = (shm && fmx_shm_get_cognitive_state(shm, &cog) == 0);
    if (has_cog) {
        *(in_v + 20) = cog.threat_score / 100.0f;
        *(in_v + 21) = cog.breach_probability;
        *(in_v + 22) = cog.synaptic_energy;
        *(in_v + 23) = (float)cog.active_neurons / 24.0f;
        if (cog.dominant_vector >= 0 && cog.dominant_vector < 6) {
            *(in_v + 24 + (size_t)cog.dominant_vector) = 1.0f;
        }
    }
    *(in_v + 30) = tanhf((float)b->step_count / 8.0f);
    *(in_v + 31) = (last_observation && *last_observation) ? 1.0f : 0.0f;

    /* Capa 1: Asociativa Swish */
    for (size_t h = 0; h < B_HID; h++) {
        float acc = *(b->b_h + h);
        for (size_t i = 0; i < B_IN; i++) acc += (*(in_v + i)) * (*(b->w_ih + (i * B_HID) + h));
        *(hid_v + h) = swish(acc);
    }

    /* Capa 2: Recurrente con compuerta de actualizacion GRU */
    for (size_t g = 0; g < B_GRU; g++) {
        float x_proj = 0.0f;
        for (size_t h = 0; h < B_HID; h++) x_proj += (*(hid_v + h)) * (*(b->w_hg + (h * B_GRU) + g));
        float h_proj = 0.0f;
        for (size_t j = 0; j < B_GRU; j++) h_proj += (*(b->h_state + j)) * (*(b->w_gg + (j * B_GRU) + g));
        float z_gate = sigmoidf(x_proj + h_proj);
        float cand   = tanhf(x_proj + 0.5f * h_proj);
        float ng     = (1.0f - z_gate) * (*(b->h_state + g)) + z_gate * cand;
        *(next_gru + g) = ng;
        *(b->last_hidden + g) = ng;
    }
    memcpy(b->h_state, next_gru, B_GRU * sizeof(float));

    /* Capa 3: Proyeccion a 26 herramientas + priores de dominio */
    for (size_t o = 0; o < B_OUT; o++) {
        float z = *(b->b_o + o);
        for (size_t g = 0; g < B_GRU; g++) z += (*(next_gru + g)) * (*(b->w_go + (g * B_OUT) + o));
        *(logits + o) = z;
    }
    apply_domain_priors(goal, last_observation, logits);

    if (has_cog) {
        if (cog.dominant_vector == 1) *(logits + 20) += 0.9f; /* post_audit */
        if (cog.dominant_vector == 2) *(logits + 8)  += 0.9f; /* tls_audit */
        if (cog.dominant_vector == 3) *(logits + 10) += 0.9f; /* smb_audit */
        if (cog.dominant_vector == 4) *(logits + 13) += 0.9f; /* web_audit */
        if (cog.dominant_vector == 5) *(logits + 17) += 1.1f; /* cve_lookup */
    }

    /* Seleccion con restriccion de skill y penalizacion de repeticion */
    int best_idx = -1;
    float best_score = -1e9f;
    float sum_exp = 0.0f;

    for (size_t o = 0; o < B_OUT; o++) {
        const char *tname = *(g_tool_catalog + o);
        if (skill && !fmx_skill_allows_tool(skill, tname)) continue;
        float penalty = (float)(*(b->tool_uses + o)) * 2.25f;
        float eff = *(logits + o) - penalty;
        if (eff > best_score) { best_score = eff; best_idx = (int)o; }
        sum_exp += expf(eff > 12.0f ? 12.0f : (eff < -12.0f ? -12.0f : eff));
    }

    if (best_idx < 0) best_idx = 0;
    *(b->tool_uses + best_idx) += 1U;
    b->step_count++;

    float conf = (sum_exp > 0.0f) ? (expf(best_score > 12.0f ? 12.0f : best_score) / sum_exp) : 0.5f;
    if (conf < 0.15f) conf = 0.15f;
    if (conf > 0.99f) conf = 0.99f;

    out_dec->tool_index   = best_idx;
    out_dec->tool_name    = strdup(*(g_tool_catalog + best_idx));
    out_dec->confidence   = conf;
    out_dec->expected_voi = conf * (has_cog ? (1.0f + cog.breach_probability) : 1.0f);

    char *rat = calloc(256, 1);
    if (rat) {
        snprintf(rat, 256, "GRU step=%llu vector=%s threat=%.1f%% conf=%.1f%%",
                 (unsigned long long)b->step_count,
                 (has_cog && cog.vector_label) ? cog.vector_label : "INIT",
                 has_cog ? cog.threat_score : 0.0f,
                 conf * 100.0f);
        out_dec->rationale = rat;
    }

    if (has_cog) fmx_cognitive_state_free(&cog);
    free(in_v); free(hid_v); free(next_gru); free(logits);
    return 0;
}

void fmx_neural_reinforce(fmx_neural_brain_t *b, int tool_index, float reward) {
    if (!b || tool_index < 0 || tool_index >= (int)B_OUT) return;
    const float lr = 0.04f;
    float clamped = (reward > 1.0f) ? 1.0f : ((reward < -1.0f) ? -1.0f : reward);
    for (size_t g = 0; g < B_GRU; g++) {
        float *w = b->w_go + (g * B_OUT) + (size_t)tool_index;
        *w += lr * clamped * (*(b->last_hidden + g));
        if (*w > 2.0f) *w = 2.0f;
        if (*w < -2.0f) *w = -2.0f;
    }
    *(b->b_o + tool_index) += lr * clamped * 0.5f;
}

void fmx_neural_decision_free(fmx_neural_decision_t *dec) {
    if (!dec) return;
    free(dec->tool_name);
    free(dec->rationale);
    memset(dec, 0, sizeof(*dec));
}
