#include "felmonex/governance.h"
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FMX_SHM_MAGIC 0x464D5833U
#define NN_IN  16U
#define NN_HID 24U
#define NN_OUT 6U

typedef struct {
    fmx_risk_t severity;
    uint32_t   hit_count;
    uint64_t   first_seen;
    uint64_t   last_seen;
    uint64_t   fingerprint;
} slot_meta_t;

typedef struct {
    uint32_t        magic;
    pthread_mutex_t mtx;
    bool            active_scan;
    size_t          finding_count;
    size_t          write_cursor;
    uint64_t        total_events;
    uint32_t        recovered_crashes;
    uint64_t        hebbian_updates;
    float           threat_score;
    float           breach_prob;
    float           synaptic_energy;
    uint32_t        active_neurons;
    int             dominant_vector;
} shm_header_t;

/* Layout lineal puro sin arrays fijos [] */
#define SLOT_STRIDE     1024U
#define TARGET_OFF      (sizeof(shm_header_t))
#define SENSOR_OFF      (TARGET_OFF + 256U)
#define HIDDEN_OFF      (SENSOR_OFF + (NN_IN * sizeof(float)))
#define W_IH_OFF        (HIDDEN_OFF + (NN_HID * sizeof(float)))
#define W_HO_OFF        (W_IH_OFF + (NN_IN * NN_HID * sizeof(float)))
#define OUT_OFF         (W_HO_OFF + (NN_HID * NN_OUT * sizeof(float)))
#define META_OFF        (OUT_OFF + (NN_OUT * sizeof(float)))
#define SLOTS_OFF       (META_OFF + (FMX_MAX_FINDINGS * sizeof(slot_meta_t)))
#define TOTAL_SHM_SIZE  (SLOTS_OFF + (FMX_MAX_FINDINGS * SLOT_STRIDE))

static uint64_t fnv1a_64(const char *a, const char *b, const char *c) {
    uint64_t h = 14695981039346656037ULL;
    const char *parts = a ? a : "";
    for (int p = 0; p < 3; p++) {
        const char *s = (p == 0) ? parts : ((p == 1) ? (b ? b : "") : (c ? c : ""));
        while (*s) {
            h ^= (uint8_t)(*s++);
            h *= 1099511628211ULL;
        }
        h ^= 0xFFU;
        h *= 1099511628211ULL;
    }
    return h;
}

static int lock_robust(shm_header_t *hdr) {
    int rc = pthread_mutex_lock(&hdr->mtx);
    if (rc == EOWNERDEAD) {
        (void)pthread_mutex_consistent(&hdr->mtx);
        hdr->recovered_crashes++;
        return 0;
    }
    return rc;
}

static void init_neural_weights(void *base) {
    float *w_ih = (float *)((char *)base + W_IH_OFF);
    float *w_ho = (float *)((char *)base + W_HO_OFF);
    for (size_t i = 0; i < NN_IN; i++) {
        for (size_t h = 0; h < NN_HID; h++) {
            float seed = sinf((float)((i + 1U) * 7U + (h + 1U) * 13U)) * 0.35f;
            *(w_ih + (i * NN_HID) + h) = seed;
        }
    }
    for (size_t h = 0; h < NN_HID; h++) {
        for (size_t o = 0; o < NN_OUT; o++) {
            float base_w = ((h % NN_OUT) == o) ? 0.45f : (cosf((float)(h + o * 5U)) * 0.18f);
            *(w_ho + (h * NN_OUT) + o) = base_w;
        }
    }
}

static void neural_step_and_learn(void *base, const char *tool, const char *detail, fmx_risk_t sev) {
    shm_header_t *hdr = (shm_header_t *)base;
    float *in_v  = (float *)((char *)base + SENSOR_OFF);
    float *hid_v = (float *)((char *)base + HIDDEN_OFF);
    float *w_ih  = (float *)((char *)base + W_IH_OFF);
    float *w_ho  = (float *)((char *)base + W_HO_OFF);
    float *out_v = (float *)((char *)base + OUT_OFF);

    /* Decaimiento temporal de memoria sensorial */
    for (size_t i = 0; i < NN_IN; i++) *(in_v + i) *= 0.92f;

    /* Excitacion sensorial por dominio y hallazgo */
    if (tool) {
        if (strstr(tool, "scan") || strstr(tool, "discover")) *(in_v + 0) += 0.35f;
        if (strstr(tool, "web") || strstr(tool, "fuzz") || strstr(tool, "waf")) *(in_v + 1) += 0.45f;
        if (strstr(tool, "tls") || strstr(tool, "ssh") || strstr(tool, "hash")) *(in_v + 2) += 0.45f;
        if (strstr(tool, "smb") || strstr(tool, "auth") || strstr(tool, "post")) *(in_v + 3) += 0.50f;
        if (strstr(tool, "cve") || strstr(tool, "vuls")) *(in_v + 4) += 0.55f;
        if (strstr(tool, "osint") || strstr(tool, "dns") || strstr(tool, "shodan")) *(in_v + 5) += 0.30f;
    }
    if (detail) {
        if (strcasestr(detail, "open") || strcasestr(detail, "abierto")) *(in_v + 6) += 0.25f;
        if (strcasestr(detail, "cve-") || strcasestr(detail, "vuln")) *(in_v + 7) += 0.60f;
        if (strcasestr(detail, "password") || strcasestr(detail, "secret") || strcasestr(detail, ".env") || strcasestr(detail, "key")) *(in_v + 8) += 0.75f;
        if (strcasestr(detail, "tlsv1.0") || strcasestr(detail, "weak") || strcasestr(detail, "md5") || strcasestr(detail, "smbv1")) *(in_v + 9) += 0.55f;
        if (strcasestr(detail, "admin") || strcasestr(detail, "root") || strcasestr(detail, "rce") || strcasestr(detail, "exec")) *(in_v + 10) += 0.80f;
        if (strcasestr(detail, "no waf") || strcasestr(detail, "sin waf") || strcasestr(detail, "bypass")) *(in_v + 11) += 0.45f;
    }
    if (sev == FMX_RISK_MEDIUM)   *(in_v + 12) += 0.40f;
    if (sev == FMX_RISK_HIGH)     *(in_v + 13) += 0.70f;
    if (sev == FMX_RISK_CRITICAL) *(in_v + 14) += 1.00f;
    *(in_v + 15) = tanhf((float)hdr->finding_count / 32.0f);

    for (size_t i = 0; i < NN_IN; i++) {
        if (*(in_v + i) > 1.5f) *(in_v + i) = 1.5f;
    }

    /* Propagacion hacia capa oculta (Leaky-ReLU) + Aprendizaje Hebbiano */
    float energy = 0.0f;
    uint32_t active = 0;
    const float lr = 0.015f;

    for (size_t h = 0; h < NN_HID; h++) {
        float sum = 0.0f;
        for (size_t i = 0; i < NN_IN; i++) {
            sum += (*(in_v + i)) * (*(w_ih + (i * NN_HID) + h));
        }
        float act = (sum > 0.0f) ? tanhf(sum) : (0.05f * sum);
        *(hid_v + h) = act;
        if (act > 0.25f) { active++; energy += act; }

        /* Regla de Oja (Hebbian normalized learning) */
        for (size_t i = 0; i < NN_IN; i++) {
            float *w = w_ih + (i * NN_HID) + h;
            *w += lr * act * ((*(in_v + i)) - act * (*w));
            if (*w > 1.5f) *w = 1.5f;
            if (*w < -1.5f) *w = -1.5f;
        }
    }

    /* Capa de decision (6 vectores tacticos) */
    int best_idx = 0;
    float best_val = -1e9f;
    float sum_exp = 0.0f;

    for (size_t o = 0; o < NN_OUT; o++) {
        float z = 0.0f;
        for (size_t h = 0; h < NN_HID; h++) {
            z += (*(hid_v + h)) * (*(w_ho + (h * NN_OUT) + o));
        }
        *(out_v + o) = z;
        if (z > best_val) { best_val = z; best_idx = (int)o; }
        sum_exp += expf(z > 10.0f ? 10.0f : z);
    }

    float max_prob = (sum_exp > 0.0f) ? (expf(best_val > 10.0f ? 10.0f : best_val) / sum_exp) : 0.0f;
    float sev_boost = (sev == FMX_RISK_CRITICAL) ? 0.30f : ((sev == FMX_RISK_HIGH) ? 0.15f : 0.0f);
    float prob = 1.0f / (1.0f + expf(-(energy * 0.35f + sev_boost * 4.0f - 1.2f)));

    hdr->synaptic_energy = (NN_HID > 0) ? (energy / (float)NN_HID) : 0.0f;
    hdr->active_neurons  = active;
    hdr->dominant_vector = best_idx;
    hdr->breach_prob     = (prob > max_prob) ? prob : max_prob;
    hdr->threat_score    = hdr->breach_prob * 100.0f;
    hdr->hebbian_updates++;
}
int fmx_shm_init(fmx_shm_handle_t *handle, bool create) {
    if (!handle) return -1;
    memset(handle, 0, sizeof(*handle));
    handle->fd = -1;
    handle->is_owner = create;

    char *name = calloc(64, 1);
    if (!name) return -1;
    snprintf(name, 64, "/felmonex_cog_%u", (unsigned int)geteuid());
    handle->shm_name = name;

    int flags = create ? (O_CREAT | O_RDWR) : O_RDWR;
    handle->fd = shm_open(name, flags, 0600);
    if (handle->fd < 0) { free(name); handle->shm_name = NULL; return -1; }

    if (create) {
        if (ftruncate(handle->fd, (off_t)TOTAL_SHM_SIZE) < 0) {
            close(handle->fd); shm_unlink(name); free(name); return -1;
        }
    } else {
        struct stat st;
        if (fstat(handle->fd, &st) != 0 || (size_t)st.st_size < TOTAL_SHM_SIZE) {
            close(handle->fd); free(name); return -1;
        }
    }

    void *map = mmap(NULL, TOTAL_SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, handle->fd, 0);
    if (map == MAP_FAILED) {
        close(handle->fd);
        if (create) shm_unlink(name);
        free(name);
        return -1;
    }
    handle->ctx = map;
    shm_header_t *hdr = (shm_header_t *)map;

    if (create) {
        memset(map, 0, TOTAL_SHM_SIZE);
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
        pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
        pthread_mutex_init(&hdr->mtx, &attr);
        pthread_mutexattr_destroy(&attr);
        init_neural_weights(map);
        hdr->magic = FMX_SHM_MAGIC;
    } else if (hdr->magic != FMX_SHM_MAGIC) {
        munmap(map, TOTAL_SHM_SIZE);
        close(handle->fd);
        free(name);
        memset(handle, 0, sizeof(*handle));
        return -2;
    }
    return 0;
}

int fmx_shm_set_target(fmx_shm_handle_t *handle, const char *target) {
    if (!handle || !handle->ctx || !target) return -1;
    shm_header_t *hdr = (shm_header_t *)handle->ctx;
    if (hdr->magic != FMX_SHM_MAGIC || lock_robust(hdr) != 0) return -1;
    snprintf((char *)handle->ctx + TARGET_OFF, 256, "%s", target);
    pthread_mutex_unlock(&hdr->mtx);
    return 0;
}

int fmx_shm_add_report_sev(fmx_shm_handle_t *handle, const char *worker_agent,
                           const char *tool, const char *target,
                           const char *detail, fmx_risk_t severity) {
    if (!handle || !handle->ctx || !detail) return -1;
    shm_header_t *hdr = (shm_header_t *)handle->ctx;
    if (hdr->magic != FMX_SHM_MAGIC || lock_robust(hdr) != 0) return -1;

    const char *eff_tool = tool ? tool : "native";
    const char *eff_tgt  = target ? target : ((const char *)handle->ctx + TARGET_OFF);
    uint64_t fp = fnv1a_64(eff_tool, eff_tgt, detail);
    uint64_t now = (uint64_t)time(NULL);
    slot_meta_t *metas = (slot_meta_t *)((char *)handle->ctx + META_OFF);

    hdr->total_events++;
    neural_step_and_learn(handle->ctx, eff_tool, detail, severity);

    for (size_t i = 0; i < hdr->finding_count; i++) {
        slot_meta_t *m = metas + i;
        if (m->fingerprint == fp) {
            m->hit_count++;
            m->last_seen = now;
            if (severity > m->severity && severity < FMX_RISK_UNKNOWN) m->severity = severity;
            pthread_mutex_unlock(&hdr->mtx);
            return 1;
        }
    }

    size_t idx = hdr->write_cursor % FMX_MAX_FINDINGS;
    slot_meta_t *m = metas + idx;
    m->severity    = severity;
    m->hit_count   = 1;
    m->first_seen  = now;
    m->last_seen   = now;
    m->fingerprint = fp;

    char *slot = (char *)handle->ctx + SLOTS_OFF + (idx * SLOT_STRIDE);
    snprintf(slot + 0,   64,  "%s", worker_agent ? worker_agent : "core");
    snprintf(slot + 64,  64,  "%s", eff_tool);
    snprintf(slot + 128, 128, "%s", eff_tgt);
    snprintf(slot + 256, 768, "%s", detail);

    hdr->write_cursor++;
    if (hdr->finding_count < FMX_MAX_FINDINGS) hdr->finding_count++;
    pthread_mutex_unlock(&hdr->mtx);
    return 0;
}

int fmx_shm_add_report(fmx_shm_handle_t *handle, const char *worker_agent,
                       const char *tool, const char *target, const char *detail) {
    return fmx_shm_add_report_sev(handle, worker_agent, tool, target, detail, FMX_RISK_LOW);
}

size_t fmx_shm_query_findings(fmx_shm_handle_t *handle, const char *target_filter,
                              fmx_risk_t min_severity, fmx_finding_t *out_buffer, size_t max_items) {
    if (!handle || !handle->ctx || !out_buffer || max_items == 0) return 0;
    shm_header_t *hdr = (shm_header_t *)handle->ctx;
    if (hdr->magic != FMX_SHM_MAGIC || lock_robust(hdr) != 0) return 0;

    const slot_meta_t *metas = (const slot_meta_t *)((const char *)handle->ctx + META_OFF);
    size_t out_n = 0;

    for (size_t i = 0; i < hdr->finding_count && out_n < max_items; i++) {
        const slot_meta_t *m = metas + i;
        if (m->severity < min_severity) continue;
        const char *slot = (const char *)handle->ctx + SLOTS_OFF + (i * SLOT_STRIDE);
        const char *tgt = slot + 128;
        if (target_filter && *target_filter && strcmp(tgt, target_filter) != 0) continue;

        fmx_finding_t *dst = out_buffer + out_n;
        dst->worker_agent = strdup(slot + 0);
        dst->tool         = strdup(slot + 64);
        dst->target       = strdup(tgt);
        dst->detail       = strdup(slot + 256);
        dst->severity     = m->severity;
        dst->hit_count    = m->hit_count;
        dst->first_seen   = m->first_seen;
        dst->last_seen    = m->last_seen;
        dst->fingerprint  = m->fingerprint;
        out_n++;
    }
    pthread_mutex_unlock(&hdr->mtx);
    return out_n;
}

int fmx_shm_get_stats(fmx_shm_handle_t *handle, fmx_shm_stats_t *out_stats) {
    if (!handle || !handle->ctx || !out_stats) return -1;
    shm_header_t *hdr = (shm_header_t *)handle->ctx;
    if (hdr->magic != FMX_SHM_MAGIC || lock_robust(hdr) != 0) return -1;
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->total_events      = hdr->total_events;
    out_stats->unique_findings   = hdr->finding_count;
    out_stats->recovered_crashes = hdr->recovered_crashes;
    out_stats->active_scan       = hdr->active_scan;

    const slot_meta_t *metas = (const slot_meta_t *)((const char *)handle->ctx + META_OFF);
    for (size_t i = 0; i < hdr->finding_count; i++) {
        if ((metas + i)->severity == FMX_RISK_CRITICAL) out_stats->critical_count++;
        else if ((metas + i)->severity == FMX_RISK_HIGH) out_stats->high_count++;
    }
    pthread_mutex_unlock(&hdr->mtx);
    return 0;
}

int fmx_shm_get_cognitive_state(fmx_shm_handle_t *handle, fmx_cognitive_state_t *out_cog) {
    if (!handle || !handle->ctx || !out_cog) return -1;
    shm_header_t *hdr = (shm_header_t *)handle->ctx;
    if (hdr->magic != FMX_SHM_MAGIC || lock_robust(hdr) != 0) return -1;

    static const char *labels[] = {
        "RECON_SURFACE", "CREDENTIAL_EXPOSURE", "CRYPTO_WEAKNESS",
        "LATERAL_MOVEMENT", "WEB_EXPLOITATION", "CRITICAL_COMPROMISE"
    };
    static const char *actions[] = {
        "Ejecutar recon_full y enumeracion de servicios activos",
        "Auditar credenciales, secretos .env y permisos SSH con post_audit",
        "Verificar cifrados debiles y certificados con tls_audit y ssh_audit",
        "Inspeccionar SMB Signing y sesiones activas con smb_audit y auth_audit",
        "Lanzar web_audit, waf_probe y api_fuzz sobre rutas expuestas",
        "Correlacionar CVEs criticos con cve_lookup y generar reporte SARIF"
    };

    int v = hdr->dominant_vector;
    if (v < 0 || v >= 6) v = 0;

    out_cog->threat_score       = hdr->threat_score;
    out_cog->breach_probability = hdr->breach_prob;
    out_cog->synaptic_energy    = hdr->synaptic_energy;
    out_cog->active_neurons     = hdr->active_neurons;
    out_cog->hebbian_updates    = hdr->hebbian_updates;
    out_cog->dominant_vector    = v;
    out_cog->vector_label       = strdup(*(labels + v));
    out_cog->recommended_action = strdup(*(actions + v));

    pthread_mutex_unlock(&hdr->mtx);
    return 0;
}

void fmx_cognitive_state_free(fmx_cognitive_state_t *cog) {
    if (!cog) return;
    free(cog->vector_label);
    free(cog->recommended_action);
    memset(cog, 0, sizeof(*cog));
}

void fmx_shm_free_findings(fmx_finding_t *items, size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; i++) {
        fmx_finding_t *it = items + i;
        free(it->worker_agent);
        free(it->tool);
        free(it->target);
        free(it->detail);
    }
}

void fmx_shm_destroy(fmx_shm_handle_t *handle) {
    if (!handle) return;
    if (handle->ctx && handle->ctx != MAP_FAILED) {
        if (handle->is_owner) {
            shm_header_t *hdr = (shm_header_t *)handle->ctx;
            if (hdr->magic == FMX_SHM_MAGIC) pthread_mutex_destroy(&hdr->mtx);
        }
        munmap(handle->ctx, TOTAL_SHM_SIZE);
    }
    if (handle->fd >= 0) close(handle->fd);
    if (handle->is_owner && handle->shm_name) shm_unlink(handle->shm_name);
    free(handle->shm_name);
    memset(handle, 0, sizeof(*handle));
    handle->fd = -1;
}
