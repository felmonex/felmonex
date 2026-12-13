#include "felmonex/governance.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FMX_SHM_MAGIC 0x464D5834U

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
} shm_header_t;

#define SLOT_STRIDE     1024U
#define TARGET_OFF      (sizeof(shm_header_t))
#define META_OFF        (TARGET_OFF + 256U)
#define SLOTS_OFF       (META_OFF + (FMX_MAX_FINDINGS * sizeof(slot_meta_t)))
#define TOTAL_SHM_SIZE  (SLOTS_OFF + (FMX_MAX_FINDINGS * SLOT_STRIDE))

static uint64_t fnv1a_64(const char *a, const char *b, const char *c) {
    uint64_t h = 14695981039346656037ULL;
    const char *parts[3] = { a ? a : "", b ? b : "", c ? c : "" };
    for (int p = 0; p < 3; p++) {
        const char *s = parts[p];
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
    if (rc == ENOTRECOVERABLE) {
        fprintf(stderr, "[FMX_SHM] FATAL: mutex no recuperable. Reinicia el shm.\n");
    }
    return rc;
}

int fmx_shm_init(fmx_shm_handle_t *handle, bool create) {
    if (!handle) return -1;
    memset(handle, 0, sizeof(*handle));
    handle->fd = -1;
    handle->is_owner = create;

    char *name = calloc(64, 1);
    if (!name) return -1;
    snprintf(name, 64, "/felmonex_shm_%u", (unsigned int)geteuid());
    handle->shm_name = name;

    bool did_create = create;
    handle->fd = create ? shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600) : shm_open(name, O_RDWR, 0600);
    if (handle->fd < 0 && create && errno == EEXIST) { did_create = false; handle->is_owner = false; handle->fd = shm_open(name, O_RDWR, 0600); }
    if (handle->fd < 0) { free(name); handle->shm_name = NULL; return -1; }

    if (did_create) {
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

    if (did_create) {
        memset(map, 0, TOTAL_SHM_SIZE);
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
        pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
        pthread_mutex_init(&hdr->mtx, &attr);
        pthread_mutexattr_destroy(&attr);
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

int fmx_shm_add_report_sev(fmx_shm_handle_t *handle, const char *module_name,
                           const char *tool, const char *target,
                           const char *detail, fmx_risk_t severity) {
    if (!handle || !handle->ctx || !detail) return -1;
    shm_header_t *hdr = (shm_header_t *)handle->ctx;
    if (hdr->magic != FMX_SHM_MAGIC || lock_robust(hdr) != 0) return -1;

    const char *eff_tool = tool ? tool : "core";
    const char *eff_tgt  = target ? target : ((const char *)handle->ctx + TARGET_OFF);
    uint64_t fp = fnv1a_64(eff_tool, eff_tgt, detail);
    uint64_t now = (uint64_t)time(NULL);
    slot_meta_t *metas = (slot_meta_t *)((char *)handle->ctx + META_OFF);

    hdr->total_events++;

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
    snprintf(slot + 0,   64,  "%s", module_name ? module_name : "core");
    snprintf(slot + 64,  64,  "%s", eff_tool);
    snprintf(slot + 128, 128, "%s", eff_tgt);
    snprintf(slot + 256, SLOT_STRIDE - 256, "%s", detail);

    hdr->write_cursor++;
    if (hdr->finding_count < FMX_MAX_FINDINGS) hdr->finding_count++;
    pthread_mutex_unlock(&hdr->mtx);
    return 0;
}

int fmx_shm_add_report(fmx_shm_handle_t *handle, const char *module_name,
                       const char *tool, const char *target, const char *detail) {
    return fmx_shm_add_report_sev(handle, module_name, tool, target, detail, FMX_RISK_LOW);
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
        dst->module_name = strdup(slot + 0);
        dst->tool        = strdup(slot + 64);
        dst->target      = strdup(tgt);
        dst->detail      = strdup(slot + 256);
        if (!dst->module_name || !dst->tool || !dst->target || !dst->detail) {
            free(dst->module_name); free(dst->tool); free(dst->target); free(dst->detail);
            memset(dst, 0, sizeof(*dst));
            break;
        }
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

void fmx_shm_free_findings(fmx_finding_t *items, size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; i++) {
        fmx_finding_t *it = items + i;
        free(it->module_name);
        free(it->tool);
        free(it->target);
        free(it->detail);
    }
    memset(items, 0, count * sizeof(*items));
}

void fmx_shm_destroy(fmx_shm_handle_t *handle) {
    if (!handle) return;
    if (handle->ctx && handle->ctx != MAP_FAILED) {
        munmap(handle->ctx, TOTAL_SHM_SIZE);
    }
    if (handle->fd >= 0) close(handle->fd);
    if (handle->is_owner && handle->shm_name) {
        shm_unlink(handle->shm_name);
    }
    free(handle->shm_name);
    memset(handle, 0, sizeof(*handle));
    handle->fd = -1;
}
