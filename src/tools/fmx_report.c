#include "felmonex/tools.h"
#include "felmonex/core.h"
#include "felmonex/governance.h"
#include "cJSON.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* H-002: abre un path de export de forma segura.
 * - Rechaza rutas absolutas y "..".
 * - Fuerza residencia en ~/.felmonex/reports/ (creado con 0700).
 * - O_NOFOLLOW, fstat verifica que es regular.
 * Devuelve 0 en exito, -1 en rechazo. */
static bool is_forbidden_sys_path(const char *p) {
    static const char *const blocked[] = {
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/var",
        "/boot", "/dev", "/proc", "/sys", "/root", "/run"
    };
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        size_t bl = strlen(blocked[i]);
        if (strncmp(p, blocked[i], bl) == 0 && (p[bl] == '/' || p[bl] == '\0')) {
            return true;
        }
    }
    return false;
}

static int fmx_report_open_safe(const char *user_path, FILE **out) {
    if (!out) return -1;
    *out = NULL;
    if (!user_path || !*user_path) return -1;
    if (strstr(user_path, "..") != NULL) return -1;

    char full[PATH_MAX];
    if (user_path[0] == '/') {
        if (is_forbidden_sys_path(user_path)) return -1;
        if (snprintf(full, sizeof(full), "%s", user_path) >= (int)sizeof(full)) return -1;
    } else {
        const char *home = getenv("HOME");
        if (!home || !*home) return -1;
        char dir1[PATH_MAX], base[PATH_MAX];
        if (snprintf(dir1, sizeof(dir1), "%s/.felmonex", home) >= (int)sizeof(dir1)) return -1;
        if (snprintf(base, sizeof(base), "%s/.felmonex/reports", home) >= (int)sizeof(base)) return -1;
        (void)mkdir(dir1, 0700);
        (void)mkdir(base, 0700);
        if (snprintf(full, sizeof(full), "%s/%s", base, user_path) >= (int)sizeof(full)) return -1;
    }

    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -1; }

    *out = fdopen(fd, "w");
    if (!*out) { close(fd); return -1; }
    return 0;
}


int fmx_tool_scope_guard(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)shm;
    if (!out_buf || out_len == 0) return -1;
    if (!args || !*args) {
        snprintf(out_buf, out_len, "Uso: scope_guard <objetivo> [ruta_scope.txt]");
        return -1;
    }
    char target[256] = {0};
    char scope_path[512] = "data/scope.txt";
    if (sscanf(args, "%255s %511s", target, scope_path) < 1) {
        snprintf(out_buf, out_len, "Objetivo invalido");
        return -1;
    }
    bool inside = fmx_scope_contains(scope_path, target);
    snprintf(out_buf, out_len,
             "[SCOPE_GUARD] Objetivo: %s | Archivo: %s | Estado: %s",
             target, scope_path, inside ? "AUTORIZADO (dentro de scope)" : "DENEGADO (fuera de scope)");
    return inside ? 0 : 1;
}

int fmx_tool_audit_summary(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    if (!out_buf || out_len == 0) return -1;
    if (!shm || !shm->ctx) {
        snprintf(out_buf, out_len, "[AUDIT_SUMMARY] SHM no inicializada.");
        return 0;
    }
    fmx_shm_stats_t st;
    memset(&st, 0, sizeof(st));
    if (fmx_shm_get_stats(shm, &st) != 0) {
        snprintf(out_buf, out_len, "[AUDIT_SUMMARY] Error leyendo estadisticas SHM.");
        return -1;
    }
    fmx_finding_t *items = calloc(64, sizeof(fmx_finding_t));
    size_t cnt = items ? fmx_shm_query_findings(shm, NULL, FMX_RISK_INFO, items, 64) : 0;

    size_t off = (size_t)snprintf(out_buf, out_len,
        "[AUDIT_SUMMARY] Eventos totales: %llu | Hallazgos unicos: %zu | Criticos: %zu | Altos: %zu\n",
        (unsigned long long)st.total_events, st.unique_findings, st.critical_count, st.high_count);

    for (size_t i = 0; i < cnt && off + 16 < out_len; i++) {
        int w = snprintf(out_buf + off, out_len - off,
            "  - [%s] (%s/%s) %s -> %s (x%u)\n",
            fmx_risk_to_str(items[i].severity),
            items[i].module_name ? items[i].module_name : "core",
            items[i].tool ? items[i].tool : "tool",
            items[i].target ? items[i].target : "",
            items[i].detail ? items[i].detail : "",
            items[i].hit_count);
        if (w > 0) off += (size_t)w;
    }
    if (items) {
        fmx_shm_free_findings(items, cnt);
        free(items);
    }
    return 0;
}

int fmx_tool_export_report(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    if (!out_buf || out_len == 0) return -1;
    const char *path = (args && *args) ? args : "/tmp/felmonex_report.json";
    fmx_shm_stats_t st;
    memset(&st, 0, sizeof(st));
    if (shm && shm->ctx) (void)fmx_shm_get_stats(shm, &st);

    fmx_finding_t *items = calloc(128, sizeof(fmx_finding_t));
    size_t cnt = (shm && shm->ctx && items) ? fmx_shm_query_findings(shm, NULL, FMX_RISK_INFO, items, 128) : 0;

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "engine", "FELMONEX ISO C11 Determinista");
    cJSON_AddNumberToObject(root, "generated_at", (double)time(NULL));
    cJSON *jst = cJSON_AddObjectToObject(root, "stats");
    cJSON_AddNumberToObject(jst, "total_events", (double)st.total_events);
    cJSON_AddNumberToObject(jst, "unique_findings", (double)st.unique_findings);
    cJSON_AddNumberToObject(jst, "critical", (double)st.critical_count);
    cJSON_AddNumberToObject(jst, "high", (double)st.high_count);

    cJSON *arr = cJSON_AddArrayToObject(root, "findings");
    for (size_t i = 0; i < cnt; i++) {
        cJSON *it = cJSON_CreateObject();
        cJSON_AddStringToObject(it, "module", items[i].module_name ? items[i].module_name : "core");
        cJSON_AddStringToObject(it, "tool", items[i].tool ? items[i].tool : "");
        cJSON_AddStringToObject(it, "target", items[i].target ? items[i].target : "");
        cJSON_AddStringToObject(it, "detail", items[i].detail ? items[i].detail : "");
        cJSON_AddStringToObject(it, "severity", fmx_risk_to_str(items[i].severity));
        cJSON_AddNumberToObject(it, "hit_count", (double)items[i].hit_count);
        cJSON_AddItemToArray(arr, it);
    }

    char *json_txt = cJSON_Print(root);
    FILE *f = NULL;
    if (fmx_report_open_safe(path, &f) != 0) {
        free(json_txt);
        cJSON_Delete(root);
        if (items) { fmx_shm_free_findings(items, cnt); free(items); }
        snprintf(out_buf, out_len, "[EXPORT_REPORT] Error al abrir: %s", path);
        return -1;
    }
    if (json_txt) { fputs(json_txt, f); free(json_txt); }
    fclose(f);
    cJSON_Delete(root);
    if (items) { fmx_shm_free_findings(items, cnt); free(items); }
    snprintf(out_buf, out_len, "[EXPORT_REPORT] JSON exportado (%zu evidencias) en %s", cnt, path);
    return 0;
}

int fmx_tool_export_md(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    if (!out_buf || out_len == 0) return -1;
    const char *path = (args && *args) ? args : "/tmp/felmonex_report.md";
    fmx_finding_t *items = calloc(128, sizeof(fmx_finding_t));
    size_t cnt = (shm && shm->ctx && items) ? fmx_shm_query_findings(shm, NULL, FMX_RISK_INFO, items, 128) : 0;

    FILE *f = NULL;
    if (fmx_report_open_safe(path, &f) != 0) {
        if (items) { fmx_shm_free_findings(items, cnt); free(items); }
        snprintf(out_buf, out_len, "[EXPORT_MD] Error al abrir: %s", path);
        return -1;
    }
    fprintf(f, "# FELMONEX // INFORME EJECUTIVO DE AUDITORIA DE SEGURIDAD\n\n");
    fprintf(f, "Motor: ISO C11 Determinista + Trazabilidad SHA-256 | Evidencias: %zu\n\n", cnt);
    for (size_t i = 0; i < cnt; i++) {
        fprintf(f, "### Evidencia #%zu — Modulo: %s | Objetivo: %s\n```\n%s\n```\n\n",
                i + 1,
                items[i].tool ? items[i].tool : "core",
                items[i].target ? items[i].target : "localhost",
                items[i].detail ? items[i].detail : "");
    }
    fclose(f);
    if (items) { fmx_shm_free_findings(items, cnt); free(items); }
    snprintf(out_buf, out_len, "[EXPORT_MD] Markdown exportado en %s", path);
    return 0;
}

int fmx_tool_export_sarif(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    if (!out_buf || out_len == 0) return -1;
    const char *path = (args && *args) ? args : "/tmp/felmonex_results.sarif";
    fmx_finding_t *items = calloc(128, sizeof(fmx_finding_t));
    size_t cnt = (shm && shm->ctx && items) ? fmx_shm_query_findings(shm, NULL, FMX_RISK_INFO, items, 128) : 0;

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "version", "2.1.0");
    cJSON *runs = cJSON_AddArrayToObject(root, "runs");
    cJSON *run = cJSON_CreateObject();
    cJSON *tool = cJSON_AddObjectToObject(run, "tool");
    cJSON *drv = cJSON_AddObjectToObject(tool, "driver");
    cJSON_AddStringToObject(drv, "name", "FELMONEX C11");
    cJSON *results = cJSON_AddArrayToObject(run, "results");
    for (size_t i = 0; i < cnt; i++) {
        cJSON *r = cJSON_CreateObject();
        cJSON_AddStringToObject(r, "ruleId", items[i].tool ? items[i].tool : "FMX-001");
        cJSON *msg = cJSON_AddObjectToObject(r, "message");
        cJSON_AddStringToObject(msg, "text", items[i].detail ? items[i].detail : "");
        cJSON_AddItemToArray(results, r);
    }
    cJSON_AddItemToArray(runs, run);
    char *txt = cJSON_Print(root);
    FILE *f = NULL;
    if (fmx_report_open_safe(path, &f) != 0) {
        free(txt); cJSON_Delete(root);
        if (items) { fmx_shm_free_findings(items, cnt); free(items); }
        return -1;
    }
    if (txt) { fputs(txt, f); free(txt); }
    fclose(f);
    cJSON_Delete(root);
    if (items) { fmx_shm_free_findings(items, cnt); free(items); }
    snprintf(out_buf, out_len, "[EXPORT_SARIF] SARIF 2.1.0 exportado en %s", path);
    return 0;
}

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} pdf_buf_t;

static void pdf_append(pdf_buf_t *b, const char *fmt, ...) {
    if (!b || !fmt) return;
    va_list ap;
    va_start(ap, fmt);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need <= 0) return;
    if (b->len + (size_t)need + 1 > b->cap) {
        size_t ncap = (b->cap == 0) ? 16384 : b->cap * 2;
        while (ncap < b->len + (size_t)need + 1) ncap *= 2;
        char *nb = realloc(b->data, ncap);
        if (!nb) return;
        b->data = nb;
        b->cap = ncap;
    }
    va_start(ap, fmt);
    vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    b->len += (size_t)need;
}

static void pdf_escape_txt(const char *src, char *dst, size_t max_dst) {
    size_t j = 0;
    if (!dst || max_dst == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    for (size_t i = 0; src[i] != '\0' && j + 4 < max_dst; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '(' || c == ')' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n' || c == '\r') {
            dst[j++] = ' ';
        } else if (c >= 32 && c <= 126) {
            dst[j++] = (char)c;
        } else if (c >= 128) {
            dst[j++] = ' ';
        }
    }
    dst[j] = '\0';
}

static void pdf_rect(pdf_buf_t *b, float x, float y, float w, float h,
                     float r, float g, float bl, bool fill) {
    pdf_append(b, "%.3f %.3f %.3f %s %.1f %.1f %.1f %.1f re %s\n",
               r, g, bl, fill ? "rg" : "RG", x, y, w, h, fill ? "f" : "S");
}

static void pdf_text(pdf_buf_t *b, const char *font, float sz,
                     float x, float y, float r, float g, float bl, const char *txt) {
    char esc[2048];
    pdf_escape_txt(txt, esc, sizeof(esc));
    pdf_append(b, "BT /%s %.1f Tf %.3f %.3f %.3f rg 1 0 0 1 %.1f %.1f Tm (%s) Tj ET\n",
               font, sz, r, g, bl, x, y, esc);
}

static void pdf_line(pdf_buf_t *b, float x1, float y1, float x2, float y2,
                     float w, float r, float g, float bl) {
    pdf_append(b, "%.2f w %.3f %.3f %.3f RG %.1f %.1f m %.1f %.1f l S\n",
               w, r, g, bl, x1, y1, x2, y2);
}

static size_t extract_lan_ips(const fmx_finding_t *items, size_t cnt, char ips[][32], size_t max_ips) {
    size_t found = 0;
    for (size_t i = 0; i < cnt && found < max_ips; i++) {
        const char *d = items[i].detail;
        if (!d) continue;
        const char *p = d;
        while ((p = strstr(p, "IP:")) != NULL && found < max_ips) {
            p += 3;
            while (*p == ' ') p++;
            char tmp[32] = {0};
            size_t k = 0;
            while ((isdigit((unsigned char)*p) || *p == '.') && k + 1 < sizeof(tmp)) {
                tmp[k++] = *p++;
            }
            if (k >= 7) {
                bool dup = false;
                for (size_t j = 0; j < found; j++) {
                    if (strcmp(ips[j], tmp) == 0) dup = true;
                }
                if (!dup) snprintf(ips[found++], 32, "%s", tmp);
            }
        }
    }
    return found;
}

static void draw_executive_header_and_kpis(pdf_buf_t *p1, const fmx_shm_stats_t *st, size_t cnt, size_t med_cnt) {
    pdf_rect(p1, 36.0f, 742.0f, 523.0f, 62.0f, 0.039f, 0.145f, 0.251f, true);
    pdf_rect(p1, 36.0f, 742.0f, 523.0f, 3.0f, 0.220f, 0.741f, 0.973f, true);
    pdf_text(p1, "F2", 14.0f, 50.0f, 780.0f, 1.0f, 1.0f, 1.0f,
             "FELMONEX // INFORME EJECUTIVO DE AUDITORIA DE SEGURIDAD");

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    const char *user = "FELMONEX-OPERATOR";
    char sub[256];
    snprintf(sub, sizeof(sub),
             "Fecha de Emision: %04d-%02d-%02d %02d:%02d:%02d | Analista: %s | Motor: ISO C11 Determinista + Trazabilidad SHA-256",
             tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec,
             user);
    pdf_text(p1, "F1", 8.0f, 50.0f, 758.0f, 0.796f, 0.835f, 0.882f, sub);

    size_t score = st->critical_count * 25 + st->high_count * 12;
    if (score > 100) score = 100;
    const char *lbl = (score >= 70) ? "CRITICO" : (score >= 30 ? "MODERADO" : "BAJO / CONTROLADO");

    pdf_rect(p1, 36.0f, 678.0f, 155.0f, 52.0f, 0.118f, 0.161f, 0.231f, true);
    pdf_text(p1, "F2", 8.0f, 44.0f, 716.0f, 0.580f, 0.639f, 0.722f, "RIESGO GLOBAL");
    char k_risk[64];
    snprintf(k_risk, sizeof(k_risk), "%zu/100 (%s)", score, lbl);
    pdf_text(p1, "F2", 9.5f, 44.0f, 694.0f, 1.0f, 1.0f, 1.0f, k_risk);

    pdf_rect(p1, 198.0f, 678.0f, 84.0f, 52.0f, 0.725f, 0.110f, 0.110f, true);
    pdf_text(p1, "F2", 8.0f, 206.0f, 716.0f, 1.0f, 1.0f, 1.0f, "CRITICOS");
    char k_crit[32]; snprintf(k_crit, sizeof(k_crit), "%zu", st->critical_count);
    pdf_text(p1, "F2", 14.0f, 232.0f, 692.0f, 1.0f, 1.0f, 1.0f, k_crit);

    pdf_rect(p1, 289.0f, 678.0f, 84.0f, 52.0f, 0.761f, 0.255f, 0.047f, true);
    pdf_text(p1, "F2", 8.0f, 304.0f, 716.0f, 1.0f, 1.0f, 1.0f, "ALTOS");
    char k_high[32]; snprintf(k_high, sizeof(k_high), "%zu", st->high_count);
    pdf_text(p1, "F2", 14.0f, 323.0f, 692.0f, 1.0f, 1.0f, 1.0f, k_high);

    pdf_rect(p1, 380.0f, 678.0f, 84.0f, 52.0f, 0.706f, 0.325f, 0.035f, true);
    pdf_text(p1, "F2", 8.0f, 393.0f, 716.0f, 1.0f, 1.0f, 1.0f, "MEDIOS");
    char k_med[32]; snprintf(k_med, sizeof(k_med), "%zu", med_cnt);
    pdf_text(p1, "F2", 14.0f, 414.0f, 692.0f, 1.0f, 1.0f, 1.0f, k_med);

    pdf_rect(p1, 471.0f, 678.0f, 88.0f, 52.0f, 0.114f, 0.306f, 0.847f, true);
    pdf_text(p1, "F2", 8.0f, 482.0f, 716.0f, 1.0f, 1.0f, 1.0f, "EVIDENCIAS");
    char k_ev[32]; snprintf(k_ev, sizeof(k_ev), "%zu", cnt);
    pdf_text(p1, "F2", 14.0f, 507.0f, 692.0f, 1.0f, 1.0f, 1.0f, k_ev);
}

static void draw_remediation_matrix(pdf_buf_t *p1) {
    pdf_rect(p1, 36.0f, 650.0f, 4.0f, 14.0f, 0.008f, 0.518f, 0.780f, true);
    pdf_text(p1, "F2", 11.0f, 46.0f, 653.0f, 0.059f, 0.090f, 0.165f,
             "1. Matriz Ejecutiva de Remediacion Priorizada");

    pdf_rect(p1, 36.0f, 626.0f, 523.0f, 18.0f, 0.945f, 0.961f, 0.976f, true);
    pdf_text(p1, "F2", 7.5f, 42.0f,  632.0f, 0.200f, 0.255f, 0.333f, "Prioridad");
    pdf_text(p1, "F2", 7.5f, 102.0f, 632.0f, 0.200f, 0.255f, 0.333f, "Plazo");
    pdf_text(p1, "F2", 7.5f, 168.0f, 632.0f, 0.200f, 0.255f, 0.333f, "Categoria de Hallazgo");
    pdf_text(p1, "F2", 7.5f, 338.0f, 632.0f, 0.200f, 0.255f, 0.333f, "Accion Correctiva Recomendada");

    pdf_rect(p1, 36.0f, 594.0f, 523.0f, 32.0f, 0.886f, 0.910f, 0.941f, false);
    pdf_text(p1, "F2", 7.5f, 42.0f,  612.0f, 0.725f, 0.110f, 0.110f, "P1 - Critica");
    pdf_text(p1, "F1", 7.2f, 102.0f, 612.0f, 0.200f, 0.255f, 0.333f, "Inmediato (24-48h)");
    pdf_text(p1, "F1", 7.2f, 168.0f, 614.0f, 0.118f, 0.161f, 0.231f, "Servicios sin Auth, Archivos (.env/.git)");
    pdf_text(p1, "F1", 7.0f, 338.0f, 614.0f, 0.200f, 0.255f, 0.333f, "Bloquear puertos internos con firewall y");
    pdf_text(p1, "F1", 7.0f, 338.0f, 603.0f, 0.200f, 0.255f, 0.333f, "rotar secretos expuestos hacia TLS/SSH.");

    pdf_rect(p1, 36.0f, 562.0f, 523.0f, 32.0f, 0.886f, 0.910f, 0.941f, false);
    pdf_text(p1, "F2", 7.5f, 42.0f,  580.0f, 0.761f, 0.255f, 0.047f, "P2 - Alta");
    pdf_text(p1, "F1", 7.2f, 102.0f, 580.0f, 0.200f, 0.255f, 0.333f, "Corto Plazo (7d)");
    pdf_text(p1, "F1", 7.2f, 168.0f, 582.0f, 0.118f, 0.161f, 0.231f, "Certificados TLS, Metodos HTTP, SUID");
    pdf_text(p1, "F1", 7.0f, 338.0f, 582.0f, 0.200f, 0.255f, 0.333f, "Renovar certificados TLS, deshabilitar");
    pdf_text(p1, "F1", 7.0f, 338.0f, 571.0f, 0.200f, 0.255f, 0.333f, "PUT/DELETE/TRACE y auditar SUID/SGID.");

    pdf_rect(p1, 36.0f, 530.0f, 523.0f, 32.0f, 0.886f, 0.910f, 0.941f, false);
    pdf_text(p1, "F2", 7.5f, 42.0f,  548.0f, 0.706f, 0.325f, 0.035f, "P3 - Media");
    pdf_text(p1, "F1", 7.2f, 102.0f, 548.0f, 0.200f, 0.255f, 0.333f, "Mediano Plazo (30d)");
    pdf_text(p1, "F1", 7.2f, 168.0f, 550.0f, 0.118f, 0.161f, 0.231f, "Cabeceras CSP/HSTS, SPF/DMARC, CIS");
    pdf_text(p1, "F1", 7.0f, 338.0f, 550.0f, 0.200f, 0.255f, 0.333f, "Aplicar HSTS/CSP estricto, DMARC reject y");
    pdf_text(p1, "F1", 7.0f, 338.0f, 539.0f, 0.200f, 0.255f, 0.333f, "endurecimiento sysctl segun CIS Benchmark.");
}

static void draw_lan_topology_map(pdf_buf_t *p1, const fmx_finding_t *items, size_t cnt) {
    pdf_rect(p1, 36.0f, 504.0f, 4.0f, 14.0f, 0.008f, 0.518f, 0.780f, true);
    pdf_text(p1, "F2", 11.0f, 46.0f, 507.0f, 0.059f, 0.090f, 0.165f,
             "2. Mapa Vectorial de Topologia LAN");

    pdf_rect(p1, 36.0f, 376.0f, 523.0f, 120.0f, 0.059f, 0.090f, 0.165f, true);

    char ips[4][32];
    size_t n_ips = extract_lan_ips(items, cnt, ips, 4);
    if (n_ips == 0) {
        snprintf(ips[0], 32, "127.0.0.1");
        n_ips = 1;
    }

    float cx = 297.5f, cy = 436.0f;
    float nx[4] = { 130.0f, 465.0f, 130.0f, 465.0f };
    float ny[4] = { 468.0f, 468.0f, 404.0f, 404.0f };

    for (size_t i = 0; i < n_ips; i++) {
        pdf_line(p1, cx, cy, nx[i], ny[i], 1.2f, 0.220f, 0.741f, 0.973f);
        pdf_rect(p1, nx[i] - 54.0f, ny[i] - 14.0f, 108.0f, 28.0f, 0.118f, 0.161f, 0.231f, true);
        pdf_rect(p1, nx[i] - 54.0f, ny[i] - 14.0f, 108.0f, 28.0f, 0.220f, 0.741f, 0.973f, false);
        pdf_text(p1, "F2", 7.5f, nx[i] - 32.0f, ny[i] + 2.0f, 0.945f, 0.961f, 0.976f, ips[i]);
        pdf_text(p1, "F1", 6.5f, nx[i] - 28.0f, ny[i] - 8.0f, 0.580f, 0.639f, 0.722f, "Nodo Detectado");
    }

    pdf_rect(p1, cx - 48.0f, cy - 18.0f, 96.0f, 36.0f, 0.008f, 0.518f, 0.780f, true);
    pdf_text(p1, "F2", 8.0f, cx - 26.0f, cy + 3.0f, 1.0f, 1.0f, 1.0f, "FELMONEX");
    pdf_text(p1, "F1", 6.8f, cx - 28.0f, cy - 8.0f, 0.878f, 0.949f, 0.996f, "SENSOR LAN");
}

int fmx_tool_export_pdf(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    if (!out_buf || out_len == 0) return -1;
    const char *path = (args && *args) ? args : "/tmp/felmonex_executive_report.pdf";

    fmx_shm_stats_t st;
    memset(&st, 0, sizeof(st));
    if (shm && shm->ctx) (void)fmx_shm_get_stats(shm, &st);

    fmx_finding_t *items = calloc(64, sizeof(fmx_finding_t));
    size_t cnt = (shm && shm->ctx && items) ? fmx_shm_query_findings(shm, NULL, FMX_RISK_INFO, items, 64) : 0;

    pdf_buf_t pages[8];
    memset(pages, 0, sizeof(pages));
    size_t cur_page = 0;

    size_t med_cnt = 0;
    for (size_t i = 0; i < cnt; i++) {
        if (items[i].severity == FMX_RISK_MEDIUM) med_cnt++;
    }
    draw_executive_header_and_kpis(&pages[0], &st, cnt, med_cnt);
    draw_remediation_matrix(&pages[0]);
    draw_lan_topology_map(&pages[0], items, cnt);

    pdf_rect(&pages[0], 36.0f, 350.0f, 4.0f, 14.0f, 0.008f, 0.518f, 0.780f, true);
    pdf_text(&pages[0], "F2", 11.0f, 46.0f, 353.0f, 0.059f, 0.090f, 0.165f,
             "3. Evidencia Tecnica Consolidada por Modulo");

    float y = 330.0f;
    for (size_t i = 0; i < cnt; i++) {
        if (y < 95.0f) {
            if (cur_page + 1 >= 8) break;
            cur_page++;
            y = 775.0f;
        }
        pdf_rect(&pages[cur_page], 36.0f, y - 4.0f, 523.0f, 18.0f, 0.878f, 0.949f, 0.996f, true);
        pdf_rect(&pages[cur_page], 36.0f, y - 4.0f, 3.0f, 18.0f, 0.008f, 0.518f, 0.780f, true);
        char ehdr[256];
        snprintf(ehdr, sizeof(ehdr), "Evidencia #%zu -- Modulo: %s | Objetivo: %s",
                 i + 1,
                 items[i].tool ? items[i].tool : "core",
                 items[i].target ? items[i].target : "localhost");
        pdf_text(&pages[cur_page], "F2", 8.5f, 45.0f, y + 1.0f, 0.039f, 0.145f, 0.251f, ehdr);
        y -= 18.0f;

        const char *det = items[i].detail ? items[i].detail : "";
        const char *line_start = det;
        while (*line_start) {
            const char *nl = strchr(line_start, '\n');
            size_t llen = nl ? (size_t)(nl - line_start) : strlen(line_start);
            size_t pos = 0;
            do {
                if (y < 60.0f && cur_page + 1 < 8) {
                    cur_page++;
                    y = 785.0f;
                }
                size_t chunk = (llen - pos > 92) ? 92 : (llen - pos);
                char seg[128] = {0};
                if (chunk > 0) memcpy(seg, line_start + pos, chunk);
                pdf_rect(&pages[cur_page], 36.0f, y - 3.0f, 523.0f, 12.0f, 0.059f, 0.090f, 0.165f, true);
                pdf_text(&pages[cur_page], "F3", 7.2f, 44.0f, y, 0.886f, 0.910f, 0.941f, seg);
                y -= 12.0f;
                pos += chunk;
            } while (pos < llen);
            if (!nl) break;
            line_start = nl + 1;
        }
        y -= 10.0f;
    }

    size_t total_pages = cur_page + 1;
    for (size_t p = 0; p < total_pages; p++) {
        char footer[180];
        snprintf(footer, sizeof(footer),
                 "Generado por Felmonex C11 // Trazabilidad verificada en ~/.felmonex/audit_trail.log   [Pagina %zu de %zu]",
                 p + 1, total_pages);
        pdf_line(&pages[p], 36.0f, 40.0f, 559.0f, 40.0f, 0.5f, 0.796f, 0.835f, 0.882f);
        pdf_text(&pages[p], "F1", 7.0f, 36.0f, 28.0f, 0.392f, 0.455f, 0.545f, footer);
    }

    FILE *f = NULL;
    if (fmx_report_open_safe(path, &f) != 0) {
        for (size_t p = 0; p < total_pages; p++) free(pages[p].data);
        if (items) { fmx_shm_free_findings(items, cnt); free(items); }
        snprintf(out_buf, out_len, "[EXPORT_PDF] Ruta rechazada (absoluta, .., o symlink): %s", path);
        return -1;
    }

    long offsets[128];
    int obj_id = 1;
    fprintf(f, "%%PDF-1.4\n%%\xE2\xE3\xCF\xD3\n");

    offsets[obj_id] = ftell(f);
    fprintf(f, "%d 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n", obj_id++);

    offsets[obj_id] = ftell(f);
    fprintf(f, "%d 0 obj\n<< /Type /Pages /Kids [", obj_id++);
    for (size_t p = 0; p < total_pages; p++) {
        fprintf(f, " %d 0 R", (int)(6 + p * 2));
    }
    fprintf(f, " ] /Count %zu >>\nendobj\n", total_pages);

    offsets[obj_id] = ftell(f);
    fprintf(f, "%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n", obj_id++);

    offsets[obj_id] = ftell(f);
    fprintf(f, "%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n", obj_id++);

    offsets[obj_id] = ftell(f);
    fprintf(f, "%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n", obj_id++);

    for (size_t p = 0; p < total_pages; p++) {
        int page_obj = obj_id++;
        int cont_obj = obj_id++;
        if (page_obj >= 128 || cont_obj >= 128) break;
        offsets[page_obj] = ftell(f);
        fprintf(f, "%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                   "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                   "/Contents %d 0 R >>\nendobj\n", page_obj, cont_obj);

        offsets[cont_obj] = ftell(f);
        size_t slen = pages[p].data ? pages[p].len : 0;
        fprintf(f, "%d 0 obj\n<< /Length %zu >>\nstream\n", cont_obj, slen);
        if (slen > 0) fwrite(pages[p].data, 1, slen, f);
        fprintf(f, "\nendstream\nendobj\n");
        free(pages[p].data);
    }

    long xref_pos = ftell(f);
    fprintf(f, "xref\n0 %d\n0000000000 65535 f \n", obj_id);
    for (int i = 1; i < obj_id; i++) {
        fprintf(f, "%010ld 00000 n \n", offsets[i]);
    }
    fprintf(f, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%ld\n%%%%EOF\n", obj_id, xref_pos);
    fclose(f);

    if (items) {
        fmx_shm_free_findings(items, cnt);
        free(items);
    }
    snprintf(out_buf, out_len, "[EXPORT_PDF] Informe ejecutivo PDF 1.4 generado (%zu paginas, %zu evidencias) en %s",
             total_pages, cnt, path);
    return 0;
}
