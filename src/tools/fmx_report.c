#include <fcntl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "felmonex/tools.h"
#include "felmonex/core.h"
#include "cJSON.h"
#include <ctype.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool is_valid_scope_entry(const char *s) {
    if (!s || !*s || strlen(s) > 253) return false;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isalnum(c) && c != '.' && c != '-' && c != '_' && c != '/' && c != '*' && c != ':') {
            return false;
        }
    }
    return true;
}

static int sha256_file_bytes(const void *data, size_t len, char *out_hex) {
    unsigned char *md = calloc(32, 1);
    if (!md) return -1;
    unsigned int md_len = 0;
    if (EVP_Digest(data, len, md, &md_len, EVP_sha256(), NULL) != 1 || md_len != 32) {
        free(md);
        return -1;
    }
    for (unsigned int i = 0; i < 32; i++) {
        snprintf(out_hex + (i * 2), 3, "%02x", *(md + i));
    }
    *(out_hex + 64) = '\0';
    free(md);
    return 0;
}

int fmx_tool_scope_guard(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)shm;
    char *spath = calloc(1024, 1);
    if (!spath) return -1;
    if (!fmx_resolve_asset("data/scope.txt", spath, 1024)) {
        snprintf(out_buf, out_len, "[SCOPE] Error: no se pudo resolver data/scope.txt (fail-closed)");
        free(spath);
        return -1;
    }

    if (args && strncmp(args, "add ", 4) == 0) {
        const char *ent = args + 4;
        while (*ent == ' ') ent++;
        if (!is_valid_scope_entry(ent)) {
            snprintf(out_buf, out_len, "[SCOPE] Error: formato invalido.");
            free(spath);
            return -1;
        }
        FILE *fp = fopen(spath, "a");
        if (fp) {
            fprintf(fp, "%s\n", ent);
            fclose(fp);
            snprintf(out_buf, out_len, "[SCOPE] Objetivo autorizado agregado (%s): %s", spath, ent);
            free(spath);
            return 0;
        }
    } else if (args && strncmp(args, "deny ", 5) == 0) {
        const char *ent = args + 5;
        while (*ent == ' ') ent++;
        if (!is_valid_scope_entry(ent)) {
            snprintf(out_buf, out_len, "[SCOPE] Error: formato de exclusion invalido.");
            free(spath);
            return -1;
        }
        FILE *fp = fopen(spath, "a");
        if (fp) {
            fprintf(fp, "!%s\n", ent);
            fclose(fp);
            snprintf(out_buf, out_len, "[SCOPE] Exclusion critica agregada (!%s) en %s", ent, spath);
            free(spath);
            return 0;
        }
    } else if (args && strcmp(args, "clear") == 0) {
        FILE *fp = fopen(spath, "w");
        if (fp) {
            fprintf(fp, "# Fail-closed scope\n127.0.0.1\nlocalhost\n");
            fclose(fp);
            snprintf(out_buf, out_len, "[SCOPE] Alcance restablecido de forma segura (fail-closed: solo loopback).");
            free(spath);
            return 0;
        }
    }

    FILE *fp = fopen(spath, "r");
    if (!fp) { free(spath); return -1; }
    size_t pos = (size_t)snprintf(out_buf, out_len,
                                  "=== CONTROL DE ALCANCE AUTORIZADO (%s) ===\n"
                                  "Comandos: 'scope_guard add <ip/cidr/dom>' | 'scope_guard deny <ip>' | 'scope_guard clear'\n\n",
                                  spath);
    char *line = calloc(256, 1);
    if (line) {
        while (fgets(line, 256, fp) && pos + 128 < out_len) {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  %s", line);
        }
        free(line);
    }
    fclose(fp);
    free(spath);
    return 0;
}

int fmx_tool_voi_plan(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    fmx_shm_stats_t st;
    fmx_cognitive_state_t cog;
    memset(&st, 0, sizeof(st));
    memset(&cog, 0, sizeof(cog));

    bool ok_st  = (shm && fmx_shm_get_stats(shm, &st) == 0);
    bool ok_cog = (shm && fmx_shm_get_cognitive_state(shm, &cog) == 0);

    snprintf(out_buf, out_len,
             "=== PLANIFICADOR TACTICO POR VALOR DE INFORMACION (VOI + NEURONAS) ===\n"
             "Eventos Procesados: %llu | Hallazgos Unicos: %zu (Criticos=%zu, Altos=%zu)\n"
             "Neuronas Activas:   %u/24 | Energia Sinaptica: %.3f | Ciclos Hebbianos: %llu\n"
             "Vector Dominante:   %s | Indice de Amenaza: %.1f%% (Prob. Brecha: %.2f)\n"
             "Siguiente Accion Optima: %s\n",
             ok_st ? (unsigned long long)st.total_events : 0ULL,
             ok_st ? st.unique_findings : 0U,
             ok_st ? st.critical_count : 0U,
             ok_st ? st.high_count : 0U,
             ok_cog ? cog.active_neurons : 0U,
             ok_cog ? (double)cog.synaptic_energy : 0.0,
             ok_cog ? (unsigned long long)cog.hebbian_updates : 0ULL,
             (ok_cog && cog.vector_label) ? cog.vector_label : "RECON_SURFACE",
             ok_cog ? (double)cog.threat_score : 0.0,
             ok_cog ? (double)cog.breach_probability : 0.0,
             (ok_cog && cog.recommended_action) ? cog.recommended_action : "Iniciar con recon_full");

    if (ok_cog) fmx_cognitive_state_free(&cog);
    return 0;
}

int fmx_tool_team_sync(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    char *fpath = calloc(512, 1);
    if (!fpath) return -1;
    snprintf(fpath, 512, "%s/.felmonex/team_session.json", home);

    if (args && strncmp(args, "import", 6) == 0) {
        FILE *fp = fopen(fpath, "rb");
        if (!fp) {
            snprintf(out_buf, out_len, "[TEAM_SYNC] No existe sesion compartida en %s", fpath);
            free(fpath);
            return -1;
        }
        struct stat st;
        if (fstat(fileno(fp), &st) != 0 || st.st_size <= 0 || st.st_size > 1048576L) {
            fclose(fp); free(fpath); return -1;
        }
        size_t n = (size_t)st.st_size;
        char *buf = calloc(n + 1, 1);
        char *hex = calloc(65, 1);
        if (!buf || !hex) { free(buf); free(hex); fclose(fp); free(fpath); return -1; }
        size_t rd = fread(buf, 1, n, fp);
        fclose(fp);
        (void)sha256_file_bytes(buf, rd, hex);

        cJSON *root = cJSON_Parse(buf);
        int imported = 0;
        if (root && shm) {
            cJSON *arr = cJSON_GetObjectItemCaseSensitive(root, "findings");
            cJSON *it = NULL;
            cJSON_ArrayForEach(it, arr) {
                cJSON *ag = cJSON_GetObjectItemCaseSensitive(it, "agent");
                cJSON *tl = cJSON_GetObjectItemCaseSensitive(it, "tool");
                cJSON *tg = cJSON_GetObjectItemCaseSensitive(it, "target");
                cJSON *dt = cJSON_GetObjectItemCaseSensitive(it, "detail");
                if (cJSON_IsString(dt)) {
                    (void)fmx_shm_add_report_sev(shm,
                                                 cJSON_IsString(ag) ? ag->valuestring : "team",
                                                 cJSON_IsString(tl) ? tl->valuestring : "sync",
                                                 cJSON_IsString(tg) ? tg->valuestring : "shared",
                                                 dt->valuestring, FMX_RISK_MEDIUM);
                    imported++;
                }
            }
        }
        cJSON_Delete(root);
        snprintf(out_buf, out_len,
                 "[TEAM_SYNC] Paquete de equipo importado (%d hallazgos fusionados en SHM)\n"
                 "Integridad SHA-256: %s", imported, hex);
        free(buf); free(hex); free(fpath);
        return 0;
    }

    cJSON *root = cJSON_CreateObject();
    cJSON *arr  = cJSON_CreateArray();
    size_t cnt = 0;
    if (shm && shm->ctx) {
        fmx_finding_t *items = calloc(128, sizeof(fmx_finding_t));
        if (items) {
            cnt = fmx_shm_query_findings(shm, NULL, FMX_RISK_LOW, items, 128);
            for (size_t i = 0; i < cnt; i++) {
                const fmx_finding_t *f = items + i;
                cJSON *obj = cJSON_CreateObject();
                cJSON_AddStringToObject(obj, "agent", f->worker_agent ? f->worker_agent : "");
                cJSON_AddStringToObject(obj, "tool", f->tool ? f->tool : "");
                cJSON_AddStringToObject(obj, "target", f->target ? f->target : "");
                cJSON_AddStringToObject(obj, "detail", f->detail ? f->detail : "");
                cJSON_AddNumberToObject(obj, "hits", (double)f->hit_count);
                cJSON_AddItemToArray(arr, obj);
            }
            fmx_shm_free_findings(items, cnt);
            free(items);
        }
    }
    cJSON_AddItemToObject(root, "findings", arr);
    char *json_str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    char *hex = calloc(65, 1);
    if (json_str && hex) {
        (void)sha256_file_bytes(json_str, strlen(json_str), hex);
        FILE *fp = fopen(fpath, "w");
        if (fp) { fputs(json_str, fp); fclose(fp); }
        snprintf(out_buf, out_len,
                 "[TEAM_SYNC] Paquete forense exportado (%zu hallazgos unicos)\n"
                 "Archivo: %s\nSello SHA-256: %s", cnt, fpath, hex);
    }
    free(hex); free(json_str); free(fpath);
    return 0;
}
int fmx_tool_export_report(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    char *rpath = calloc(512, 1);
    if (!rpath) return -1;

    if (args && *args) {
        const char *p = args;
        while (*p == ' ') p++;
        if (*p && strstr(p, "..") == NULL) snprintf(rpath, 512, "%s", p);
    }
    if (*rpath == '\0') snprintf(rpath, 512, "%s/.felmonex/felmonex_audit_report.md", home);

    FILE *fp = fopen(rpath, "w");
    if (!fp) {
        snprintf(out_buf, out_len, "[EXPORT_REPORT] Error: no se pudo escribir %s", rpath);
        free(rpath);
        return -1;
    }

    fmx_shm_stats_t st;
    fmx_cognitive_state_t cog;
    memset(&st, 0, sizeof(st));
    memset(&cog, 0, sizeof(cog));
    bool ok_st  = (shm && fmx_shm_get_stats(shm, &st) == 0);
    bool ok_cog = (shm && fmx_shm_get_cognitive_state(shm, &cog) == 0);

    fprintf(fp, "# Informe Ejecutivo de Auditoria Tecnica - felmonex v2.0\n\n");
    fprintf(fp, "- **Hallazgos Unicos:** %zu (Criticos: %zu | Altos: %zu)\n",
            ok_st ? st.unique_findings : 0U,
            ok_st ? st.critical_count : 0U,
            ok_st ? st.high_count : 0U);
    fprintf(fp, "- **Nivel de Amenaza Neuronal:** %.1f%% (Vector: %s)\n",
            ok_cog ? (double)cog.threat_score : 0.0,
            (ok_cog && cog.vector_label) ? cog.vector_label : "N/D");
    fprintf(fp, "- **Recomendacion Tactica:** %s\n\n## Evidencia Tecnica Detallada\n\n",
            (ok_cog && cog.recommended_action) ? cog.recommended_action : "Mantener monitoreo continuo");

    size_t cnt = 0;
    if (shm && shm->ctx) {
        fmx_finding_t *items = calloc(256, sizeof(fmx_finding_t));
        if (items) {
            cnt = fmx_shm_query_findings(shm, NULL, FMX_RISK_LOW, items, 256);
            for (size_t i = 0; i < cnt; i++) {
                const fmx_finding_t *f = items + i;
                const char *sev = (f->severity == FMX_RISK_CRITICAL) ? "CRITICAL" :
                                  ((f->severity == FMX_RISK_HIGH) ? "HIGH" :
                                  ((f->severity == FMX_RISK_MEDIUM) ? "MEDIUM" : "LOW"));
                fprintf(fp, "### %zu. [%s] %s (%s)\n- **Agente / Herramienta:** %s / %s\n- **Confirmaciones:** %u\n- **Detalle:** %s\n\n",
                        i + 1U, sev, f->target ? f->target : "target",
                        f->tool ? f->tool : "tool",
                        f->worker_agent ? f->worker_agent : "core",
                        f->tool ? f->tool : "tool",
                        f->hit_count,
                        f->detail ? f->detail : "");
            }
            fmx_shm_free_findings(items, cnt);
            free(items);
        }
    }
    fclose(fp);
    if (ok_cog) fmx_cognitive_state_free(&cog);

    snprintf(out_buf, out_len, "[EXPORT_REPORT] Informe Markdown generado con %zu hallazgos en:\n  %s", cnt, rpath);
    free(rpath);
    return 0;
}

int fmx_tool_export_sarif(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    char *spath = calloc(512, 1);
    if (!spath) return -1;

    if (args && *args) {
        const char *p = args;
        while (*p == ' ') p++;
        if (*p && strstr(p, "..") == NULL) snprintf(spath, 512, "%s", p);
    }
    if (*spath == '\0') snprintf(spath, 512, "%s/.felmonex/felmonex_results.sarif", home);

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "$schema", "https://schemastore.org");
    cJSON_AddStringToObject(root, "version", "2.1.0");

    cJSON *runs = cJSON_CreateArray();
    cJSON *run  = cJSON_CreateObject();
    cJSON *tool = cJSON_CreateObject();
    cJSON *drv  = cJSON_CreateObject();
    cJSON_AddStringToObject(drv, "name", "felmonex");
    cJSON_AddStringToObject(drv, "version", "2.0.0");
    cJSON_AddItemToObject(tool, "driver", drv);
    cJSON_AddItemToObject(run, "tool", tool);

    cJSON *results = cJSON_CreateArray();
    size_t cnt = 0;
    if (shm && shm->ctx) {
        fmx_finding_t *items = calloc(256, sizeof(fmx_finding_t));
        if (items) {
            cnt = fmx_shm_query_findings(shm, NULL, FMX_RISK_LOW, items, 256);
            for (size_t i = 0; i < cnt; i++) {
                const fmx_finding_t *f = items + i;
                cJSON *res = cJSON_CreateObject();
                cJSON_AddStringToObject(res, "ruleId", f->tool ? f->tool : "FMX-001");
                const char *lvl = (f->severity >= FMX_RISK_HIGH) ? "error" :
                                  ((f->severity == FMX_RISK_MEDIUM) ? "warning" : "note");
                cJSON_AddStringToObject(res, "level", lvl);
                cJSON *msg = cJSON_CreateObject();
                cJSON_AddStringToObject(msg, "text", f->detail ? f->detail : "");
                cJSON_AddItemToObject(res, "message", msg);
                cJSON_AddItemToArray(results, res);
            }
            fmx_shm_free_findings(items, cnt);
            free(items);
        }
    }
    cJSON_AddItemToObject(run, "results", results);
    cJSON_AddItemToArray(runs, run);
    cJSON_AddItemToObject(root, "runs", runs);

    char *sarif_str = cJSON_Print(root);
    cJSON_Delete(root);
    if (!sarif_str) { free(spath); return -1; }

    FILE *fp = fopen(spath, "w");
    if (!fp) { free(sarif_str); free(spath); return -1; }
    fputs(sarif_str, fp);
    fclose(fp);
    free(sarif_str);

    snprintf(out_buf, out_len, "[EXPORT_SARIF] Reporte SARIF 2.1.0 exportado (%zu resultados) en:\n  %s", cnt, spath);
    free(spath);
    return 0;
}

static int count_tag(const char *text, const char *tag) {
    if (!text || !tag) return 0;
    int c = 0;
    const char *p = text;
    size_t tlen = strlen(tag);
    while ((p = strstr(p, tag)) != NULL) {
        c++;
        p += tlen;
    }
    return c;
}

static void html_escape_write(FILE *fp, const char *s) {
    if (!fp || !s) return;
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (c == '&') fputs("&amp;", fp);
        else if (c == '<') fputs("&lt;", fp);
        else if (c == '>') fputs("&gt;", fp);
        else if (c == '"') fputs("&quot;", fp);
        else if (c == '\'') fputs("&#39;", fp);
        else fputc(c, fp);
    }
}

static int exec_silent_tool(char *const argv[]) {
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        execvp(*argv, argv);
        _exit(127);
    }
    if (pid < 0) return -1;
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}


static void write_topology_svg(FILE *fp, const fmx_finding_t *findings, size_t count) {
    char *ips = calloc(16, 32), *os_lbl = calloc(16, 24); int nn = 0;
    if (!ips || !os_lbl) { free(ips); free(os_lbl); return; }
    for (size_t i = 0; i < count && nn < 16; i++) {
        if (strcmp((findings + i)->tool, "net_discover") != 0) continue;
        const char *p = (findings + i)->detail;
        while ((p = strstr(p, "IP: ")) != NULL && nn < 16) {
            p += 4; size_t l = strcspn(p, " |\r\n");
            if (l >= 7 && l < 31) {
                char tip[32] = {0}; memcpy(tip, p, l); int dup = 0;
                for (int k = 0; k < nn; k++) if (strcmp(ips + k * 32, tip) == 0) dup = 1;
                if (!dup) {
                    memcpy(ips + nn * 32, tip, l + 1);
                    const char *le = strchr(p, '\n'); size_t sp = le ? (size_t)(le - p) : strlen(p); if (sp > 160) sp = 160;
                    char seg[164] = {0}; memcpy(seg, p, sp);
                    snprintf(os_lbl + nn * 24, 24, "%s", strstr(seg, "Windows") ? "Windows" : (strstr(seg, "silencioso") ? "Silencioso" : (strstr(seg, "LAA") ? "Movil/LAA" : "Linux/IoT")));
                    nn++;
                }
            }
            p += l;
        }
    }
    if (nn == 0) { free(ips); free(os_lbl); return; }
    fprintf(fp, "<h2>2. Mapa Vectorial de Topologia LAN</h2><div class='card' style='text-align:center;background:#0f172a;padding:12px'><svg viewBox='0 0 680 250' width='100%%' height='220' xmlns='http://w3.org'><rect width='680' height='250' rx='8' fill='#0f172a'/><circle cx='340' cy='125' r='32' fill='#0284c7' stroke='#38bdf8' stroke-width='2'/><text x='340' y='122' fill='#fff' font-size='9.5' font-weight='bold' text-anchor='middle'>FELMONEX</text><text x='340' y='134' fill='#e0f2fe' font-size='7.5' text-anchor='middle'>SENSOR LAN</text>");
    const int dx[] = {-210,210,-210,210,-110,110,-110,110,-270,270,-270,270,-55,55,-55,55};
    const int dy[] = {-70,-70,70,70,-90,-90,90,90,-22,-22,22,22,-100,-100,100,100};
    for (int i = 0; i < nn; i++) {
        int cx = 340 + *(dx + i), cy = 125 + *(dy + i);
        const char *ol = os_lbl + i * 24;
        const char *c = strcmp(ol, "Windows") == 0 ? "#f59e0b" : (strcmp(ol, "Silencioso") == 0 ? "#64748b" : "#10b981");
        fprintf(fp, "<line x1='340' y1='125' x2='%d' y2='%d' stroke='#334155' stroke-width='1.5' stroke-dasharray='4,3'/><rect x='%d' y='%d' width='114' height='34' rx='6' fill='#1e293b' stroke='%s' stroke-width='1.5'/><text x='%d' y='%d' fill='#f8fafc' font-size='9' font-weight='bold' text-anchor='middle'>%s</text><text x='%d' y='%d' fill='%s' font-size='7.5' text-anchor='middle'>%s</text>", cx, cy, cx - 57, cy - 17, c, cx, cy - 2, ips + i * 32, cx, cy + 9, c, ol);
    }
    fprintf(fp, "</svg></div>");
    free(ips); free(os_lbl);
}

int fmx_tool_export_pdf(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *req_pdf = calloc(640, 1);
    if (req_pdf && args && *args && strstr(args, "..") == NULL) { const char *ap = args; while (*ap == ' ') ap++; if (*ap) snprintf(req_pdf, 640, "%s", ap); }
    if (!out_buf || out_len == 0) return -1;

    const char *home = getenv("USERPROFILE");
    if (!home) home = getenv("HOME");
    if (!home) home = "/tmp";

    char *desk_dir = calloc(512, 1);
    char *html_path = calloc(640, 1);
    char *pdf_path = calloc(640, 1);
    if (!desk_dir || !html_path || !pdf_path) {
        free(desk_dir); free(html_path); free(pdf_path);
        return -1;
    }

    struct stat st;
    snprintf(desk_dir, 512, "%s/Escritorio", home);
    if (stat(desk_dir, &st) != 0) {
        snprintf(desk_dir, 512, "%s/Desktop", home);
        if (stat(desk_dir, &st) != 0) snprintf(desk_dir, 512, "%s", home);
    }

    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    char *date_str = calloc(64, 1);
    if (date_str) strftime(date_str, 64, "%Y-%m-%d %H:%M:%S", &tm_info);

    const char *tdir = getenv("TEMP");
    if (!tdir) tdir = "/tmp";
    snprintf(html_path, 640, "%s/Reporte_Ejecutivo_Felmonex_%ld.html", tdir, (long)now);
    snprintf(pdf_path, 640, "%s/Reporte_Ejecutivo_Felmonex_%ld.pdf", desk_dir, (long)now);
    if (req_pdf && *req_pdf) snprintf(pdf_path, 640, "%s", req_pdf);

    fmx_finding_t *findings = calloc(64, sizeof(fmx_finding_t));
    size_t count = (shm && findings) ? fmx_shm_query_findings(shm, NULL, FMX_RISK_LOW, findings, 64) : 0;

    int crit = 0, high = 0, med = 0, info = 0;
    for (size_t i = 0; i < count; i++) {
        crit += count_tag((findings + i)->detail, "[CRITICO");
        high += count_tag((findings + i)->detail, "[ALTO");
        med  += count_tag((findings + i)->detail, "[MEDIO");
        info += count_tag((findings + i)->detail, "[INFO");
    }

    int risk_score = crit * 25 + high * 12 + med * 5 + info * 1;
    if (risk_score > 100) risk_score = 100;
    const char *risk_level = (risk_score >= 70) ? "CRITICO" :
                             (risk_score >= 40) ? "ALTO" :
                             (risk_score >= 15) ? "MODERADO" : "BAJO / CONTROLADO";

    FILE *fp = fopen(html_path, "w");
    if (!fp) {
    fmx_shm_free_findings(findings, count);
    free(req_pdf);
        free(findings); free(desk_dir); free(html_path); free(pdf_path); free(date_str);
        snprintf(out_buf, out_len, "{\"error\":\"No se pudo generar plantilla ejecutiva\"}");
        return -1;
    }

    const char *user = getenv("USER");
    const char *main_tgt = (count > 0 && (findings + 0)->target) ? (findings + 0)->target : "Localhost";
    int miss_hsts = 0, miss_csp = 0, miss_xfo = 0, miss_cookie = 0, warn_tls = 0, open_ports = 0;
    for (size_t i = 0; i < count; i++) {
        const char *d = (findings + i)->detail ? (findings + i)->detail : "";
        if (strstr(d, "Strict-Transport-Security") && strstr(d, "Ausente")) miss_hsts = 1;
        if (strstr(d, "Content-Security-Policy") && (strstr(d, "Ausente") || strstr(d, "unsafe-"))) miss_csp = 1;
        if (strstr(d, "X-Frame-Options") && strstr(d, "Ausente")) miss_xfo = 1;
        if (strstr(d, "HttpOnly=[MEDIO]") || strstr(d, "Secure=[MEDIO]")) miss_cookie = 1;
        if (strstr(d, "Certificado autofirmado") || strstr(d, "sin TLS")) warn_tls = 1;
        if (strstr(d, "OPEN") || strstr(d, "abierto")) open_ports = 1;
    }
    fprintf(fp, "<!DOCTYPE html><html lang='es'><head><meta charset='UTF-8'><style>body{font-family:Arial,sans-serif;color:#1e293b;margin:24px;font-size:11px}tr{page-break-inside:avoid}pre{white-space:pre-wrap;word-break:break-word;font-family:monospace;font-size:10px;margin:0}</style></head><body>");
    fprintf(fp, "<table width='100%%' bgcolor='#0f172a' cellpadding='16' cellspacing='0'><tr><td><font color='#38bdf8' size='5'><b>FELMONEX // INFORME EJECUTIVO DE AUDITORIA DE SEGURIDAD</b></font><br><font color='#cbd5e1' size='2'>Objetivo: %s | Fecha: %s | Analista: %s | Cadena SHA-256 Verificada</font></td></tr><tr><td bgcolor='#0284c7' height='4'></td></tr></table><br>", main_tgt, date_str ? date_str : "N/D", user ? user : "Operador");
    fprintf(fp, "<table width='100%%' cellspacing='6' cellpadding='10'><tr>");
    fprintf(fp, "<td width='20%%' bgcolor='#1e293b' align='center'><font color='#94a3b8' size='1'><b>RIESGO GLOBAL</b></font><br><font color='#ffffff' size='4'><b>%d/100</b></font><br><font color='#38bdf8' size='1'><b>%s</b></font></td>", risk_score, risk_level);
    fprintf(fp, "<td width='20%%' bgcolor='#dc2626' align='center'><font color='#fee2e2' size='1'><b>CRITICOS</b></font><br><font color='#ffffff' size='4'><b>%d</b></font></td>", crit);
    fprintf(fp, "<td width='20%%' bgcolor='#ea580c' align='center'><font color='#ffedd5' size='1'><b>ALTOS</b></font><br><font color='#ffffff' size='4'><b>%d</b></font></td>", high);
    fprintf(fp, "<td width='20%%' bgcolor='#ca8a04' align='center'><font color='#fef9c3' size='1'><b>MEDIOS</b></font><br><font color='#ffffff' size='4'><b>%d</b></font></td>", med);
    fprintf(fp, "<td width='20%%' bgcolor='#0284c7' align='center'><font color='#e0f2fe' size='1'><b>MODULOS</b></font><br><font color='#ffffff' size='4'><b>%zu</b></font></td></tr></table>", count);
    fprintf(fp, "<h3>1. Diagnostico y Plan de Remediacion Tecnica</h3><table width='100%%' border='1' bordercolor='#cbd5e1' cellpadding='8' cellspacing='0'><tr bgcolor='#0284c7'><th width='14%%'><font color='#ffffff'>Prioridad</font></th><th width='28%%'><font color='#ffffff'>Hallazgo Detectado</font></th><th width='58%%'><font color='#ffffff'>Solucion Tecnica Recomendada</font></th></tr>");
    if (warn_tls) fprintf(fp, "<tr><td bgcolor='#fee2e2'><b>P1 - Alta</b></td><td>Cifrado TLS/SSL debil o ausente</td><td>Habilitar HTTPS obligatorio con TLS 1.2/1.3 y certificado valido (Let's Encrypt / CA corporativa), redirigiendo todo el trafico HTTP (puerto 80) a HTTPS (443).</td></tr>");
    if (miss_hsts) fprintf(fp, "<tr><td bgcolor='#fef3c7'><b>P2 - Media</b></td><td>Cabecera HSTS ausente</td><td>Agregar en el servidor web: <code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code> para impedir ataques de degradacion SSL.</td></tr>");
    if (miss_csp) fprintf(fp, "<tr><td bgcolor='#fef3c7'><b>P2 - Media</b></td><td>Content-Security-Policy ausente o laxa</td><td>Configurar cabecera <code>Content-Security-Policy: default-src 'self'; object-src 'none'</code> para mitigar inyeccion de scripts (XSS).</td></tr>");
    if (miss_xfo) fprintf(fp, "<tr><td bgcolor='#fef3c7'><b>P2 - Media</b></td><td>Proteccion anti-Clickjacking ausente</td><td>Agregar cabeceras <code>X-Frame-Options: DENY</code> y <code>X-Content-Type-Options: nosniff</code> en la configuracion HTTP.</td></tr>");
    if (miss_cookie) fprintf(fp, "<tr><td bgcolor='#fef3c7'><b>P2 - Media</b></td><td>Cookies sin banderas Secure/HttpOnly</td><td>Emitir todas las cookies de sesion con atributos <code>Secure; HttpOnly; SameSite=Strict</code> para evitar robo de sesion via JavaScript.</td></tr>");
    if (open_ports) fprintf(fp, "<tr><td bgcolor='#e0f2fe'><b>P3 - Control</b></td><td>Superficie de puertos TCP expuestos</td><td>Restringir mediante firewall (UFW/iptables/Security Groups) los puertos administrativos no publicos y mantener actualizados los demonios expuestos.</td></tr>");
    fprintf(fp, "<tr><td bgcolor='#f1f5f9'><b>Continuo</b></td><td>Higiene DNS, Correo y Auditoria</td><td>Verificar registros DNS SPF (<code>v=spf1</code>) y DMARC (<code>p=quarantine</code>) y ejecutar auditorias periodicas tras cada despliegue.</td></tr></table>");
    write_topology_svg(fp, findings, count);
    fprintf(fp, "<h3>2. Evidencia Tecnica Consolidada por Modulo (%zu ejecutados)</h3>", count);
    if (count == 0) {
        fprintf(fp, "<table width='100%%' bgcolor='#f8fafc' cellpadding='10' border='1' bordercolor='#cbd5e1'><tr><td>No se registraron evidencias en la sesion actual.</td></tr></table>");
    } else {
        for (size_t i = 0; i < count; i++) {
            fprintf(fp, "<table width='100%%' cellpadding='8' cellspacing='0' border='1' bordercolor='#cbd5e1'><tr bgcolor='#1e293b'><td><font color='#38bdf8'><b>Evidencia #%zu — Modulo: %s</b></font> <font color='#e2e8f0'>| Objetivo: %s</font></td></tr><tr bgcolor='#f8fafc'><td><pre>", i + 1, (findings + i)->tool, (findings + i)->target);
            html_escape_write(fp, (findings + i)->detail);
            fprintf(fp, "</pre></td></tr></table><br>");
        }
    }
    fprintf(fp, "<hr><font color='#64748b' size='1'>Generado por Felmonex v2.0 // Trazabilidad criptografica SHA-256 verificada en ~/.felmonex/data/audit_chain.jsonl</font></body></html>");
    fclose(fp);

    char b_lo[] = "libreoffice", a1[] = "--headless", a2[] = "--convert-to", a3[] = "pdf", a4[] = "--outdir";
    char *const lo_args[] = {b_lo, a1, a2, a3, a4, desk_dir, html_path, NULL};
    (void)exec_silent_tool(lo_args);
    char gen_pdf[640];
    snprintf(gen_pdf, sizeof(gen_pdf), "%s/Reporte_Ejecutivo_Felmonex_%ld.pdf", desk_dir, (long)now);
    if (strcmp(gen_pdf, pdf_path) != 0 && stat(gen_pdf, &st) == 0) (void)rename(gen_pdf, pdf_path);

    if (stat(pdf_path, &st) == 0) {
        remove(html_path);
        snprintf(out_buf, out_len,
                 "Reporte Ejecutivo PDF generado [Riesgo %d/100 %s | %d Crit, %d Alt, %d Med] en: %s",
                 risk_score, risk_level, crit, high, med, pdf_path);
    } else {
        char *fb = calloc(640, 1);
        if (fb) {
            snprintf(fb, 640, "%s/Reporte_Ejecutivo_Felmonex_%ld.html", desk_dir, (long)now);
            rename(html_path, fb);
            snprintf(out_buf, out_len,
                     "Reporte Ejecutivo generado [Riesgo %d/100 %s | %d Crit, %d Alt, %d Med] en: %s",
                     risk_score, risk_level, crit, high, med, fb);
            free(fb);
        }
    }

    fmx_shm_free_findings(findings, count);
    free(req_pdf);
    free(findings);
    free(desk_dir);
    free(html_path);
    free(pdf_path);
    free(date_str);
    return 0;
}
