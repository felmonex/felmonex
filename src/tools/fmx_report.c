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

static void pdf_escape_line(const char *src, char *dst, size_t max_len) {
    size_t j = 0;
    for (size_t i = 0; src && *(src + i) && j + 3 < max_len; i++) {
        unsigned char c = (unsigned char)*(src + i);
        if (c == '(' || c == ')' || c == '\\') {
            *(dst + j++) = '\\';
            *(dst + j++) = (char)c;
        } else if (c >= 32 && c <= 126) {
            *(dst + j++) = (char)c;
        } else {
            *(dst + j++) = ' ';
        }
    }
    *(dst + j) = '\0';
}

int fmx_tool_export_pdf(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    char *ppath = calloc(512, 1);
    if (!ppath) return -1;

    if (args && *args) {
        const char *p = args;
        while (*p == ' ') p++;
        if (*p && strstr(p, "..") == NULL) snprintf(ppath, 512, "%s", p);
    }
    if (*ppath == '\0') snprintf(ppath, 512, "%s/.felmonex/felmonex_audit_report.pdf", home);

    fmx_shm_stats_t st;
    fmx_cognitive_state_t cog;
    memset(&st, 0, sizeof(st));
    memset(&cog, 0, sizeof(cog));
    bool ok_st  = (shm && fmx_shm_get_stats(shm, &st) == 0);
    bool ok_cog = (shm && fmx_shm_get_cognitive_state(shm, &cog) == 0);

    char *stream = calloc(32768, 1);
    char *esc    = calloc(512, 1);
    char *raw    = calloc(512, 1);
    if (!stream || !esc || !raw) {
        free(ppath); free(stream); free(esc); free(raw);
        if (ok_cog) fmx_cognitive_state_free(&cog);
        return -1;
    }

    size_t sp = (size_t)snprintf(
        stream, 32768,
        "BT\n/F1 16 Tf\n48 780 Td\n(FELMONEX v2.0 - INFORME EJECUTIVO DE AUDITORIA TECNICA) Tj\n"
        "/F1 10 Tf\n0 -24 Td\n(Hallazgos Unicos: %zu | Criticos: %zu | Altos: %zu | Amenaza Neuronal: %.1f%%) Tj\n"
        "0 -16 Td\n(Vector Dominante: %s | Accion Tactica: %s) Tj\n"
        "0 -24 Td\n(--------------------------------------------------------------------------) Tj\n",
        ok_st ? st.unique_findings : 0U,
        ok_st ? st.critical_count : 0U,
        ok_st ? st.high_count : 0U,
        ok_cog ? (double)cog.threat_score : 0.0,
        (ok_cog && cog.vector_label) ? cog.vector_label : "RECON_SURFACE",
        (ok_cog && cog.recommended_action) ? cog.recommended_action : "Mantener monitoreo");

    size_t cnt = 0;
    if (shm && shm->ctx) {
        fmx_finding_t *items = calloc(40, sizeof(fmx_finding_t));
        if (items) {
            cnt = fmx_shm_query_findings(shm, NULL, FMX_RISK_LOW, items, 40);
            for (size_t i = 0; i < cnt && sp + 320 < 32768; i++) {
                const fmx_finding_t *f = items + i;
                const char *sev = (f->severity == FMX_RISK_CRITICAL) ? "CRITICAL" :
                                  ((f->severity == FMX_RISK_HIGH) ? "HIGH" :
                                  ((f->severity == FMX_RISK_MEDIUM) ? "MEDIUM" : "LOW"));
                snprintf(raw, 512, "%zu. [%s] %s (%s): %.95s",
                         i + 1U, sev, f->target ? f->target : "target",
                         f->tool ? f->tool : "tool", f->detail ? f->detail : "");
                pdf_escape_line(raw, esc, 512);
                sp += (size_t)snprintf(stream + sp, 32768 - sp, "0 -15 Td\n(%s) Tj\n", esc);
            }
            fmx_shm_free_findings(items, cnt);
            free(items);
        }
    }
    sp += (size_t)snprintf(stream + sp, 32768 - sp, "ET\n");

    FILE *fp = fopen(ppath, "wb");
    if (!fp) {
        snprintf(out_buf, out_len, "[EXPORT_PDF] Error: no se pudo escribir %s", ppath);
        free(ppath); free(stream); free(esc); free(raw);
        if (ok_cog) fmx_cognitive_state_free(&cog);
        return -1;
    }

    long off1, off2, off3, off4, off5, xref_pos;
    fprintf(fp, "%%PDF-1.4\n");
    off1 = ftell(fp);
    fprintf(fp, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    off2 = ftell(fp);
    fprintf(fp, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    off3 = ftell(fp);
    fprintf(fp, "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                "/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n");
    off4 = ftell(fp);
    fprintf(fp, "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
    off5 = ftell(fp);
    fprintf(fp, "5 0 obj\n<< /Length %zu >>\nstream\n%sendstream\nendobj\n", sp, stream);

    xref_pos = ftell(fp);
    fprintf(fp, "xref\n0 6\n"
                "0000000000 65535 f \n"
                "%010ld 00000 n \n"
                "%010ld 00000 n \n"
                "%010ld 00000 n \n"
                "%010ld 00000 n \n"
                "%010ld 00000 n \n"
                "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%ld\n%%%%EOF\n",
                off1, off2, off3, off4, off5, xref_pos);
    fclose(fp);

    if (ok_cog) fmx_cognitive_state_free(&cog);
    snprintf(out_buf, out_len, "[EXPORT_PDF] Reporte PDF 1.4 binario generado (%zu hallazgos) en:\n  %s", cnt, ppath);
    free(ppath); free(stream); free(esc); free(raw);
    return 0;
}
