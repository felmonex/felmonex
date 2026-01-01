#include "felmonex/tools.h"
#include "felmonex/core.h"
#include "cJSON.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <math.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} osint_buf_t;

static size_t osint_write_cb(void *ptr, size_t size, size_t nmemb, void *ud) {
    size_t n = size * nmemb;
    osint_buf_t *b = (osint_buf_t *)ud;
    if (!b || !b->data || b->len + n + 1 >= b->cap) return n;
    memcpy(b->data + b->len, ptr, n);
    b->len += n;
    *(b->data + b->len) = '\0';
    return n;
}

static int http_get_json(const char *url, char *out, size_t cap) {
    CURL *c = curl_easy_init();
    if (!c) return -1;
    osint_buf_t b = { .data = out, .len = 0, .cap = cap };
    *out = '\0';
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, "felmonex-OSINT/2.0");
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, osint_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &b);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, 4000L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, 8000L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    CURLcode rc = curl_easy_perform(c);
    long code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    curl_easy_cleanup(c);
    return (rc == CURLE_OK && code == 200L) ? 0 : -1;
}

static void extract_arg_token(const char *args, const char *def_val, char *out, size_t max_len) {
    snprintf(out, max_len, "%s", def_val);
    if (!args || !*args) return;
    const char *p = args;
    while (*p == ' ' || *p == '\t') p++;
    size_t l = strcspn(p, " \t\r\n");
    if (l > 0 && l < max_len) {
        memcpy(out, p, l);
        *(out + l) = '\0';
    }
}

int fmx_tool_shodan_recon(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *tgt = calloc(256, 1);
    char *ip  = calloc(64, 1);
    if (!tgt || !ip) { free(tgt); free(ip); return -1; }
    extract_arg_token(args, "1.1.1.1", tgt, 256);

    struct in_addr a;
    if (inet_pton(AF_INET, tgt, &a) == 1) {
        snprintf(ip, 64, "%s", tgt);
    } else {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        if (getaddrinfo(tgt, NULL, &hints, &res) != 0 || !res) {
            snprintf(out_buf, out_len, "[SHODAN_RECON] No se pudo resolver %s a IPv4", tgt);
            free(tgt); free(ip);
            return -1;
        }
        inet_ntop(AF_INET, &((const struct sockaddr_in *)res->ai_addr)->sin_addr, ip, 64);
        freeaddrinfo(res);
    }

    char *url  = calloc(256, 1);
    char *resp = calloc(16384, 1);
    if (!url || !resp) { free(tgt); free(ip); free(url); free(resp); return -1; }

    snprintf(url, 256, "https://%s/%s", "internetdb.shodan.io", ip);
    if (http_get_json(url, resp, 16384) != 0) {
        snprintf(out_buf, out_len, "[SHODAN_RECON] Sin datos externos o sin conexion para %s (%s)", tgt, ip);
        free(tgt); free(ip); free(url); free(resp);
        return 0;
    }

    cJSON *root = cJSON_Parse(resp);
    free(resp);
    free(url);
    if (!root) { free(tgt); free(ip); return -1; }

    size_t pos = (size_t)snprintf(out_buf, out_len, "=== INTELIGENCIA PASIVA SHODAN INTERNETDB (%s -> %s) ===\n", tgt, ip);
    cJSON *ports = cJSON_GetObjectItemCaseSensitive(root, "ports");
    if (cJSON_IsArray(ports)) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  Puertos expuestos: ");
        cJSON *it = NULL;
        cJSON_ArrayForEach(it, ports) {
            if (cJSON_IsNumber(it) && pos + 16 < out_len) {
                pos += (size_t)snprintf(out_buf + pos, out_len - pos, "%d ", it->valueint);
            }
        }
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n");
    }

    cJSON *vulns = cJSON_GetObjectItemCaseSensitive(root, "vulns");
    int vcount = 0;
    if (cJSON_IsArray(vulns) && cJSON_GetArraySize(vulns) > 0) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  CVEs asociados:\n");
        cJSON *v = NULL;
        cJSON_ArrayForEach(v, vulns) {
            if (cJSON_IsString(v) && pos + 64 < out_len) {
                vcount++;
                pos += (size_t)snprintf(out_buf + pos, out_len - pos, "    [!] %s\n", v->valuestring);
            }
        }
    }

    if (shm) {
        char *det = calloc(384, 1);
        if (det) {
            snprintf(det, 384, "Shodan InternetDB(%s): %d CVEs reportados", ip, vcount);
            (void)fmx_shm_add_report_sev(shm, "agent_osint", "shodan_recon", tgt, det,
                                         vcount > 0 ? FMX_RISK_HIGH : FMX_RISK_LOW);
            free(det);
        }
    }

    cJSON_Delete(root);
    free(tgt); free(ip);
    return 0;
}

int fmx_tool_osint_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *dns_out = calloc(4096, 1);
    char *sho_out = calloc(4096, 1);
    if (!dns_out || !sho_out) { free(dns_out); free(sho_out); return -1; }
    (void)fmx_tool_dns_enum(shm, args, dns_out, 4096);
    (void)fmx_tool_shodan_recon(shm, args, sho_out, 4096);
    snprintf(out_buf, out_len, "%s\n%s", dns_out, sho_out);
    free(dns_out); free(sho_out);
    return 0;
}

int fmx_tool_recon_full(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *osint_out = calloc(4096, 1);
    char *scan_out  = calloc(4096, 1);
    char *web_out   = calloc(4096, 1);
    if (!osint_out || !scan_out || !web_out) {
        free(osint_out); free(scan_out); free(web_out); return -1;
    }
    (void)fmx_tool_osint_audit(shm, args, osint_out, 4096);
    (void)fmx_tool_nextscan_fast(shm, args, scan_out, 4096);
    (void)fmx_tool_web_audit(shm, args, web_out, 4096);
    snprintf(out_buf, out_len, "%s\n%s\n%s", osint_out, scan_out, web_out);
    free(osint_out); free(scan_out); free(web_out);
    return 0;
}

int fmx_tool_my_vuls(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    if (!shm || !shm->ctx) {
        snprintf(out_buf, out_len, "[MY_VULS] SHM no inicializada.");
        return -1;
    }
    fmx_finding_t *items = calloc(64, sizeof(fmx_finding_t));
    if (!items) return -1;
    size_t n = fmx_shm_query_findings(shm, NULL, FMX_RISK_MEDIUM, items, 64);

    size_t pos = (size_t)snprintf(out_buf, out_len,
                                  "=== CORRELACION DE VULNERABILIDADES EN MEMORIA COMPARTIDA ===\n"
                                  "Hallazgos relevantes (MEDIUM/HIGH/CRITICAL): %zu\n\n", n);
    for (size_t i = 0; i < n && pos + 256 < out_len; i++) {
        const fmx_finding_t *f = items + i;
        const char *sev = (f->severity == FMX_RISK_CRITICAL) ? "CRITICAL" :
                          ((f->severity == FMX_RISK_HIGH) ? "HIGH" : "MEDIUM");
        pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                "  [%s] (%ux) [%s] %s -> %s\n",
                                sev, f->hit_count, f->tool ? f->tool : "?",
                                f->target ? f->target : "?", f->detail ? f->detail : "");
    }
    fmx_shm_free_findings(items, n);
    free(items);
    return 0;
}

static FILE *open_local_cve_db(void) {
    FILE *fp = fopen("data/cve_db.json", "rb");
    if (fp) return fp;
    return fopen("/opt/felmonex/data/cve_db.json", "rb");
}

static int cve_lookup_offline(fmx_shm_handle_t *shm, const char *query, char *out_buf, size_t out_len) {
    FILE *fp = open_local_cve_db();
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > 4 * 1024 * 1024) { fclose(fp); return -1; }
    rewind(fp);

    size_t len = (size_t)fsz;
    char *raw = calloc(len + 1U, 1);
    if (!raw) { fclose(fp); return -1; }
    size_t rd = fread(raw, 1, len, fp);
    fclose(fp);
    *(raw + rd) = '\0';

    cJSON *arr = cJSON_Parse(raw);
    free(raw);
    if (!cJSON_IsArray(arr)) { cJSON_Delete(arr); return -1; }

    size_t pos = (size_t)snprintf(out_buf, out_len,
                                  "=== INTELIGENCIA CVE OFFLINE (BASE LOCAL AIRGAPPED: %s) ===\n", query);
    int hits = 0;
    cJSON *item = NULL;
    cJSON_ArrayForEach(item, arr) {
        cJSON *jid   = cJSON_GetObjectItemCaseSensitive(item, "cve_id");
        cJSON *jprod = cJSON_GetObjectItemCaseSensitive(item, "product");
        cJSON *jsev  = cJSON_GetObjectItemCaseSensitive(item, "severity");
        cJSON *jcvss = cJSON_GetObjectItemCaseSensitive(item, "cvss");
        cJSON *jtit  = cJSON_GetObjectItemCaseSensitive(item, "title");
        cJSON *jrem  = cJSON_GetObjectItemCaseSensitive(item, "remediation");
        cJSON *jmax  = cJSON_GetObjectItemCaseSensitive(item, "max_version");

        const char *cid  = cJSON_IsString(jid)   ? jid->valuestring   : "";
        const char *prod = cJSON_IsString(jprod) ? jprod->valuestring : "";
        bool match = (strcasecmp(cid, query) == 0) || (strcasestr(prod, query) != NULL);
        if (!match) continue;

        double score = cJSON_IsNumber(jcvss) ? jcvss->valuedouble : 0.0;
        const char *sev_s = cJSON_IsString(jsev) ? jsev->valuestring : "MEDIUM";
        const char *tit   = cJSON_IsString(jtit) ? jtit->valuestring : "";
        const char *rem   = cJSON_IsString(jrem) ? jrem->valuestring : "";
        const char *maxv  = cJSON_IsString(jmax) ? jmax->valuestring : "*";

        hits++;
        if (pos + 320 < out_len) {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                    "  [%s] %s (CVSS %.1f | <= %s)\n"
                                    "    Titulo: %s\n"
                                    "    Remediacion: %s\n",
                                    sev_s, cid, score, maxv, tit, rem);
        }
        if (shm) {
            char *det = calloc(512, 1);
            if (det) {
                snprintf(det, 512, "%s [%s] (CVSS %.1f): %.180s", cid, prod, score, tit);
                fmx_risk_t sev = (score >= 9.0) ? FMX_RISK_CRITICAL : ((score >= 7.0) ? FMX_RISK_HIGH : FMX_RISK_MEDIUM);
                (void)fmx_shm_add_report_sev(shm, "agent_my_vuls", "cve_lookup", cid, det, sev);
                free(det);
            }
        }
    }

    cJSON_Delete(arr);
    return (hits > 0) ? 0 : -1;
}

int fmx_tool_cve_lookup(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *cve = calloc(64, 1);
    if (!cve) return -1;
    extract_arg_token(args, "CVE-2024-6387", cve, 64);

    if (cve_lookup_offline(shm, cve, out_buf, out_len) == 0) {
        free(cve);
        return 0;
    }

    char *url = calloc(256, 1);
    char *resp = calloc(16384, 1);
    if (!url || !resp) { free(cve); free(url); free(resp); return -1; }

    snprintf(url, 256, "https://%s/%s", "cve.circl.lu/api/cve", cve);

    if (http_get_json(url, resp, 16384) != 0) {
        snprintf(out_buf, out_len, "[CVE_LOOKUP] No encontrado en base offline ni API externa: %s", cve);
        free(cve); free(url); free(resp);
        return -1;
    }

    cJSON *root = cJSON_Parse(resp);
    free(resp); free(url);
    if (!root) { free(cve); return -1; }

    cJSON *sum = cJSON_GetObjectItemCaseSensitive(root, "summary");
    cJSON *cvss = cJSON_GetObjectItemCaseSensitive(root, "cvss");
    double score = cJSON_IsNumber(cvss) ? cvss->valuedouble : 0.0;

    snprintf(out_buf, out_len,
             "=== DETALLE DE VULNERABILIDAD %s (API EXTERNA) ===\n"
             "CVSS Score: %.1f\n"
             "Resumen:    %s\n",
             cve, score, cJSON_IsString(sum) ? sum->valuestring : "(sin resumen)");

    if (shm) {
        char *det = calloc(512, 1);
        if (det) {
            snprintf(det, 512, "%s (CVSS %.1f): %.200s", cve, score, cJSON_IsString(sum) ? sum->valuestring : "");
            fmx_risk_t sev = (score >= 9.0) ? FMX_RISK_CRITICAL : ((score >= 7.0) ? FMX_RISK_HIGH : FMX_RISK_MEDIUM);
            (void)fmx_shm_add_report_sev(shm, "agent_my_vuls", "cve_lookup", cve, det, sev);
            free(det);
        }
    }

    cJSON_Delete(root);
    free(cve);
    return 0;
}
static double calc_shannon_entropy(const char *s, size_t len) {
    if (!s || len == 0) return 0.0;
    size_t *freq = calloc(256, sizeof(size_t));
    if (!freq) return 0.0;
    for (size_t i = 0; i < len; i++) {
        *(freq + (unsigned char)*(s + i)) += 1U;
    }
    double ent = 0.0;
    for (size_t c = 0; c < 256; c++) {
        if (*(freq + c) > 0) {
            double p = (double)(*(freq + c)) / (double)len;
            ent -= p * log2(p);
        }
    }
    free(freq);
    return ent;
}

static bool is_all_hex(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (!isxdigit((unsigned char)*(s + i))) return false;
    }
    return len > 0;
}

int fmx_tool_hash_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *h = calloc(512, 1);
    if (!h) return -1;
    extract_arg_token(args, "", h, 512);
    if (*h == '\0') {
        snprintf(out_buf, out_len, "[HASH_AUDIT] Uso: hash_audit <cadena_hash>");
        free(h);
        return -1;
    }

    size_t len = strlen(h);
    double ent = calc_shannon_entropy(h, len);
    const char *algo = "Desconocido / Token opaco";
    fmx_risk_t sev = FMX_RISK_LOW;

    if (strncmp(h, "$argon2id$", 10) == 0 || strncmp(h, "$argon2i$", 9) == 0) {
        algo = "Argon2 (Fuerte / Recomendado OWASP)";
    } else if (strncmp(h, "$2a$", 4) == 0 || strncmp(h, "$2b$", 4) == 0 || strncmp(h, "$2y$", 4) == 0) {
        algo = "bcrypt (Fuerte)";
    } else if (strncmp(h, "$6$", 3) == 0) {
        algo = "SHA-512 crypt (Unix moderno)";
    } else if (strncmp(h, "$5$", 3) == 0) {
        algo = "SHA-256 crypt";
    } else if (strncmp(h, "$1$", 3) == 0) {
        algo = "MD5 crypt [DEBIL / OBSOLETO]";
        sev = FMX_RISK_HIGH;
    } else if (is_all_hex(h, len)) {
        if (len == 32) { algo = "MD5 / NTLM (128-bit) [CRITICO: Colisiones y cracking trivial]"; sev = FMX_RISK_HIGH; }
        else if (len == 40) { algo = "SHA-1 (160-bit) [DEBIL: Obsoleto criptograficamente]"; sev = FMX_RISK_MEDIUM; }
        else if (len == 64) { algo = "SHA-256 (256-bit) [Seguro para integridad; usar KDF con sal para passwords]"; }
        else if (len == 128) { algo = "SHA-512 (512-bit)"; }
    }

    snprintf(out_buf, out_len,
             "=== AUDITORIA CRIPTOGRAFICA DE HASH ===\n"
             "Longitud: %zu chars | Entropia Shannon: %.3f bits/char\n"
             "Algoritmo Identificado: %s\n",
             len, ent, algo);

    if (shm && sev >= FMX_RISK_MEDIUM) {
        char *det = calloc(384, 1);
        if (det) {
            snprintf(det, 384, "Hash debil detectado (%s, entropia=%.2f)", algo, ent);
            (void)fmx_shm_add_report_sev(shm, "agent_crypto", "hash_audit", "local_hash", det, sev);
            free(det);
        }
    }

    free(h);
    return 0;
}

int fmx_tool_auth_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    size_t pos = (size_t)snprintf(out_buf, out_len, "=== AUDITORIA DE POLITICAS DE AUTENTICACION LOCAL ===\n");
    FILE *fp = fopen("/etc/ssh/sshd_config", "r");
    if (fp) {
        char *line = calloc(256, 1);
        bool permit_root = false;
        bool pass_auth   = true;
        if (line) {
            while (fgets(line, 256, fp)) {
                char *p = line;
                while (*p == ' ' || *p == '\t') p++;
                if (*p == '#' || *p == '\0') continue;
                if (strncasecmp(p, "PermitRootLogin", 15) == 0 && strcasestr(p, "yes")) permit_root = true;
                if (strncasecmp(p, "PasswordAuthentication", 22) == 0 && strcasestr(p, "no")) pass_auth = false;
            }
            free(line);
        }
        fclose(fp);
        pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                "  [sshd_config] PermitRootLogin yes:        %s\n"
                                "  [sshd_config] PasswordAuthentication yes: %s\n",
                                permit_root ? "HABILITADO [ALTO]" : "Deshabilitado [OK]",
                                pass_auth   ? "HABILITADO [MEDIO]" : "Solo llaves SSH [OK]");
        if (shm && permit_root) {
            (void)fmx_shm_add_report_sev(shm, "agent_auth", "auth_audit", "localhost",
                                         "PermitRootLogin yes habilitado en /etc/ssh/sshd_config", FMX_RISK_HIGH);
        }
    } else {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  [sshd_config] No accesible o demonio SSH no instalado.\n");
    }

    struct stat st;
    if (stat("/etc/shadow", &st) == 0) {
        unsigned int mode = (unsigned int)(st.st_mode & 0777);
        bool world_read = ((mode & 0004U) != 0);
        pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                "  [/etc/shadow] Permisos: %04o (%s)\n",
                                mode, world_read ? "CRITICO: LEGIBLE POR TODOS" : "Protegido");
        if (shm && world_read) {
            (void)fmx_shm_add_report_sev(shm, "agent_auth", "auth_audit", "localhost",
                                         "CRITICAL: /etc/shadow legible por usuarios sin privilegios", FMX_RISK_CRITICAL);
        }
    }
    return 0;
}

int fmx_tool_post_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    size_t pos = (size_t)snprintf(out_buf, out_len, "=== AUDITORIA DE ENDURECIMIENTO Y POST-EXPLOTACION ===\n");
    const char *home = getenv("HOME");
    if (home && *home) {
        char *ssh_dir = calloc(512, 1);
        if (ssh_dir) {
            snprintf(ssh_dir, 512, "%s/.ssh", home);
            struct stat st;
            if (stat(ssh_dir, &st) == 0) {
                unsigned int mode = (unsigned int)(st.st_mode & 0777);
                bool lax = ((mode & 0077U) != 0);
                pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                        "  [%s] Permisos: %04o (%s)\n",
                                        ssh_dir, mode, lax ? "DEBIL: Debe ser 0700" : "OK (0700)");
                if (shm && lax) {
                    (void)fmx_shm_add_report_sev(shm, "agent_post", "post_audit", "localhost",
                                                 "Directorio ~/.ssh con permisos excesivos (>0700)", FMX_RISK_MEDIUM);
                }
            }
            free(ssh_dir);
        }
    }

    FILE *fp = fopen("/proc/sys/kernel/randomize_va_space", "r");
    if (fp) {
        int aslr = 0;
        if (fscanf(fp, "%d", &aslr) == 1) {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                    "  [Kernel ASLR] randomize_va_space = %d (%s)\n",
                                    aslr, (aslr == 2) ? "Completo [OK]" : "DEBIL [ALTO]");
            if (shm && aslr < 2) {
                (void)fmx_shm_add_report_sev(shm, "agent_post", "post_audit", "localhost",
                                             "Kernel ASLR no configurado en modo completo (2)", FMX_RISK_HIGH);
            }
        }
        fclose(fp);
    }
    return 0;
}
