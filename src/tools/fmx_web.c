#include "felmonex/tools.h"
#include "felmonex/core.h"
#include <curl/curl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} web_buf_t;

static size_t collect_cb(void *ptr, size_t size, size_t nmemb, void *ud) {
    size_t n = size * nmemb;
    web_buf_t *wb = (web_buf_t *)ud;
    if (!wb || !wb->buf || wb->len + n + 1 >= wb->cap) return n;
    memcpy(wb->buf + wb->len, ptr, n);
    wb->len += n;
    *(wb->buf + wb->len) = '\0';
    return n;
}

static void normalize_url(const char *args, char *out_url, size_t max_len) {
    if (!out_url || max_len == 0) return;
    *out_url = '\0';
    if (!args || !*args) {
        snprintf(out_url, max_len, "http://127.0.0");
        return;
    }
    const char *p = args;
    while (*p == ' ' || *p == '\t') p++;
    size_t l = strcspn(p, " \t\r\n");
    char *tmp = calloc(l + 1, 1);
    if (!tmp) return;
    memcpy(tmp, p, l);

    if (strncmp(tmp, "http://", 7) == 0 || strncmp(tmp, "https://", 8) == 0) {
        snprintf(out_url, max_len, "%s", tmp);
    } else {
        snprintf(out_url, max_len, "http://%s", tmp);
    }
    free(tmp);
}

static long perform_http_probe(const char *url, const char *custom_ua,
                               char *hdr_out, size_t hdr_cap,
                               char *body_out, size_t body_cap) {
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    web_buf_t hb = { .buf = hdr_out,  .len = 0, .cap = hdr_cap };
    web_buf_t bb = { .buf = body_out, .len = 0, .cap = body_cap };
    if (hdr_out && hdr_cap > 0) *hdr_out = '\0';
    if (body_out && body_cap > 0) *body_out = '\0';

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, custom_ua ? custom_ua : "Felmonex-Auditor/2.0");
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, collect_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &hb);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &bb);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 6000L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    if (res == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    else code = -1;

    curl_easy_cleanup(curl);
    return code;
}

int fmx_tool_web_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *url  = calloc(512, 1);
    char *hdrs = calloc(8192, 1);
    char *body = calloc(8192, 1);
    if (!url || !hdrs || !body) { free(url); free(hdrs); free(body); return -1; }

    normalize_url(args, url, 512);
    long code = perform_http_probe(url, NULL, hdrs, 8192, body, 8192);
    if (code <= 0) {
        snprintf(out_buf, out_len, "[WEB_AUDIT] No se pudo conectar a %s (servicio HTTP/HTTPS inaccesible)", url);
        free(url); free(hdrs); free(body);
        return -1;
    }

    bool has_hsts   = (strcasestr(hdrs, "strict-transport-security:") != NULL);
    bool has_csp    = (strcasestr(hdrs, "content-security-policy:") != NULL);
    bool has_xfo    = (strcasestr(hdrs, "x-frame-options:") != NULL);
    bool has_xcto   = (strcasestr(hdrs, "x-content-type-options:") != NULL);
    bool leaks_srv  = (strcasestr(hdrs, "server:") != NULL || strcasestr(hdrs, "x-powered-by:") != NULL);

    size_t pos = (size_t)snprintf(out_buf, out_len,
                                  "=== AUDITORIA DE SEGURIDAD WEB (%s) ===\n"
                                  "HTTP Status: %ld | Bytes recibidos: %zu\n"
                                  "Cabeceras Defensivas:\n"
                                  "  - Strict-Transport-Security (HSTS): %s\n"
                                  "  - Content-Security-Policy (CSP):    %s\n"
                                  "  - X-Frame-Options (Anti-Clickjack): %s\n"
                                  "  - X-Content-Type-Options (nosniff): %s\n"
                                  "  - Exposicion Server / X-Powered-By: %s\n",
                                  url, code, strlen(body),
                                  has_hsts ? "PRESENTE" : "AUSENTE [MEDIO]",
                                  has_csp  ? "PRESENTE" : "AUSENTE [MEDIO]",
                                  has_xfo  ? "PRESENTE" : "AUSENTE [BAJO]",
                                  has_xcto ? "PRESENTE" : "AUSENTE [BAJO]",
                                  leaks_srv ? "DETECTADA (Fuga de version)" : "Oculta");

    if (shm) {
        char *det = calloc(512, 1);
        if (det) {
            snprintf(det, 512, "HTTP %ld en %s | HSTS=%s CSP=%s XFO=%s",
                     code, url, has_hsts ? "OK" : "MISSING",
                     has_csp ? "OK" : "MISSING", has_xfo ? "OK" : "MISSING");
            fmx_risk_t sev = (!has_csp && !has_hsts) ? FMX_RISK_MEDIUM : FMX_RISK_LOW;
            (void)fmx_shm_add_report_sev(shm, "agent_web_sec", "web_audit", url, det, sev);
            free(det);
        }
    }

    (void)pos;
    free(url); free(hdrs); free(body);
    return 0;
}

int fmx_tool_waf_probe(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *base = calloc(512, 1);
    char *probe_url = calloc(640, 1);
    char *hdrs = calloc(8192, 1);
    char *body = calloc(8192, 1);
    if (!base || !probe_url || !hdrs || !body) {
        free(base); free(probe_url); free(hdrs); free(body); return -1;
    }

    normalize_url(args, base, 512);
    snprintf(probe_url, 640, "%s%sprobe_test=1%%20UNION%%20SELECT%%201",
             base, strchr(base, '?') ? "&" : "?");

    long code = perform_http_probe(probe_url, "Mozilla/5.0 (Security-Audit)", hdrs, 8192, body, 8192);
    const char *waf = "Ninguno / No detectado (Superficie directa sin WAF)";
    bool detected = false;

    if (strcasestr(hdrs, "cf-ray:") || strcasestr(hdrs, "cloudflare")) {
        waf = "Cloudflare WAF / CDN"; detected = true;
    } else if (strcasestr(hdrs, "x-amzn-waf") || strcasestr(hdrs, "awswaf")) {
        waf = "AWS WAF"; detected = true;
    } else if (strcasestr(hdrs, "akamai") || strcasestr(hdrs, "x-akamai")) {
        waf = "Akamai Kona Site Defender"; detected = true;
    } else if (strcasestr(hdrs, "incapsula") || strcasestr(hdrs, "x-iinfo")) {
        waf = "Imperva Incapsula WAF"; detected = true;
    } else if (strcasestr(hdrs, "x-sucuri")) {
        waf = "Sucuri CloudProxy WAF"; detected = true;
    } else if (code == 403 || code == 406) {
        waf = "WAF Generico / ModSecurity (Bloqueo activo HTTP 403/406)"; detected = true;
    }

    snprintf(out_buf, out_len,
             "=== DETECCION DE WAF / PERIMETRO WEB (%s) ===\n"
             "Codigo respuesta ante sonda SQLi benigna: %ld\n"
             "Perimetro Detectado: %s\n",
             base, code, waf);

    if (shm) {
        char *det = calloc(512, 1);
        if (det) {
            snprintf(det, 512, "WAF Probe en %s -> %s (HTTP %ld)", base, waf, code);
            (void)fmx_shm_add_report_sev(shm, "agent_web_sec", "waf_probe", base, det,
                                         detected ? FMX_RISK_LOW : FMX_RISK_MEDIUM);
            free(det);
        }
    }

    free(base); free(probe_url); free(hdrs); free(body);
    return (code > 0) ? 0 : -1;
}

int fmx_tool_api_fuzz(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *base = calloc(512, 1);
    char *ep_url = calloc(640, 1);
    char *hdrs = calloc(4096, 1);
    char *body = calloc(4096, 1);
    if (!base || !ep_url || !hdrs || !body) {
        free(base); free(ep_url); free(hdrs); free(body); return -1;
    }

    normalize_url(args, base, 512);
    size_t blen = strlen(base);
    if (blen > 0 && *(base + blen - 1) == '/') *(base + blen - 1) = '\0';

    static const char *paths[] = {
        "/robots.txt", "/.well-known/security.txt", "/openapi.json",
        "/swagger.json", "/v2/api-docs", "/graphql", "/api/v1/health", "/.env"
    };

    size_t pos = (size_t)snprintf(out_buf, out_len, "=== ENUMERACION DE ENDPOINTS API Y RUTAS CRITICAS (%s) ===\n", base);
    int exposed = 0;

    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
        const char *p = *(paths + i);
        snprintf(ep_url, 640, "%s%s", base, p);
        long code = perform_http_probe(ep_url, NULL, hdrs, 4096, body, 4096);
        if (code == 200 || code == 401 || code == 403) {
            exposed++;
            fmx_risk_t sev = (strcmp(p, "/.env") == 0 && code == 200) ? FMX_RISK_CRITICAL :
                             ((code == 200) ? FMX_RISK_MEDIUM : FMX_RISK_LOW);
            if (pos + 160 < out_len) {
                pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                        "  [+] %-28s -> HTTP %ld (%zu bytes)\n", p, code, strlen(body));
            }
            if (shm && code == 200) {
                char *det = calloc(512, 1);
                if (det) {
                    snprintf(det, 512, "Endpoint expuesto %s%s (HTTP 200)", base, p);
                    (void)fmx_shm_add_report_sev(shm, "agent_web_sec", "api_fuzz", base, det, sev);
                    free(det);
                }
            }
        }
    }

    if (exposed == 0 && pos + 80 < out_len) {
        snprintf(out_buf + pos, out_len - pos, "  (Ningun endpoint sensible respondio con 200/401/403)\n");
    }

    free(base); free(ep_url); free(hdrs); free(body);
    return 0;
}
