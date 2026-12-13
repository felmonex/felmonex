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
        snprintf(out_url, max_len, "http://127.0.0.1");
        return;
    }
    const char *p = args;
    while (*p == ' ' || *p == '\t') p++;
    size_t l = strcspn(p, " \t\r\n");
    if (l >= max_len - 8) {
        snprintf(out_url, max_len, "http://error-url-too-long");
        return;
    }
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
    curl_easy_setopt(curl, CURLOPT_USERAGENT, custom_ua ? custom_ua : "felmonex-Auditor/2.0");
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


typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} WebBuf;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t total = size * nmemb;
    WebBuf *b = (WebBuf *)userdata;
    if (!b || !b->data) return 0;
    if (b->len + total + 1 >= b->cap) {
        size_t avail = (b->cap > b->len + 1) ? (b->cap - b->len - 1) : 0;
        if (avail > 0) {
            memcpy(b->data + b->len, ptr, avail);
            b->len += avail;
            *(b->data + b->len) = '\0';
        }
        return total;
    }
    memcpy(b->data + b->len, ptr, total);
    b->len += total;
    *(b->data + b->len) = '\0';
    return total;
}

static long curl_exec_reuse(CURL *curl, const char *url, const char *method,
                            const char *custom_hdr, int verify_tls,
                            WebBuf *hdr_out, WebBuf *body_out, long *out_size) {
    if (!curl || !url) return -1;
    curl_easy_reset(curl);
    curl_easy_setopt(curl, CURLOPT_NOBODY, 0L);

    struct curl_slist *slist = NULL;
    if (custom_hdr && *custom_hdr) {
        slist = curl_slist_append(slist, custom_hdr);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, slist);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, verify_tls ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, verify_tls ? 2L : 0L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "Felmonex-WebAudit/5.0");

    if (method && *method) curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);

    if (hdr_out && hdr_out->data) {
        hdr_out->len = 0;
        *(hdr_out->data) = '\0';
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, hdr_out);
    }

    if (body_out && body_out->data) {
        body_out->len = 0;
        *(body_out->data) = '\0';
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, body_out);
    } else {
        curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    }

    CURLcode res = curl_easy_perform(curl);
    long code = -1;
    if (res == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
        if (out_size) {
            if (body_out && body_out->data) {
                *out_size = (long)body_out->len;
            } else {
                curl_off_t cl = 0;
                curl_easy_getinfo(curl, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &cl);
                *out_size = (cl > 0) ? (long)cl : 0;
            }
        }
    } else if (verify_tls && (res == CURLE_PEER_FAILED_VERIFICATION || res == CURLE_SSL_CACERT)) {
        code = -2;
    }

    if (slist) curl_slist_free_all(slist);
    return code;
}

static void inspect_tls_cert(CURL *curl, const char *url, char *out_summary, size_t max_len) {
    snprintf(out_summary, max_len, "No aplica (HTTP sin cifrar)");
    if (strncmp(url, "https://", 8) != 0) return;

    long strict_code = curl_exec_reuse(curl, url, "HEAD", NULL, 1, NULL, NULL, NULL);
    const char *trust_status = (strict_code == -2)
        ? "[ALTO] Certificado autofirmado, caducado o no confiable"
        : (strict_code < 0 ? "[WARN] Error de red o timeout verificando TLS" : "[OK] Cadena TLS valida y confiable");

    curl_easy_reset(curl);
    curl_easy_setopt(curl, CURLOPT_NOBODY, 0L);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl, CURLOPT_CERTINFO, 1L);

    char *issuer = calloc(128, 1);
    char *expire = calloc(96, 1);
    if (curl_easy_perform(curl) == CURLE_OK) {
        struct curl_certinfo *ci = NULL;
        if (curl_easy_getinfo(curl, CURLINFO_CERTINFO, &ci) == CURLE_OK && ci && ci->num_of_certs > 0) {
            struct curl_slist *slist = *(ci->certinfo);
            while (slist) {
                if (issuer && strncmp(slist->data, "Issuer:", 7) == 0) {
                    snprintf(issuer, 128, "%s", slist->data + 7);
                } else if (expire && strncmp(slist->data, "Expire date:", 12) == 0) {
                    snprintf(expire, 96, "%s", slist->data + 12);
                }
                slist = slist->next;
            }
        }
    }

    if (issuer && *issuer) {
        snprintf(out_summary, max_len, "%s | Emisor:%s | Expira:%s",
                 trust_status, issuer, (expire && *expire) ? expire : "N/D");
    } else {
        snprintf(out_summary, max_len, "%s", trust_status);
    }

    free(issuer);
    free(expire);
}

static void extract_header_val(const char *headers, const char *key, char *out, size_t max_len) {
    *out = '\0';
    const char *p = strcasestr(headers, key);
    if (!p) return;
    p += strlen(key);
    while (*p == ' ' || *p == ':') p++;
    size_t l = strcspn(p, "\r\n");
    if (l >= max_len) l = max_len - 1;
    memcpy(out, p, l);
    *(out + l) = '\0';
}

static size_t audit_cookies_detail(const char *headers, char *out_buf, size_t pos, size_t out_len) {
    const char *p = headers;
    int count = 0;
    while (p && *p && count < 6 && pos + 160 < out_len) {
        const char *sc1 = strstr(p, "Set-Cookie:");
        const char *sc2 = strstr(p, "set-cookie:");
        const char *hit = NULL;
        if (sc1 && sc2) hit = (sc1 < sc2) ? sc1 : sc2;
        else hit = sc1 ? sc1 : sc2;
        if (!hit) break;

        const char *line_start = hit + 11;
        while (*line_start == ' ') line_start++;
        size_t llen = strcspn(line_start, "\r\n");
        if (llen > 0 && llen < 512) {
            char *cline = calloc(520, 1);
            char *cname = calloc(64, 1);
            if (cline && cname) {
                memcpy(cline, line_start, llen);
                *(cline + llen) = '\0';
                size_t nlen = strcspn(cline, "=;");
                if (nlen >= 63) nlen = 62;
                memcpy(cname, cline, nlen);
                *(cname + nlen) = '\0';

                int ho = (strstr(cline, "HttpOnly") != NULL || strstr(cline, "httponly") != NULL);
                int sc = (strstr(cline, "Secure") != NULL || strstr(cline, "secure") != NULL);
                int ss = (strstr(cline, "SameSite") != NULL || strstr(cline, "samesite") != NULL);

                pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                        "  - Cookie '%s': HttpOnly=%s | Secure=%s | SameSite=%s\n",
                                        cname,
                                        ho ? "[OK]" : "[MEDIO]Ausente",
                                        sc ? "[OK]" : "[MEDIO]Ausente",
                                        ss ? "[OK]" : "[BAJO]Ausente");
                count++;
            }
            free(cline);
            free(cname);
        }
        p = line_start + llen;
    }
    if (count == 0 && pos + 80 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Sin cookies Set-Cookie emitidas en respuesta raiz.\n");
    }
    return pos;
}

static size_t audit_cors_and_dom(CURL *curl, const char *base_url, const char *root_html, char *out_buf, size_t pos, size_t out_len) {
    if (pos + 80 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n[5. Politica CORS y Superficie DOM HTML]\n");
    }
    WebBuf cors_hdr = { .data = calloc(2048, 1), .len = 0, .cap = 2048 };
    if (cors_hdr.data && pos + 180 < out_len) {
        curl_exec_reuse(curl, base_url, "GET", "Origin: https://example.com", 0, &cors_hdr, NULL, NULL);
        char acao[160] = {0};
        char acac[64] = {0};
        extract_header_val(cors_hdr.data, "Access-Control-Allow-Origin:", acao, sizeof(acao));
        if (!*acao) extract_header_val(cors_hdr.data, "access-control-allow-origin:", acao, sizeof(acao));
        extract_header_val(cors_hdr.data, "Access-Control-Allow-Credentials:", acac, sizeof(acac));
        if (!*acac) extract_header_val(cors_hdr.data, "access-control-allow-credentials:", acac, sizeof(acac));

        if (*acao) {
            bool reflected = (strstr(acao, "://example.com") != NULL);
            bool creds = (strstr(acac, "true") != NULL);
            const char *csev = (reflected && creds) ? "[CRITICO] Reflexion CORS con credenciales" :
                               (reflected || strcmp(acao, "*") == 0) ? "[MEDIO] Origen permisivo" : "[OK]";
            pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - CORS ACAO        : %s (Creds=%s) %s\n",
                                    acao, creds ? "true" : "false", csev);
        } else {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - CORS ACAO        : [OK] Sin reflexion de origen externo\n");
        }
        free(cors_hdr.data);
    }

    if (root_html && *root_html && pos + 180 < out_len) {
        int forms = 0, pass_inputs = 0, comments = 0;
        const char *p = root_html;
        while ((p = strstr(p, "<form")) != NULL) { forms++; p += 5; }
        p = root_html;
        while ((p = strstr(p, "type=\"password\"")) != NULL) { pass_inputs++; p += 15; }
        p = root_html;
        while ((p = strstr(p, "<!--")) != NULL) { comments++; p += 4; }
        bool has_csrf = (strstr(root_html, "csrf") != NULL || strstr(root_html, "CSRF") != NULL || strstr(root_html, "_token") != NULL);
        pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                "  - Analisis DOM     : %d formularios | %d inputs password | %d comentarios HTML | Token CSRF=%s\n",
                                forms, pass_inputs, comments,
                                (forms > 0 && !has_csrf) ? "[MEDIO] No detectado" : "[OK/N/A]");
    }
    return pos;
}

static size_t audit_cms_and_stack(CURL *curl, const char *base_url, const char *root_hdrs, const char *root_html, char *out_buf, size_t pos, size_t out_len) {
    if (pos + 80 < out_len) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n[6. Deteccion de CMS, Stack Web y Paneles Admin]\n");
    const char *h = root_html ? root_html : "";
    const char *hd = root_hdrs ? root_hdrs : "";
    int detected_any = 0;
    char srv[128] = {0}, xpb[128] = {0};
    extract_header_val(hd, "Server:", srv, sizeof(srv));
    if (!*srv) extract_header_val(hd, "server:", srv, sizeof(srv));
    extract_header_val(hd, "X-Powered-By:", xpb, sizeof(xpb));
    if (!*xpb) extract_header_val(hd, "x-powered-by:", xpb, sizeof(xpb));
    if (*srv && pos + 140 < out_len) { detected_any = 1; pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Servidor Web     : %s %s\n", srv, strchr(srv, '/') ? "[MEDIO] Version expuesta" : "[OK]"); }
    if (*xpb && pos + 140 < out_len) { detected_any = 1; pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Runtime Backend  : %s [MEDIO] Cabecera X-Powered-By expuesta\n", xpb); }
    if (strstr(h, "/wp-content/") || strstr(h, "/wp-includes/") || strstr(h, "wp-json")) {
        detected_any = 1;
        char wp_ver[48] = "version oculta";
        const char *gv = strstr(h, "content=\"WordPress ");
        if (gv) { gv += 19; size_t vl = strcspn(gv, "\" "); if (vl > 0 && vl < 47) { memcpy(wp_ver, gv, vl); *(wp_ver + vl) = '\0'; } }
        if (pos + 160 < out_len) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - CMS Detectado    : WordPress (%s) %s\n", wp_ver, gv ? "[MEDIO] Version visible en meta generator" : "[INFO]");
        char *u_probe = calloc(640, 1);
        if (u_probe && pos + 160 < out_len) {
            snprintf(u_probe, 640, "%s/wp-json/wp/v2/users", base_url);
            long uc = curl_exec_reuse(curl, u_probe, "GET", NULL, 0, NULL, NULL, NULL);
            if (uc == 200) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - WordPress API    : /wp-json/wp/v2/users -> HTTP 200 [MEDIO] Enumeracion de usuarios activa\n");
            snprintf(u_probe, 640, "%s/wp-login.php", base_url);
            long lc = curl_exec_reuse(curl, u_probe, "HEAD", NULL, 0, NULL, NULL, NULL);
            if (lc == 200) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Panel Login WP   : /wp-login.php -> HTTP 200 [MEDIO] Panel administrativo expuesto\n");
        }
        free(u_probe);
    }
    if ((strstr(h, "woocommerce") || strstr(h, "wc-ajax")) && pos + 120 < out_len) { detected_any = 1; pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - E-Commerce       : WooCommerce detectado [INFO]\n"); }
    if ((strstr(h, "/media/jui/") || strstr(h, "Joomla!")) && pos + 120 < out_len) { detected_any = 1; pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - CMS Detectado    : Joomla! CMS [INFO]\n"); }
    if ((strstr(hd, "laravel_session") || strstr(hd, "XSRF-TOKEN")) && pos + 120 < out_len) { detected_any = 1; pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Framework Web    : Laravel / PHP Framework [INFO]\n"); }
    if ((strstr(h, "prestashop") || strstr(h, "PrestaShop")) && pos + 120 < out_len) { detected_any = 1; pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - E-Commerce       : PrestaShop detectado [INFO]\n"); }
    if (!detected_any && pos + 100 < out_len) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Stack Web        : Sitio estatico / aplicacion personalizada sin firmas CMS publicas\n");
    return pos;
}

int fmx_tool_web_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    if (!out_buf || out_len == 0) return -1;
    if (!args || !*args) {
        snprintf(out_buf, out_len, "{\"error\":\"Indica una URL o dominio (ej. https://example.com)\"}");
        return -1;
    }


    char *base_url = calloc(512, 1);
    if (!base_url) return -1;

    if (strncmp(args, "http://", 7) == 0 || strncmp(args, "https://", 8) == 0) {
        snprintf(base_url, 512, "%s", args);
    } else {
        snprintf(base_url, 512, "https:/" "/%s", args);
    }
    size_t ulen = strcspn(base_url, " \r\n\t");
    *(base_url + ulen) = '\0';
    while (ulen > 0 && *(base_url + ulen - 1) == '/') *(base_url + --ulen) = '\0';

    CURL *curl = curl_easy_init();
    WebBuf hdr = { .data = calloc(8192, 1), .len = 0, .cap = 8192 };
    WebBuf body = { .data = calloc(16384, 1), .len = 0, .cap = 16384 };
    if (!curl || !hdr.data || !body.data) {
        if (curl) curl_easy_cleanup(curl);
        free(base_url); free(hdr.data); free(body.data);
        return -1;
    }

    long root_size = 0;
    char *saved_root_html = NULL;
    long root_code = curl_exec_reuse(curl, base_url, "GET", NULL, 0, &hdr, &body, &root_size);
    if (root_code <= 0 && strncmp(base_url, "https://", 8) == 0) {
        memmove(base_url + 4, base_url + 5, strlen(base_url + 5) + 1);
        hdr.len = 0; body.len = 0; root_size = 0;
        root_code = curl_exec_reuse(curl, base_url, "GET", NULL, 0, &hdr, &body, &root_size);
    }
    if (root_code <= 0) {
        snprintf(out_buf, out_len, "No se pudo conectar con %s.", base_url);
        curl_easy_cleanup(curl);
        free(base_url); free(hdr.data); free(body.data);
        return -1;
    }

    if (body.data && *body.data) saved_root_html = strdup(body.data);
    char *tls_info = calloc(320, 1);
    if (tls_info) inspect_tls_cert(curl, base_url, tls_info, 320);

    size_t pos = (size_t)snprintf(out_buf, out_len,
                                  "=== AUDITORIA WEB PROFUNDA (v5.0): %s ===\n"
                                  "Estado HTTP: %ld | TLS/SSL: %s\n",
                                  base_url, root_code, tls_info ? tls_info : "N/D");
    free(tls_info);

    /* 1. Cabeceras de Seguridad (CSP, HSTS, X-Frame, etc.) */
    if (pos + 64 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n[1. Cabeceras de Seguridad HTTP]\n");
    }
    const char *hlist = "Strict-Transport-Security|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy";
    char *hcopy = strdup(hlist);
    if (hcopy) {
        char *tok = strtok(hcopy, "|");
        while (tok && pos + 140 < out_len) {
            int ok = (strcasestr(hdr.data, tok) != NULL);
            const char *note = ok ? "[OK] Presente" : "[MEDIO] Ausente";
            if (ok && strcmp(tok, "Content-Security-Policy") == 0 &&
                (strcasestr(hdr.data, "unsafe-inline") || strcasestr(hdr.data, "unsafe-eval"))) {
                note = "[MEDIO] Presente con unsafe-inline/eval";
            }
            pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - %-26s : %s\n", tok, note);
            tok = strtok(NULL, "|");
        }
        free(hcopy);
    }

    /* 2. Auditoria Individual de Cookies */
    if (pos + 64 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n[2. Flags de Seguridad en Cookies]\n");
    }
    pos = audit_cookies_detail(hdr.data, out_buf, pos, out_len);

    /* 3. Metodos HTTP Peligrosos (OPTIONS, TRACE, PUT, DELETE) */
    if (pos + 64 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n[3. Metodos HTTP Peligrosos]\n");
    }
    WebBuf opt_hdr = { .data = calloc(2048, 1), .len = 0, .cap = 2048 };
    if (opt_hdr.data && pos + 160 < out_len) {
        curl_exec_reuse(curl, base_url, "OPTIONS", NULL, 0, &opt_hdr, NULL, NULL);
        char *allow = calloc(160, 1);
        if (allow) {
            extract_header_val(opt_hdr.data, "Allow:", allow, 160);
            if (*allow) {
                int danger = (strstr(allow, "PUT") || strstr(allow, "DELETE") || strstr(allow, "TRACE"));
                pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - OPTIONS Allow  : %s %s\n",
                                        allow, danger ? "[ALTO] Metodos peligrosos anunciados" : "[OK]");
            }
            free(allow);
        }
        free(opt_hdr.data);
    }

    long trace_code = curl_exec_reuse(curl, base_url, "TRACE", "X-Felmonex-Trace: 1", 0, NULL, &body, NULL);
    if (pos + 120 < out_len) {
        if (trace_code == 200 && strstr(body.data, "X-Felmonex-Trace")) {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Metodo TRACE   : [ALTO] Habilitado (Cross-Site Tracing activo)\n");
        } else {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Metodo TRACE   : [OK] Bloqueado (HTTP %ld)\n", trace_code);
        }
    }

    char *probe_put = calloc(640, 1);
    if (probe_put && pos + 140 < out_len) {
        snprintf(probe_put, 640, "%s/ns_method_probe_991.txt", base_url);
        long put_code = curl_exec_reuse(curl, probe_put, "PUT", NULL, 0, NULL, NULL, NULL);
        long del_code = curl_exec_reuse(curl, probe_put, "DELETE", NULL, 0, NULL, NULL, NULL);
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - PUT / DELETE   : PUT->HTTP %ld | DELETE->HTTP %ld %s\n",
                                put_code, del_code,
                                (put_code == 200 || put_code == 201 || del_code == 200) ? "[CRITICO] Escritura/Borrado permitido" : "[OK]");
        free(probe_put);
    }

    /* 4. Fuzzing Rapido Keep-Alive con Baseline Anti-Falsos Positivos (common.txt) */
    if (pos + 80 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "\n[4. Rutas Ocultas, APIs y Archivos Sensibles (common.txt)]\n");
    }
    char *turl = calloc(640, 1);
    long notfound_size = -1;
    long notfound_code = -1;
    if (turl) {
        snprintf(turl, 640, "%s/ns_404_baseline_check_88412", base_url);
        notfound_code = curl_exec_reuse(curl, turl, "GET", NULL, 0, NULL, &body, &notfound_size);
    }

    char wp[1024]; FILE *wfp = fopen(fmx_resolve_asset("data/wordlists/common.txt", wp, 1024) ? wp : "", "r");
    if (!wfp) wfp = fopen("/opt/felmonex/data/wordlists/common.txt", "r");
    if (!wfp) wfp = fopen("data/wordlists/common.txt", "r");

    char *wline = calloc(128, 1);
    int hits = 0;

    if (wfp && wline && turl) {
        while (fgets(wline, 128, wfp) && pos + 150 < out_len) {
            size_t l = strcspn(wline, "\r\n# ");
            *(wline + l) = '\0';
            if (l == 0) continue;

            snprintf(turl, 640, "%s/%s", base_url, wline);
            long rc = curl_exec_reuse(curl, turl, "HEAD", NULL, 0, NULL, NULL, NULL);
            if (rc == 405 || rc == 501) {
                rc = curl_exec_reuse(curl, turl, "GET", NULL, 0, NULL, &body, NULL);
            }

            if (rc == 200 || rc == 401 || rc == 403) {
                long rsize = 0;
                if (rc == 200) {
                    rc = curl_exec_reuse(curl, turl, "GET", NULL, 0, NULL, &body, &rsize);
                    if (notfound_code == 200 && rc == 200 && rsize == notfound_size) continue;
                }
                const char *sev = "[INFO]";
                if (rc == 200 && (strstr(wline, ".env") || strstr(wline, ".git") || strstr(wline, "backup") || strstr(wline, ".sql") || strstr(wline, ".bak") || strstr(wline, "docker-compose"))) {
                    sev = "[CRITICO] Archivo confidencial expuesto";
                } else if (rc == 200 && (strstr(wline, "swagger") || strstr(wline, "openapi") || strstr(wline, "api-docs") || strstr(wline, "graphql") || strstr(wline, "phpinfo") || strstr(wline, "actuator"))) {
                    sev = "[ALTO] Documentacion/Endpoint interno expuesto";
                } else if (rc == 401 || rc == 403) {
                    sev = "[INFO] Directorio protegido";
                }
                pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  + /%-24s -> HTTP %ld (%ldB) %s\n", wline, rc, rsize, sev);
                hits++;
            }
        }
    }
    if (wfp) fclose(wfp);
    if (hits == 0 && pos + 80 < out_len) {
        pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  - Sin archivos sensibles o rutas ocultas expuestas.\n");
    }

    pos = audit_cors_and_dom(curl, base_url, saved_root_html ? saved_root_html : body.data, out_buf, pos, out_len);
    pos = audit_cms_and_stack(curl, base_url, hdr.data, body.data, out_buf, pos, out_len);
    free(saved_root_html);

    if (shm) fmx_shm_add_report_sev(shm, "agent_web_sec", "web_audit", base_url, out_buf, strstr(out_buf, "[CRITICO]") ? FMX_RISK_CRITICAL : (strstr(out_buf, "[ALTO]") ? FMX_RISK_HIGH : (strstr(out_buf, "[MEDIO]") ? FMX_RISK_MEDIUM : FMX_RISK_LOW)));

    curl_easy_cleanup(curl);
    free(wline);
    free(turl);
    free(base_url);
    free(hdr.data);
    free(body.data);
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

    snprintf(ep_url, 640, "%s/fmx_nonexistent_404_probe_99182", base);
    long nf_code = perform_http_probe(ep_url, NULL, hdrs, 4096, body, 4096);
    size_t nf_len = strlen(body);
    size_t pos = (size_t)snprintf(out_buf, out_len, "=== ENUMERACION DE ENDPOINTS API Y RUTAS CRITICAS (%s) ===\n", base);
    int exposed = 0;

    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
        const char *p = *(paths + i);
        snprintf(ep_url, 640, "%s%s", base, p);
        long code = perform_http_probe(ep_url, NULL, hdrs, 4096, body, 4096);
        if (code == 200 && nf_code == 200 && strlen(body) == nf_len) continue;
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
