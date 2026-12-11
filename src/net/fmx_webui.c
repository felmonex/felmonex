#include "felmonex/net.h"
#include "cJSON.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_listen_fd = -1;
static volatile sig_atomic_t g_web_running = 0;

static const char *INDEX_HTML =
"<!doctype html><html lang='es'><head><meta charset='utf-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>FELMONEX C11</title><style>"
"body{font-family:system-ui,sans-serif;background:#0b111e;color:#e2e8f0;margin:0;padding:20px}"
"h1{color:#38bdf8;margin:0 0 8px}p{color:#94a3b8;margin:0 0 18px}"
".grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:860px){.grid{grid-template-columns:1fr}}"
".card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:16px}"
"label{display:block;font-size:13px;color:#94a3b8;margin:8px 0 4px}"
"input,select,button{width:100%;padding:10px;border-radius:6px;border:1px solid #374151;background:#0f172a;color:#f8fafc;box-sizing:border-box}"
"button{background:#0284c7;border:0;font-weight:600;cursor:pointer;margin-top:12px}"
"button:hover{background:#0369a1}"
"pre{background:#020617;border:1px solid #1e293b;border-radius:6px;padding:12px;overflow:auto;max-height:420px;font-size:12px;white-space:pre-wrap}"
".badge{display:inline-block;background:#0f172a;border:1px solid #334155;padding:3px 8px;border-radius:999px;font-size:12px;margin-right:6px}"
"</style></head><body>"
"<h1>FELMONEX Engine (C11) v" FELMONEX_VERSION_STR "</h1>"
"<p>Consola local determinista &bull; 27 modulos nativos &bull; Memoria compartida POSIX &bull; v" FELMONEX_VERSION_STR "</p>"
"<div class='grid'>"
"<div class='card'><h3>Ejecutar Modulo</h3>"
"<label>Modulo / Herramienta</label><select id='tool'></select>"
"<label>Objetivo o Argumentos (IP, CIDR, URL, dominio)</label>"
"<input id='args' placeholder='Ej: 127.0.0.1 o https://ejemplo.com'>"
"<button onclick='runTool()'>Ejecutar</button>"
"<h3 style='margin-top:18px'>Estado SHM</h3><div id='stats'>Cargando...</div>"
"<button style='background:#334155' onclick='loadFindings()'>Actualizar Hallazgos</button>"
"</div>"
"<div class='card'><h3>Salida del Modulo</h3><pre id='out'>Listo.</pre>"
"<h3>Hallazgos en SHM</h3><pre id='findings'>Sin hallazgos registrados.</pre></div>"
"</div><script>"
"async function init(){"
"const r=await fetch('/api/tools');const d=await r.json();"
"const s=document.getElementById('tool');s.innerHTML='';"
"(d.tools||[]).forEach(t=>{const o=document.createElement('option');o.value=t.name;o.textContent=t.name+' — '+t.description;s.appendChild(o);});"
"loadFindings();}"
"async function runTool(){"
"const out=document.getElementById('out');out.textContent='Ejecutando...';"
"const tool=document.getElementById('tool').value;const args=document.getElementById('args').value;"
"const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tool,args})});"
"const d=await r.json();out.textContent=d.output||JSON.stringify(d,null,2);loadFindings();}"
"async function loadFindings(){"
"const r=await fetch('/api/findings');const d=await r.json();"
"document.getElementById('stats').innerHTML="
"'<span class=\"badge\">Eventos: '+d.stats.total_events+'</span>'+"
"'<span class=\"badge\">Unicos: '+d.stats.unique_findings+'</span>'+"
"'<span class=\"badge\">Criticos: '+d.stats.critical+'</span>'+"
"'<span class=\"badge\">Altos: '+d.stats.high+'</span>';"
"const lines=(d.findings||[]).map(f=>'['+f.severity+'] ('+f.tool+') '+f.target+' -> '+f.detail+' (x'+f.hit_count+')');"
"document.getElementById('findings').textContent=lines.length?lines.join('\\n'):'Sin hallazgos registrados.';}"
"init();</script></body></html>";

static void send_response(int fd, int status, const char *ctype, const char *body) {
    const char *st_text = (status == 200) ? "OK" : (status == 400 ? "Bad Request" : "Not Found");
    size_t blen = body ? strlen(body) : 0;
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Connection: close\r\n\r\n",
        status, st_text, ctype, blen);
    if (hlen > 0) if (write(fd, hdr, (size_t)hlen) < 0) return;
    if (blen > 0) if (write(fd, body, blen) < 0) return;
}

static void handle_client(int cfd, const fmx_webui_cfg_t *cfg) {
    char req[8192];
    ssize_t n = read(cfd, req, sizeof(req) - 1);
    if (n <= 0) return;
    req[n] = '\0';

    if (strncmp(req, "GET / ", 6) == 0 || strncmp(req, "GET /index.html ", 16) == 0) {
        send_response(cfd, 200, "text/html", INDEX_HTML);
        return;
    }
    if (strncmp(req, "GET /api/tools ", 15) == 0) {
        cJSON *root = cJSON_CreateObject();
        cJSON *arr = cJSON_AddArrayToObject(root, "tools");
        for (size_t i = 0; cfg->registry && i < cfg->registry->count; i++) {
            const fmx_tool_t *t = cfg->registry->items + i;
            cJSON *it = cJSON_CreateObject();
            cJSON_AddStringToObject(it, "name", t->name);
            cJSON_AddStringToObject(it, "description", t->description);
            cJSON_AddStringToObject(it, "risk", fmx_risk_to_str(t->default_risk));
            cJSON_AddItemToArray(arr, it);
        }
        char *txt = cJSON_PrintUnformatted(root);
        send_response(cfd, 200, "application/json", txt ? txt : "{}");
        free(txt);
        cJSON_Delete(root);
        return;
    }
    if (strncmp(req, "GET /api/findings ", 18) == 0) {
        fmx_shm_stats_t st;
        memset(&st, 0, sizeof(st));
        if (cfg->shm) (void)fmx_shm_get_stats(cfg->shm, &st);

        fmx_finding_t *items = calloc(64, sizeof(fmx_finding_t));
        size_t cnt = (cfg->shm && items) ? fmx_shm_query_findings(cfg->shm, NULL, FMX_RISK_INFO, items, 64) : 0;

        cJSON *root = cJSON_CreateObject();
        cJSON *jst = cJSON_AddObjectToObject(root, "stats");
        cJSON_AddNumberToObject(jst, "total_events", (double)st.total_events);
        cJSON_AddNumberToObject(jst, "unique_findings", (double)st.unique_findings);
        cJSON_AddNumberToObject(jst, "critical", (double)st.critical_count);
        cJSON_AddNumberToObject(jst, "high", (double)st.high_count);

        cJSON *arr = cJSON_AddArrayToObject(root, "findings");
        for (size_t i = 0; i < cnt; i++) {
            cJSON *it = cJSON_CreateObject();
            cJSON_AddStringToObject(it, "module", items[i].module_name);
            cJSON_AddStringToObject(it, "tool", items[i].tool);
            cJSON_AddStringToObject(it, "target", items[i].target);
            cJSON_AddStringToObject(it, "detail", items[i].detail);
            cJSON_AddStringToObject(it, "severity", fmx_risk_to_str(items[i].severity));
            cJSON_AddNumberToObject(it, "hit_count", (double)items[i].hit_count);
            cJSON_AddItemToArray(arr, it);
        }
        if (items) {
            fmx_shm_free_findings(items, cnt);
            free(items);
        }
        char *txt = cJSON_PrintUnformatted(root);
        send_response(cfd, 200, "application/json", txt ? txt : "{}");
        free(txt);
        cJSON_Delete(root);
        return;
    }
    if (strncmp(req, "POST /api/run ", 14) == 0) {
        const char *body = strstr(req, "\r\n\r\n");
        body = body ? body + 4 : "";
        cJSON *in = cJSON_Parse(body);
        const cJSON *jtool = in ? cJSON_GetObjectItemCaseSensitive(in, "tool") : NULL;
        const cJSON *jargs = in ? cJSON_GetObjectItemCaseSensitive(in, "args") : NULL;
        if (!jtool || !cJSON_IsString(jtool) || !jtool->valuestring) {
            if (in) cJSON_Delete(in);
            send_response(cfd, 400, "application/json", "{\"error\":\"Falta campo tool\"}");
            return;
        }
        char *out_buf = calloc(16384, 1);
        int rc = -1;
        if (out_buf && cfg->registry) {
        if (cJSON_IsString(jargs) && jargs->valuestring) {
            const char *a = jargs->valuestring;
            if (strstr(a, "..") || strstr(a, ";") || strstr(a, "|") || strstr(a, "&")) {
                send_response(cfd, 400, "application/json", "{\"error\":\"Argumentos invalidos\"}");
                if (in) cJSON_Delete(in);
                free(out_buf);
                return;
            }
        }
            rc = fmx_tools_run(cfg->registry, cfg->shm, "*",
                               jtool->valuestring,
                               (cJSON_IsString(jargs) && jargs->valuestring) ? jargs->valuestring : "",
                               out_buf, 16384, cfg->policy);
        }
        cJSON *res = cJSON_CreateObject();
        cJSON_AddNumberToObject(res, "code", rc);
        cJSON_AddStringToObject(res, "output", out_buf ? out_buf : "");
        char *txt = cJSON_PrintUnformatted(res);
        send_response(cfd, 200, "application/json", txt ? txt : "{}");
        free(txt);
        free(out_buf);
        cJSON_Delete(res);
        if (in) cJSON_Delete(in);
        return;
    }
    send_response(cfd, 404, "text/plain", "Not Found");
}

int fmx_webui_start(const fmx_webui_cfg_t *cfg) {
    if (!cfg || !cfg->registry) return -1;
    uint16_t port = cfg->port ? cfg->port : 8080;
    const char *bind_ip = (cfg->bind_addr && *cfg->bind_addr) ? cfg->bind_addr : "127.0.0.1";

    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_listen_fd < 0) return -1;
    int opt = 1;
    (void)setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        close(g_listen_fd); g_listen_fd = -1; return -1;
    }
    if (bind(g_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(g_listen_fd, 32) != 0) {
        close(g_listen_fd); g_listen_fd = -1; return -1;
    }

    g_web_running = 1;
    printf("[FELMONEX] WebUI activa en http://%s:%u (Ctrl+C para salir)\n", bind_ip, port);
    fflush(stdout);

    while (g_web_running) {
        int cfd = accept(g_listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        handle_client(cfd, cfg);
        close(cfd);
    }
    if (g_listen_fd >= 0) { close(g_listen_fd); g_listen_fd = -1; }
    if (g_listen_fd >= 0) { close(g_listen_fd); g_listen_fd = -1; }
    return 0;
}

void fmx_webui_stop(void) {
    g_web_running = 0;
    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
    }
}
