#include "felmonex/net.h"
#include "cJSON.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t g_webui_stop = 0;

static void handle_sigint(int sig) {
    (void)sig;
    g_webui_stop = 1;
}

static const char *g_dashboard_html =
    "<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'>"
    "<title>Felmonex v2.0 - Consola Cognitiva</title>"
    "<style>body{background:#0b0f17;color:#e2e8f0;font-family:monospace;margin:24px;}"
    ".card{background:#131a26;border:1px solid #263248;border-radius:8px;padding:16px;margin-bottom:16px;}"
    "h1{color:#38bdf8;margin-top:0;}input,button{padding:10px;border-radius:6px;border:1px solid #334155;}"
    "input{background:#0f172a;color:#f8fafc;width:62%;}button{background:#0284c7;color:#fff;cursor:pointer;font-weight:bold;}"
    "pre{background:#090d14;padding:12px;border-radius:6px;overflow-x:auto;white-space:pre-wrap;color:#a7f3d0;}</style></head><body>"
    "<h1>FELMONEX v2.0 - Autonomous Cognitive Security Engine</h1>"
    "<div class='card' id='stats'>Cargando telemetria neuronal SHM...</div>"
    "<div class='card'><input id='goal' placeholder='Ej: Auditar superficie web en 127.0.0.1' value='Escaneo rapido de puertos en 127.0.0.1'/> "
    "<button onclick='runMission(false)'>Ejecutar Agente</button> "
    "<button onclick='runMission(true)' style='background:#7c3aed'>Enjambre (4 Workers)</button></div>"
    "<div class='card'><pre id='out'>Listo para operar.</pre></div>"
    "<script>async function refresh(){const r=await fetch('/api/state');const d=await r.json();"
    "document.getElementById('stats').innerHTML=`<b>Vector Dominante:</b> ${d.vector} | <b>Amenaza:</b> ${d.threat.toFixed(1)}% | "
    "<b>Neuronas Activas:</b> ${d.neurons}/24 | <b>Eventos SHM:</b> ${d.events} | <b>Hallazgos:</b> ${d.findings}`;} "
    "async function runMission(swarm){const g=document.getElementById('goal').value;document.getElementById('out').textContent='Ejecutando...';"
    "const r=await fetch('/api/mission',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({goal:g,swarm:swarm})});"
    "const d=await r.json();document.getElementById('out').textContent=d.report;refresh();} setInterval(refresh,3000);refresh();</script></body></html>";

static void send_http_resp(int fd, int status, const char *ctype, const char *body) {
    const char *st_txt = (status == 200) ? "200 OK" : "400 Bad Request";
    size_t blen = body ? strlen(body) : 0U;
    char *hdr = calloc(512, 1);
    if (!hdr) return;
    int hlen = snprintf(hdr, 512,
                        "HTTP/1.1 %s\r\nContent-Type: %s; charset=utf-8\r\n"
                        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                        st_txt, ctype, blen);
    if (hlen > 0) (void)send(fd, hdr, (size_t)hlen, 0);
    if (body && blen > 0) (void)send(fd, body, blen, 0);
    free(hdr);
}

int fmx_webui_serve(const char *bind_ip, int port,
                    fmx_agent_cfg_t *agent_cfg,
                    fmx_tool_registry_t *tools) {
    (void)tools;
    const char *ip = (bind_ip && *bind_ip) ? bind_ip : "127.0.0.1";
    int eff_port = (port > 0 && port <= 65535) ? port : 8080;

    int srv = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (srv < 0) return -1;

    int opt = 1;
    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)eff_port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1 ||
        bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv, 16) != 0) {
        close(srv);
        return -1;
    }

    signal(SIGINT, handle_sigint);
    printf("[WEBUI] Consola tactica activa en http://%s:%d (Ctrl+C para detener)\n", ip, eff_port);
    fflush(stdout);

    char *req_buf = calloc(16384, 1);
    char *rep_buf = calloc(32768, 1);
    if (!req_buf || !rep_buf) { free(req_buf); free(rep_buf); close(srv); return -1; }

    while (!g_webui_stop) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) continue;

        ssize_t n = recv(cfd, req_buf, 16383, 0);
        if (n > 0) {
            *(req_buf + n) = '\0';
            if (strncmp(req_buf, "GET / ", 6) == 0) {
                send_http_resp(cfd, 200, "text/html", g_dashboard_html);
            } else if (strncmp(req_buf, "GET /api/state ", 15) == 0) {
                fmx_shm_stats_t st;
                fmx_cognitive_state_t cog;
                memset(&st, 0, sizeof(st));
                memset(&cog, 0, sizeof(cog));
                if (agent_cfg && agent_cfg->shm) {
                    (void)fmx_shm_get_stats(agent_cfg->shm, &st);
                    (void)fmx_shm_get_cognitive_state(agent_cfg->shm, &cog);
                }
                cJSON *j = cJSON_CreateObject();
                cJSON_AddStringToObject(j, "vector", cog.vector_label ? cog.vector_label : "RECON_SURFACE");
                cJSON_AddNumberToObject(j, "threat", (double)cog.threat_score);
                cJSON_AddNumberToObject(j, "neurons", (double)cog.active_neurons);
                cJSON_AddNumberToObject(j, "events", (double)st.total_events);
                cJSON_AddNumberToObject(j, "findings", (double)st.unique_findings);
                char *js = cJSON_PrintUnformatted(j);
                cJSON_Delete(j);
                send_http_resp(cfd, 200, "application/json", js ? js : "{}");
                free(js);
                fmx_cognitive_state_free(&cog);
            } else if (strncmp(req_buf, "POST /api/mission ", 18) == 0) {
                const char *body = strstr(req_buf, "\r\n\r\n");
                body = body ? (body + 4) : "";
                cJSON *in = cJSON_Parse(body);
                cJSON *g  = in ? cJSON_GetObjectItemCaseSensitive(in, "goal") : NULL;
                cJSON *sw = in ? cJSON_GetObjectItemCaseSensitive(in, "swarm") : NULL;
                const char *goal_str = cJSON_IsString(g) ? g->valuestring : "Escaneo rapido en 127.0.0.1";
                bool use_swarm = cJSON_IsTrue(sw);

                *rep_buf = '\0';
                if (agent_cfg) {
                    if (use_swarm) (void)fmx_swarm_execute(agent_cfg, goal_str, rep_buf, 32768);
                    else (void)fmx_agent_run(agent_cfg, goal_str, rep_buf, 32768);
                }
                cJSON *out = cJSON_CreateObject();
                cJSON_AddStringToObject(out, "report", rep_buf);
                char *js = cJSON_PrintUnformatted(out);
                cJSON_Delete(out);
                cJSON_Delete(in);
                send_http_resp(cfd, 200, "application/json", js ? js : "{}");
                free(js);
            } else {
                send_http_resp(cfd, 400, "text/plain", "Ruta no soportada");
            }
        }
        close(cfd);
    }

    free(req_buf);
    free(rep_buf);
    close(srv);
    return 0;
}
