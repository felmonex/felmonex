#define _POSIX_C_SOURCE 200809L
#include "felmonex/net.h"
#include "felmonex/fmx_webui_html.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_model_disabled = 1;
static int g_tier = 1;

static void send_bytes_resp(int fd, const char *ctype,
                            const unsigned char *body, size_t blen) {
    char *hdr = calloc(512, 1);
    if (!hdr) return;
    int hlen = snprintf(hdr, 512,
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: %s; charset=utf-8\r\n"
                        "Content-Length: %zu\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n\r\n",
                        ctype, blen);
    if (hlen > 0) {
        ssize_t w1 = write(fd, hdr, (size_t)hlen); (void)w1;
        if (body && blen > 0) { ssize_t w2 = write(fd, body, blen); (void)w2; }
    }
    free(hdr);
}

static void send_str_resp(int fd, const char *ctype, const char *body) {
    if (!body) body = "";
    send_bytes_resp(fd, ctype, (const unsigned char *)body, strlen(body));
}

static const char *find_body(const char *req) {
    const char *p = strstr(req, "\r\n\r\n");
    return p ? (p + 4) : "";
}

int fmx_webui_serve(const char *bind_ip, int port,
                    fmx_agent_cfg_t *agent_cfg,
                    fmx_tool_registry_t *tools) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return -1;

    int opt = 1;
    (void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)(port > 0 ? port : 8090));
    if (bind_ip && *bind_ip != '\0') {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 16) != 0) {
        close(srv);
        return -1;
    }

    printf("[+] Felmonex WebUI activa en http://%s:%d (Ctrl+C para salir)\n",
           (bind_ip && *bind_ip != '\0') ? bind_ip : "127.0.0.1",
           port > 0 ? port : 8090);
    fflush(stdout);

    char *brand = calloc(128, 1);
    char *req = calloc(16384, 1);
    char *resp = calloc(32768, 1);
    if (!brand || !req || !resp) {
        free(brand);
        free(req);
        free(resp);
        close(srv);
        return -1;
    }
    snprintf(brand, 128, "Felmonex");

    while (1) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) continue;

        memset(req, 0, 16384);
        ssize_t n = read(cfd, req, 16383);
        if (n <= 0) { close(cfd); continue; }

        if (strncmp(req, "GET / ", 6) == 0 || strncmp(req, "GET /?", 6) == 0) {
            send_bytes_resp(cfd, "text/html", FMX_WEBUI_HTML, FMX_WEBUI_HTML_LEN);
        } else if (strncmp(req, "GET /api/status", 15) == 0) {
            int online = (agent_cfg && agent_cfg->llm_endpoint &&
                          *agent_cfg->llm_endpoint != '\0' && !g_model_disabled) ? 1 : 0;
            snprintf(resp, 32768,
                     "{\"installed\":[true,true,false,false],\"disabled\":%s,"
                     "\"tier\":%d,\"llm_online\":%s,\"ready\":true,"
                     "\"label\":\"%s\",\"dl_log\":\"\"}",
                     g_model_disabled ? "true" : "false",
                     g_tier,
                     online ? "true" : "false",
                     brand);
            send_str_resp(cfd, "application/json", resp);
        } else if (strncmp(req, "GET /api/tier", 13) == 0) {
            if (strstr(req, "off=1")) g_model_disabled = 1;
            else if (strstr(req, "set=")) {
                const char *sp = strstr(req, "set=");
                if (sp) g_tier = atoi(sp + 4);
                g_model_disabled = 0;
            }
            send_str_resp(cfd, "text/plain", "OK");
        } else if (strncmp(req, "POST /api/branding", 18) == 0) {
            const char *b = find_body(req);
            if (*b != '\0') snprintf(brand, 128, "%.120s", b);
            send_str_resp(cfd, "text/plain", brand);
        } else if (strncmp(req, "POST /api/skill_learn", 21) == 0) {
            const char *b = find_body(req);
            if (agent_cfg && agent_cfg->registry && *b != '\0') {
                fmx_skills_record_outcome(agent_cfg->registry, "general", b, 1.0f);
                (void)fmx_skills_save_state(agent_cfg->registry);
            }
            send_str_resp(cfd, "text/plain", "OK");
        } else if (strncmp(req, "POST /api/clear_cache", 21) == 0) {
            send_str_resp(cfd, "text/plain", "OK");
        } else if (strncmp(req, "POST /api/activate", 18) == 0) {
            send_str_resp(cfd, "text/plain", "Edicion Open Core (AGPLv3) Activa");
        } else if (strncmp(req, "POST /api/chat", 14) == 0) {
            const char *prompt = find_body(req);
            memset(resp, 0, 32768);
            if (*prompt == '\0') {
                snprintf(resp, 32768, "Escribe una consulta o comando de auditoria.");
            } else if (*prompt == '/' && tools) {
                char *cmd = calloc(512, 1);
                if (cmd) {
                    snprintf(cmd, 512, "%s", prompt + 1);
                    char *sp = strchr(cmd, ' ');
                    const char *arg = "";
                    if (sp) { *sp = '\0'; arg = sp + 1; }
                    if (fmx_tools_run(tools, agent_cfg ? agent_cfg->shm : NULL,
                                      "*", cmd, arg, resp, 32768,
                                      agent_cfg ? agent_cfg->policy : NULL) != 0 && *resp == '\0') {
                        snprintf(resp, 32768, "Herramienta '%s' no encontrada o bloqueada por politica/alcance.", cmd);
                    }
                    free(cmd);
                }
            } else if (agent_cfg) {
                fmx_agent_cfg_t local_cfg = *agent_cfg;
                if (g_model_disabled) local_cfg.llm_endpoint = NULL;
                if (fmx_agent_run(&local_cfg, prompt, resp, 32768) != 0 && *resp == '\0') {
                    snprintf(resp, 32768, "Error ejecutando motor cognitivo.");
                }
            } else {
                snprintf(resp, 32768, "Motor cognitivo no inicializado.");
            }
            send_str_resp(cfd, "text/plain", resp);
        } else {
            send_str_resp(cfd, "text/plain", "Not Found");
        }
        close(cfd);
    }

    free(brand);
    free(req);
    free(resp);
    close(srv);
    return 0;
}
