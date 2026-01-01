#ifndef FELMONEX_NET_H
#define FELMONEX_NET_H

#include "felmonex/ai.h"
#include "felmonex/tools.h"
#include <stddef.h>

int fmx_http_post_json(const char *url, const char *json_body,
                       int timeout_ms, char **out_response);

int fmx_webui_serve(const char *bind_ip, int port,
                    fmx_agent_cfg_t *agent_cfg,
                    fmx_tool_registry_t *tools);

#endif
