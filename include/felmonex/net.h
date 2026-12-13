#ifndef FELMONEX_NET_H
#define FELMONEX_NET_H

#include "felmonex/governance.h"
#include "felmonex/tools.h"
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    const char          *bind_addr;
    uint16_t             port;
    fmx_tool_registry_t *registry;
    fmx_shm_handle_t    *shm;
    fmx_policy_t        *policy;
} fmx_webui_cfg_t;

bool fmx_url_is_safe_target(const char *url);

int  fmx_http_post_json(const char *url, const char *json_body,
                        int timeout_ms, char **out_response);
int  fmx_webui_start(const fmx_webui_cfg_t *cfg);
void fmx_webui_stop(void);

#endif
