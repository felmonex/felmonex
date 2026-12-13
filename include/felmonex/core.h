#ifndef FELMONEX_CORE_H
#define FELMONEX_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifndef FMX_HARDEN_EXEC
#define FMX_HARDEN_EXEC 1
#endif

#ifndef FMX_HARDEN_EXPORT
#define FMX_HARDEN_EXPORT 1
#endif

#define FMX_SAFE_FREE(ptr) do { if ((ptr) != NULL) { free((void *)(ptr)); (ptr) = NULL; } } while (0)

typedef struct {
    const char *binary_path;
    char *const *argv;
    char *const *envp;
    int timeout_ms;
    size_t max_output;
} fmx_exec_spec_t;

static inline bool fmx_strlcpy(char *dst, const char *src, size_t size) {
    if (dst == NULL || src == NULL || size == 0) return false;
    size_t len = strlen(src);
    if (len >= size) { memcpy(dst, src, size - 1); *(dst + size - 1) = '\0'; return false; }
    memcpy(dst, src, len + 1);
    return true;
}

static inline bool fmx_is_safe_host(const char *s) {
    if (s == NULL || *s == '\0' || strlen(s) > 253) return false;
    if (*s == '-' || *s == '.') return false;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isalnum(c) && c != '.' && c != '-' && c != ':' && c != '_') return false;
    }
    return true;
}

bool fmx_exec_is_allowed_binary(const char *path);
uint64_t fmx_now_ms(void);
const char *fmx_resolve_asset(const char *rel_path, char *buf, size_t max_len);
int fmx_exec_capture_spec(const fmx_exec_spec_t *spec, char *out_buf, size_t max_len);
int fmx_exec_capture(char *const *argv, char *out_buf, size_t max_len, int timeout_ms);
int fmx_dns_query_raw(const char *rr_type, const char *qname, char *out, size_t max_len);
int fmx_icmp_ping_ttl(const char *ip, int timeout_ms);
int fmx_epoll_scan(const char *ip, const int *ports, size_t nports, int timeout_ms,
                   void (*cb)(const char *ip, int port, void *ud), void *ud);
void fmx_watchdog_init_signals(void);
void fmx_watchdog_start(int timeout_ms);
void fmx_watchdog_stop(void);
bool fmx_watchdog_expired(void);

#endif
