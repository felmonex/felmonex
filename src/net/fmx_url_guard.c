#define _POSIX_C_SOURCE 200809L
#include "felmonex/net.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

static bool ipv4_is_blocked(uint32_t host_ip) {
    if (host_ip == 0U) return true;
    if ((host_ip & 0xFF000000U) == 0x7F000000U) return true;
    if ((host_ip & 0xFF000000U) == 0x0A000000U) return true;
    if ((host_ip & 0xFFF00000U) == 0xAC100000U) return true;
    if ((host_ip & 0xFFFF0000U) == 0xC0A80000U) return true;
    if ((host_ip & 0xFFC00000U) == 0x64400000U) return true;
    if ((host_ip & 0xFFFF0000U) == 0xA9FE0000U) return true;
    if ((host_ip & 0xF0000000U) >= 0xE0000000U) return true;
    return false;
}

static bool ipv6_is_blocked(const struct in6_addr *a6) {
    if (!a6) return true;
    if (IN6_IS_ADDR_UNSPECIFIED(a6) || IN6_IS_ADDR_LOOPBACK(a6) || IN6_IS_ADDR_LINKLOCAL(a6) || IN6_IS_ADDR_MULTICAST(a6)) return true;
    if ((a6->s6_addr[0] & 0xFEU) == 0xFCU) return true;
    if (IN6_IS_ADDR_V4MAPPED(a6)) {
        uint32_t v4 = ((uint32_t)a6->s6_addr[12] << 24) | ((uint32_t)a6->s6_addr[13] << 16) | ((uint32_t)a6->s6_addr[14] << 8) | ((uint32_t)a6->s6_addr[15]);
        return ipv4_is_blocked(v4);
    }
    return false;
}

static bool extract_url_host(const char *url, char *host_out, size_t host_cap) {
    if (!url || !host_out || host_cap < 2) return false;
    const char *sep = strstr(url, "://");
    if (!sep) return false;
    size_t slen = (size_t)(sep - url);
    if (!((slen == 4 && strncasecmp(url, "http", 4) == 0) || (slen == 5 && strncasecmp(url, "https", 5) == 0))) return false;
    const char *p = sep + 3;
    size_t auth_end = strcspn(p, "/?#"); if (memchr(p, '@', auth_end) != NULL) return false;
    if (*p == '\0' || *p == '/' || *p == '?' || *p == '#') return false;
    size_t i = 0;
    if (*p == '[') {
        p++;
        while (*p && *p != ']' && i + 1 < host_cap) host_out[i++] = *p++;
        if (*p != ']' || i == 0) return false;
    } else {
        while (*p && *p != '/' && *p != '\\' && *p != '?' && *p != '#' && *p != ':' && i + 1 < host_cap) host_out[i++] = *p++;
        if (i == 0) return false;
    }
    host_out[i] = '\0';
    return true;
}

bool fmx_url_is_safe_target(const char *url) {
    char host[256];
    if (!extract_url_host(url, host, sizeof(host))) return false;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return false;
    bool safe = true;
    bool any_addr = false;
    for (const struct addrinfo *cur = res; cur != NULL; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET && cur->ai_addr) {
            any_addr = true;
            const struct sockaddr_in *sin = (const struct sockaddr_in *)cur->ai_addr;
            if (ipv4_is_blocked(ntohl(sin->sin_addr.s_addr))) { safe = false; break; }
        } else if (cur->ai_family == AF_INET6 && cur->ai_addr) {
            any_addr = true;
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)cur->ai_addr;
            if (ipv6_is_blocked(&sin6->sin6_addr)) { safe = false; break; }
        }
    }
    freeaddrinfo(res);
    return any_addr && safe;
}
