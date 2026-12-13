#include "felmonex/governance.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int parse_ipv4_cidr(const char *rule, uint32_t *out_net, uint32_t *out_mask) {
    if (!rule || strlen(rule) >= 64) return -1;
    char *buf = calloc(64, 1);
    if (!buf) return -1;
    memcpy(buf, rule, strlen(rule) + 1);

    char *slash = strchr(buf, '/');
    int prefix = 32;
    if (slash) {
        *slash = '\0';
        char *endp = NULL;
        long val = strtol(slash + 1, &endp, 10);
        if (endp == slash + 1 || *endp != '\0' || val < 0 || val > 32) {
            free(buf);
            return -1;
        }
        prefix = (int)val;
    }

    struct in_addr addr;
    if (inet_pton(AF_INET, buf, &addr) != 1) {
        free(buf);
        return -1;
    }
    free(buf);

    uint32_t mask = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix));
    *out_mask = mask;
    *out_net  = ntohl(addr.s_addr) & mask;
    return 0;
}

static bool match_single_rule(const char *rule, const char *clean_tgt,
                              bool target_is_ip, uint32_t tgt_ip) {
    if (!rule || !*rule || !clean_tgt || !*clean_tgt) return false;
    if (strcmp(rule, "*") == 0) return true;

    if (target_is_ip) {
        uint32_t net = 0, mask = 0;
        if (parse_ipv4_cidr(rule, &net, &mask) == 0) {
            return (tgt_ip & mask) == net;
        }
        return false;
    }

    if (*rule == '*' && *(rule + 1) == '.') {
        const char *dom = rule + 2;
        size_t dlen = strlen(dom);
        size_t tlen = strlen(clean_tgt);
        if (tlen > dlen && strcasecmp(clean_tgt + (tlen - dlen), dom) == 0) {
            return *(clean_tgt + (tlen - dlen - 1)) == '.';
        }
        return strcasecmp(clean_tgt, dom) == 0;
    }

    return strcasecmp(rule, clean_tgt) == 0;
}

bool fmx_scope_contains(const char *scope_file, const char *target) {
    if (!scope_file || !target || !*target) return false;

    const char *p = target;
    if (strncmp(p, "https://", 8) == 0) p += 8;
    else if (strncmp(p, "http://", 7) == 0) p += 7;

    size_t auth_end = strcspn(p, "/\r\n"); if (memchr(p, '@', auth_end) != NULL) return false;
    size_t len = strcspn(p, "/: \r\n\t");
    if (len == 0 || len > 253) return false;

    char *clean = calloc(len + 1, 1);
    if (!clean) return false;
    memcpy(clean, p, len);
    *(clean + len) = '\0';

    FILE *f = fopen(scope_file, "r");
    if (!f) { free(clean); return false; }

    struct in_addr ip_addr;
    bool target_is_ip = (inet_pton(AF_INET, clean, &ip_addr) == 1);
    uint32_t tgt_ip = target_is_ip ? ntohl(ip_addr.s_addr) : 0U;

    bool allowed = false;
    bool denied  = false;
    char *line = calloc(512, 1);

    if (line) {
        while (fgets(line, 512, f)) {
            char *s = line;
            while (*s && isspace((unsigned char)*s)) s++;
            if (*s == '#' || *s == '\0') continue;
            size_t slen = strlen(s);
            while (slen > 0 && isspace((unsigned char)*(s + slen - 1))) {
                *(s + --slen) = '\0';
            }
            char *comment = strchr(s, '#');
            if (comment) {
                *comment = '\0';
                slen = strlen(s);
                while (slen > 0 && isspace((unsigned char)*(s + slen - 1))) {
                    *(s + --slen) = '\0';
                }
            }
            if (*s == '\0') continue;

            if (*s == '!') {
                if (match_single_rule(s + 1, clean, target_is_ip, tgt_ip)) {
                    denied = true;
                    break;
                }
            } else {
                if (match_single_rule(s, clean, target_is_ip, tgt_ip)) {
                    allowed = true;
                }
            }
        }
        free(line);
    }

    fclose(f);
    free(clean);
    return (!denied && allowed);
}
