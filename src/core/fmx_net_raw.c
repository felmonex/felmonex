#include "felmonex/core.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static uint16_t gen_txid(void) {
    uint16_t id = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, &id, sizeof(id));
        close(fd);
        if (r == (ssize_t)sizeof(id) && id != 0) return id;
    }
    return (uint16_t)((getpid() ^ 0x4E53) | 1);
}

static void get_system_nameserver(char *out_ns, size_t max_len) {
    snprintf(out_ns, max_len, "1.1.1.1");
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) return;
    char *line = calloc(256, 1);
    char *ns = calloc(64, 1);
    if (line && ns) {
        while (fgets(line, 256, fp)) {
            if (sscanf(line, "nameserver %63s", ns) == 1) {
                struct in_addr addr;
                if (inet_pton(AF_INET, ns, &addr) == 1) {
                    snprintf(out_ns, max_len, "%s", ns);
                    break;
                }
            }
        }
    }
    free(ns);
    free(line);
    fclose(fp);
}

static uint16_t dns_type_code(const char *rr_type) {
    if (!rr_type) return 1;
    if (strcasecmp(rr_type, "A") == 0) return 1;
    if (strcasecmp(rr_type, "NS") == 0) return 2;
    if (strcasecmp(rr_type, "CNAME") == 0) return 5;
    if (strcasecmp(rr_type, "MX") == 0) return 15;
    if (strcasecmp(rr_type, "TXT") == 0) return 16;
    if (strcasecmp(rr_type, "AAAA") == 0) return 28;
    return 1;
}

static size_t dns_decode_name(const uint8_t *pkt, size_t pkt_len, size_t offset, char *out, size_t max_out) {
    if (!pkt || !out || max_out == 0 || offset >= pkt_len) return 0;
    size_t pos = offset, out_pos = 0, end_offset = 0;
    bool jumped = false;
    int hops = 0;
    while (pos < pkt_len && hops < 16) {
        uint8_t len = *(pkt + pos);
        if (len == 0) {
            if (!jumped) end_offset = pos + 1;
            *(out + out_pos) = '\0';
            return end_offset;
        }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= pkt_len) return 0;
            if (!jumped) end_offset = pos + 2;
            pos = (size_t)(((len & 0x3F) << 8) | *(pkt + pos + 1));
            jumped = true;
            hops++;
            continue;
        }
        if (len > 63) return 0;
        pos++;
        if (pos + len > pkt_len) return 0;
        if (out_pos > 0 && out_pos + 1 < max_out) *(out + out_pos++) = '.';
        for (uint8_t i = 0; i < len && out_pos + 1 < max_out; i++) {
            *(out + out_pos++) = (char)*(pkt + pos + i);
        }
        pos += len;
    }
    return 0;
}
int fmx_dns_query_raw(const char *rr_type, const char *qname, char *out, size_t max_len) {
    if (!qname || !out || max_len == 0 || !fmx_is_safe_host(qname)) return -1;
    *out = '\0';
    char *ns_ip = calloc(64, 1);
    uint8_t *pkt = calloc(512, 1);
    uint8_t *resp = calloc(1024, 1);
    if (!ns_ip || !pkt || !resp) { free(ns_ip); free(pkt); free(resp); return -1; }

    get_system_nameserver(ns_ip, 64);
    uint16_t txid = gen_txid();
    *(pkt + 0) = (uint8_t)(txid >> 8);
    *(pkt + 1) = (uint8_t)(txid & 0xFF);
    *(pkt + 2) = 0x01;
    *(pkt + 5) = 0x01;

    size_t off = 12;
    const char *p = qname;
    while (*p && off + 66 < 512) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63) { free(ns_ip); free(pkt); free(resp); return -1; }
        *(pkt + off++) = (uint8_t)l;
        memcpy(pkt + off, p, l);
        off += l;
        p += l + (dot ? 1 : 0);
    }
    *(pkt + off++) = 0x00;

    uint16_t qtype = dns_type_code(rr_type);
    *(pkt + off++) = (uint8_t)(qtype >> 8);
    *(pkt + off++) = (uint8_t)(qtype & 0xFF);
    *(pkt + off++) = 0x00;
    *(pkt + off++) = 0x01;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { free(ns_ip); free(pkt); free(resp); return -1; }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    if (inet_pton(AF_INET, ns_ip, &dst.sin_addr) != 1 ||
        sendto(fd, pkt, off, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd); free(ns_ip); free(pkt); free(resp); return -1;
    }

    ssize_t rlen = recvfrom(fd, resp, 1024, 0, NULL, NULL);
    close(fd);
    free(ns_ip);
    free(pkt);
    if (rlen < 12) { free(resp); return -1; }

    uint16_t resp_txid = (uint16_t)((*(resp + 0) << 8) | *(resp + 1));
    if (resp_txid != txid || (*(resp + 2) & 0x80) == 0) { free(resp); return -1; }

    uint16_t ancount = (uint16_t)((*(resp + 6) << 8) | *(resp + 7));
    if (ancount == 0) { free(resp); return 0; }

    size_t cur = 12;
    char *tmp_name = calloc(256, 1);
    char *val = calloc(512, 1);
    char *mx_host = calloc(256, 1);
    if (!tmp_name || !val || !mx_host) {
        free(resp); free(tmp_name); free(val); free(mx_host); return -1;
    }

    cur = dns_decode_name(resp, (size_t)rlen, cur, tmp_name, 256);
    if (cur == 0 || cur + 4 > (size_t)rlen) {
        free(resp); free(tmp_name); free(val); free(mx_host); return -1;
    }
    cur += 4;

    size_t out_pos = 0;
    int found = 0;
    for (uint16_t i = 0; i < ancount && cur + 12 <= (size_t)rlen; i++) {
        cur = dns_decode_name(resp, (size_t)rlen, cur, tmp_name, 256);
        if (cur == 0 || cur + 10 > (size_t)rlen) break;
        uint16_t rtype = (uint16_t)((*(resp + cur) << 8) | *(resp + cur + 1));
        uint16_t rdlen = (uint16_t)((*(resp + cur + 8) << 8) | *(resp + cur + 9));
        cur += 10;
        if (cur + rdlen > (size_t)rlen) break;

        memset(val, 0, 512);
        if (rtype == 1 && rdlen == 4) {
            inet_ntop(AF_INET, resp + cur, val, 512);
        } else if (rtype == 28 && rdlen == 16) {
            inet_ntop(AF_INET6, resp + cur, val, 512);
        } else if (rtype == 2 || rtype == 5) {
            (void)dns_decode_name(resp, (size_t)rlen, cur, val, 512);
        } else if (rtype == 15 && rdlen > 2) {
            uint16_t pref = (uint16_t)((*(resp + cur) << 8) | *(resp + cur + 1));
            memset(mx_host, 0, 256);
            if (dns_decode_name(resp, (size_t)rlen, cur + 2, mx_host, 256) > 0) {
                snprintf(val, 512, "%u %s", pref, mx_host);
            }
        } else if (rtype == 16 && rdlen > 0) {
            size_t tpos = 0, vpos = 0;
            while (tpos < rdlen) {
                uint8_t clen = *(resp + cur + tpos);
                tpos++;
                if (tpos + clen > rdlen) break;
                size_t copy_len = clen;
                if (vpos + copy_len >= 512) copy_len = 511 - vpos;
                if (copy_len > 0) {
                    memcpy(val + vpos, resp + cur + tpos, copy_len);
                    vpos += copy_len;
                }
                tpos += clen;
            }
            *(val + vpos) = '\0';
        }

        if (*val && out_pos + strlen(val) + 8 < max_len) {
            out_pos += (size_t)snprintf(out + out_pos, max_len - out_pos, "%s%s", out_pos > 0 ? " | " : "", val);
            found++;
        }
        cur += rdlen;
    }

    free(resp); free(tmp_name); free(val); free(mx_host);
    return found;
}
static uint16_t icmp_checksum(const void *data, size_t len) {
    uint32_t sum = 0;
    const uint16_t *p = (const uint16_t *)data;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len == 1) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

int fmx_icmp_ping_ttl(const char *ip, int timeout_ms) {
    if (!ip) return -1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1) return -1;
    if (timeout_ms <= 0) timeout_ms = 1000;

    bool is_raw = true;
    int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0) {
        is_raw = false;
        fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP);
        if (fd < 0) return -1;
    }

    int recv_ttl = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &recv_ttl, sizeof(recv_ttl));
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t *pkt = calloc(64, 1);
    uint8_t *rbuf = calloc(256, 1);
    uint8_t *cbuf = calloc(64, 1);
    if (!pkt || !rbuf || !cbuf) { close(fd); free(pkt); free(rbuf); free(cbuf); return -1; }

    struct icmphdr *icmp = (struct icmphdr *)pkt;
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    icmp->un.echo.id = htons((uint16_t)(getpid() & 0xFFFF));
    icmp->un.echo.sequence = htons(1);
    memcpy(pkt + sizeof(struct icmphdr), "FELMONEX", 8);
    icmp->checksum = icmp_checksum(pkt, sizeof(struct icmphdr) + 8);

    if (sendto(fd, pkt, sizeof(struct icmphdr) + 8, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd); free(pkt); free(rbuf); free(cbuf); return -1;
    }

    struct iovec iov = { .iov_base = rbuf, .iov_len = 256 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = 64;

    ssize_t n = recvmsg(fd, &msg, 0);
    close(fd);
    free(pkt);

    int ttl_res = -1;
    if (n > 0) {
        if (is_raw && n >= (ssize_t)sizeof(struct iphdr)) {
            const struct iphdr *iph = (const struct iphdr *)rbuf;
            if (iph->version == 4 && iph->ttl > 0) ttl_res = (int)iph->ttl;
        }
        if (ttl_res < 0) {
            for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
                if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_TTL) {
                    int ttl = 0;
                    memcpy(&ttl, CMSG_DATA(cmsg), sizeof(ttl));
                    if (ttl > 0) { ttl_res = ttl; break; }
                }
            }
        }
    }
    free(rbuf);
    free(cbuf);
    return ttl_res;
}
