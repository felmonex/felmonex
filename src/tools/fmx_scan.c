#include "felmonex/tools.h"
#include "felmonex/core.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct {
    int   *ports;
    size_t count;
    size_t cap;
} scan_hits_t;

static void on_open_port(const char *ip, int port, void *ud) {
    (void)ip;
    scan_hits_t *h = (scan_hits_t *)ud;
    if (h && h->count < h->cap) {
        *(h->ports + h->count) = port;
        h->count++;
    }
}

static int resolve_to_ipv4(const char *host, char *out_ip, size_t max_len) {
    if (!host || !*host || !out_ip || max_len < 16) return -1;
    struct in_addr a;
    if (inet_pton(AF_INET, host, &a) == 1) {
        snprintf(out_ip, max_len, "%s", host);
        return 0;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    const struct sockaddr_in *sin = (const struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &sin->sin_addr, out_ip, (socklen_t)max_len);
    freeaddrinfo(res);
    return 0;
}

static void grab_tcp_banner(const char *ip, int port, char *banner, size_t max_len) {
    if (!banner || max_len == 0) return;
    *banner = '\0';

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;

    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }

    if (port == 80 || port == 8080 || port == 8000 || port == 8443 || port == 443) {
        const char *probe = "HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n";
        (void)send(fd, probe, strlen(probe), 0);
    }

    char *raw = calloc(512, 1);
    if (raw) {
        ssize_t n = recv(fd, raw, 511, 0);
        if (n > 0) {
            size_t j = 0;
            for (ssize_t i = 0; i < n && j + 1 < max_len; i++) {
                unsigned char c = (unsigned char)*(raw + i);
                if (c == '\r' || c == '\n') { *(banner + j++) = ' '; }
                else if (isprint(c)) { *(banner + j++) = (char)c; }
            }
            *(banner + j) = '\0';
        }
        free(raw);
    }
    close(fd);
}

static const char *os_from_ttl(int ttl) {
    if (ttl <= 0) return "Desconocido (ICMP filtrado)";
    if (ttl <= 64) return "Linux / Unix / macOS (TTL inicial ~64)";
    if (ttl <= 128) return "Windows Server / Desktop (TTL inicial ~128)";
    return "Dispositivo de Red / Cisco / Solaris (TTL inicial ~255)";
}
static int run_tcp_scan_core(fmx_shm_handle_t *shm, const char *args, bool full_mode,
                             char *out_buf, size_t out_len) {
    char *target = calloc(256, 1);
    char *ip     = calloc(64, 1);
    if (!target || !ip) { free(target); free(ip); return -1; }

    if (args && *args) {
        const char *p = args;
        while (*p == ' ' || *p == '\t') p++;
        size_t l = strcspn(p, " \t\r\n");
        if (l > 0 && l < 256) memcpy(target, p, l);
    }
    if (*target == '\0') snprintf(target, 256, "127.0.0.1");

    if (!fmx_is_safe_host(target) || resolve_to_ipv4(target, ip, 64) != 0) {
        snprintf(out_buf, out_len, "[SCAN] Error: objetivo invalido o no resoluble (%s)", target);
        free(target); free(ip);
        return -1;
    }

    size_t nports = full_mode ? 1024U : 24U;
    int *plist = calloc(nports, sizeof(int));
    int *found = calloc(nports, sizeof(int));
    if (!plist || !found) { free(target); free(ip); free(plist); free(found); return -1; }

    if (full_mode) {
        for (size_t i = 0; i < nports; i++) *(plist + i) = (int)(i + 1U);
    } else {
        static const int top24[] = {
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443,
            445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443
        };
        memcpy(plist, top24, sizeof(top24));
    }

    int ttl = fmx_icmp_ping_ttl(ip, 600);
    scan_hits_t hits = { .ports = found, .count = 0, .cap = nports };

    uint64_t t0 = fmx_now_ms();
    (void)fmx_epoll_scan(ip, plist, nports, full_mode ? 300 : 250, on_open_port, &hits);
    uint64_t elapsed = fmx_now_ms() - t0;

    size_t pos = (size_t)snprintf(out_buf, out_len,
                                  "=== ESCANEO TCP EPOLL (%s -> %s) ===\n"
                                  "OS Inferido: %s (TTL=%d) | Puertos sondeados: %zu | Tiempo: %llu ms\n"
                                  "Puertos abiertos encontrados: %zu\n\n",
                                  target, ip, os_from_ttl(ttl), ttl, nports,
                                  (unsigned long long)elapsed, hits.count);

    char *banner = calloc(256, 1);
    char *detail = calloc(512, 1);
    for (size_t i = 0; i < hits.count; i++) {
        int port = *(found + i);
        if (banner) grab_tcp_banner(ip, port, banner, 256);
        fmx_risk_t sev = (port == 23 || port == 445 || port == 3389 || port == 6379) ? FMX_RISK_HIGH : FMX_RISK_LOW;
        if (pos + 256 < out_len) {
            pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                    "  [+] %s:%d/tcp OPEN  | Banner: %s\n",
                                    ip, port, (banner && *banner) ? banner : "(sin banner)");
        }
        if (shm && detail) {
            snprintf(detail, 512, "Puerto %d/tcp OPEN en %s | Banner: %s",
                     port, target, (banner && *banner) ? banner : "none");
            (void)fmx_shm_add_report_sev(shm, "agent_nextscan",
                                         full_mode ? "nextscan" : "nextscan_fast",
                                         target, detail, sev);
        }
    }

    free(banner); free(detail); free(plist); free(found); free(target); free(ip);
    return 0;
}

int fmx_tool_nextscan(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    return run_tcp_scan_core(shm, args, true, out_buf, out_len);
}

int fmx_tool_nextscan_fast(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    return run_tcp_scan_core(shm, args, false, out_buf, out_len);
}

static void lookup_mac_vendor(const char *mac, char *vendor, size_t max_len) {
    snprintf(vendor, max_len, "Desconocido");
    if (!mac || strlen(mac) < 8) return;

    char *prefix = calloc(16, 1);
    if (!prefix) return;
    for (size_t i = 0; i < 8; i++) {
        *(prefix + i) = (char)toupper((unsigned char)*(mac + i));
    }
    *(prefix + 8) = '\0';

    FILE *fp = fopen("data/mac_prefixes/oui.csv", "r");
    if (!fp) fp = fopen("/opt/felmonex/data/mac_prefixes/oui.csv", "r");
    if (!fp) { free(prefix); return; }

    char *line = calloc(256, 1);
    if (line) {
        while (fgets(line, 256, fp) != NULL) {
            if (strncmp(line, prefix, 8) == 0 && *(line + 8) == ',') {
                char *v = line + 9;
                size_t l = strcspn(v, "\r\n");
                *(v + l) = '\0';
                if (l > 0) snprintf(vendor, max_len, "%s", v);
                break;
            }
        }
        free(line);
    }
    fclose(fp);
    free(prefix);
}

int fmx_tool_net_discover(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) {
        snprintf(out_buf, out_len, "[NET_DISCOVER] No se pudo leer /proc/net/arp");
        return -1;
    }

    size_t pos = (size_t)snprintf(out_buf, out_len, "=== DESCUBRIMIENTO DE HOSTS EN RED LOCAL (/proc/net/arp + OUI) ===\n");
    char *line   = calloc(256, 1);
    char *ip     = calloc(64, 1);
    char *mac    = calloc(64, 1);
    char *dev    = calloc(64, 1);
    char *vendor = calloc(96, 1);
    int found_hosts = 0;

    if (line && ip && mac && dev && vendor && fgets(line, 256, fp) != NULL) {
        while (fgets(line, 256, fp) != NULL) {
            unsigned int flags = 0;
            if (sscanf(line, "%63s %*s 0x%x %63s %*s %63s", ip, &flags, mac, dev) == 4) {
                if (flags != 0 && strcmp(mac, "00:00:00:00:00:00") != 0) {
                    found_hosts++;
                    lookup_mac_vendor(mac, vendor, 96);
                    if (pos + 220 < out_len) {
                        pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                                "  [+] Host Activo: %-15s | MAC: %-17s (%s) | Interfaz: %s\n",
                                                ip, mac, vendor, dev);
                    }
                    if (shm) {
                        char *det = calloc(320, 1);
                        if (det) {
                            snprintf(det, 320, "Host LAN vivo %s (MAC %s | %s en %s)", ip, mac, vendor, dev);
                            (void)fmx_shm_add_report_sev(shm, "agent_nextscan", "net_discover", ip, det, FMX_RISK_LOW);
                            free(det);
                        }
                    }
                }
            }
        }
    }
    if (found_hosts == 0 && pos + 80 < out_len) {
        snprintf(out_buf + pos, out_len - pos, "  (Sin vecinos ARP activos en tabla local)\n");
    }

    free(line); free(ip); free(mac); free(dev); free(vendor);
    fclose(fp);
    return 0;
}

int fmx_tool_net_sniff(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    FILE *fp = fopen("/proc/net/dev", "r");
    if (!fp) {
        snprintf(out_buf, out_len, "[NET_SNIFF] No se pudo inspeccionar interfaces de red.");
        return -1;
    }
    size_t pos = (size_t)snprintf(out_buf, out_len, "=== TELEMETRIA DE INTERFACES Y TRAFICO DE RED ===\n");
    char *line = calloc(256, 1);
    if (line && fgets(line, 256, fp) != NULL && fgets(line, 256, fp) != NULL) {
        while (fgets(line, 256, fp) != NULL && pos + 160 < out_len) {
            char *colon = strchr(line, ':');
            if (colon) {
                *colon = '\0';
                char *iface = line;
                while (*iface == ' ') iface++;
                unsigned long long rx_bytes = 0, rx_pkts = 0, tx_bytes = 0, tx_pkts = 0;
                if (sscanf(colon + 1, "%llu %llu %*u %*u %*u %*u %*u %*u %llu %llu",
                           &rx_bytes, &rx_pkts, &tx_bytes, &tx_pkts) == 4) {
                    pos += (size_t)snprintf(out_buf + pos, out_len - pos,
                                            "  [*] Interfaz %-10s | RX: %llu pkts (%llu B) | TX: %llu pkts (%llu B)\n",
                                            iface, rx_pkts, rx_bytes, tx_pkts, tx_bytes);
                }
            }
        }
    }
    free(line);
    fclose(fp);
    if (shm) {
        (void)fmx_shm_add_report_sev(shm, "agent_nextscan", "net_sniff", "localhost",
                                     "Telemetria de interfaces de red capturada", FMX_RISK_LOW);
    }
    return 0;
}
