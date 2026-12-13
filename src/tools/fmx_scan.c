#include <ifaddrs.h>
#include <time.h>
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

/* H-004: resuelve el target a TODAS sus IPs, valida cada una contra
 * data/scope.txt, y devuelve la primera IP válida.
 * - Si alguna IP resuelta queda fuera de scope, rechaza el target
 *   completo (cierra el TOCTOU de DNS rebinding).
 * - El escaneo posterior usa la IP devuelta, NUNCA re-resuelve.
 * Devuelve 0 en éxito, -1 en rechazo o error de resolución. */
static int fmx_resolve_and_validate(const char *target, char *out_ip, size_t max_len) {
    if (!target || !*target || !out_ip || max_len < 16) return -1;

    /* IP literal: validar directamente, sin getaddrinfo. */
    struct in_addr lit;
    if (inet_pton(AF_INET, target, &lit) == 1) {
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &lit, ip_str, sizeof(ip_str));
        char scope_path[512];
        if (!fmx_resolve_asset("data/scope.txt", scope_path, sizeof(scope_path))) return -1;
        if (!fmx_scope_contains(scope_path, ip_str)) return -1;
        snprintf(out_ip, max_len, "%s", ip_str);
        return 0;
    }

    /* Hostname: resolver todas las IPv4 y validar cada una. */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(target, NULL, &hints, &res) != 0 || !res) return -1;

    char scope_path[512];
    if (!fmx_resolve_asset("data/scope.txt", scope_path, sizeof(scope_path))) {
        freeaddrinfo(res);
        return -1;
    }

    char first_ip[INET_ADDRSTRLEN] = {0};
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        char ip_str[INET_ADDRSTRLEN];
        const struct sockaddr_in *sin = (const struct sockaddr_in *)p->ai_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str))) {
            freeaddrinfo(res);
            return -1;
        }
        if (!fmx_scope_contains(scope_path, ip_str)) {
            /* Cualquier IP fuera de scope → rechazo total. */
            freeaddrinfo(res);
            return -1;
        }
        if (first_ip[0] == '\0') {
            memcpy(first_ip, ip_str, sizeof(first_ip));
        }
    }
    freeaddrinfo(res);
    if (first_ip[0] == '\0') return -1;
    snprintf(out_ip, max_len, "%s", first_ip);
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
        if (l >= 256) {
            snprintf(out_buf, out_len, "[SCAN] Error: el objetivo excede los 255 caracteres permitidos.");
            free(target); free(ip);
            return -1;
        }
        if (l > 0) {
            memcpy(target, p, l);
            target[l] = '\0';
        }
    }
    if (*target == '\0') snprintf(target, 256, "127.0.0.1");


    if (!fmx_is_safe_host(target) || fmx_resolve_and_validate(target, ip, 64) != 0) {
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
            (void)fmx_shm_add_report_sev(shm, "net_scanner",
                                         full_mode ? "tcp_scan" : "tcp_scan_fast",
                                         target, detail, sev);
        }
    }

    free(banner); free(detail); free(plist); free(found); free(target); free(ip);
    return 0;
}

int fmx_tool_tcp_scan(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    return run_tcp_scan_core(shm, args, true, out_buf, out_len);
}

int fmx_tool_tcp_scan_fast(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    return run_tcp_scan_core(shm, args, false, out_buf, out_len);
}

static bool is_locally_administered_mac(const char *mac) {
    if (!mac || strlen(mac) < 2) return false;
    char c = (char)toupper((unsigned char)*(mac + 1));
    return (c == '2' || c == '6' || c == 'A' || c == 'E');
}

static void lookup_mac_vendor(const char *mac, char *vendor, size_t max_len) {
    snprintf(vendor, max_len, "Desconocido");
    if (!mac || strlen(mac) < 8) return;
    char *prefix = calloc(16, 1);
    if (!prefix) return;
    for (size_t i = 0; i < 8; i++) *(prefix + i) = (char)toupper((unsigned char)*(mac + i));
    *(prefix + 8) = '\0';
    FILE *fp = fopen("data/mac_prefixes/oui.csv", "r");
    if (!fp) fp = fopen("/opt/felmonex/data/mac_prefixes/oui.csv", "r");
    if (fp) {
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
    }
    if (strcmp(vendor, "Desconocido") == 0 && is_locally_administered_mac(mac)) {
        snprintf(vendor, max_len, "MAC Privada (Movil)");
    }
    free(prefix);
}

static bool tcp_port_open_fast(const char *ip, uint16_t port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return false;
    int fl = fcntl(s, F_GETFL, 0);
    (void)fcntl(s, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(s); return false; }
    int rc = connect(s, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0) { close(s); return true; }
    fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
    struct timeval tv = {0, 65000};
    bool open = false;
    if (select(s + 1, NULL, &wfds, NULL, &tv) > 0) {
        int err = 0; socklen_t elen = sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) open = true;
    }
    close(s);
    return open;
}

static const char *detect_os_multifactor(const char *ip, const char *mac, const char *vendor) {
    if (tcp_port_open_fast(ip, 445) || tcp_port_open_fast(ip, 135) || tcp_port_open_fast(ip, 3389)) return "Windows (SMB/RPC/RDP)";
    if (tcp_port_open_fast(ip, 62078) || tcp_port_open_fast(ip, 7000) || tcp_port_open_fast(ip, 5000) || (vendor && strstr(vendor, "Apple"))) return "Apple (iPhone/iPad/macOS)";
    if (tcp_port_open_fast(ip, 5555) || tcp_port_open_fast(ip, 8008) || tcp_port_open_fast(ip, 8009)) return "Android / Google Cast";
    if (vendor && (strstr(vendor, "Samsung") || strstr(vendor, "Xiaomi") || strstr(vendor, "Motorola") || strstr(vendor, "Huawei"))) return "Android / Movil";
    if (vendor && (strstr(vendor, "SmartTV") || strstr(vendor, "Roku") || strstr(vendor, "Amazon") || strstr(vendor, "Espressif"))) return "Smart TV / IoT";
    if (vendor && strstr(vendor, "Router")) return "Router / Gateway";
    if (is_locally_administered_mac(mac)) return "Android / iOS (MAC Privada)";
    int ttl = fmx_icmp_ping_ttl(ip, 250);
    if (ttl > 0 && ttl <= 64) return "Linux / Android / Router (TTL ~64)";
    if (ttl > 64 && ttl <= 128) return "Windows (TTL ~128)";
    if (ttl > 128) return "Router / Red (TTL ~255)";
    if (vendor && strstr(vendor, "PC")) return "Windows / Linux PC";
    return "Dispositivo Activo (Firewall estricto)";
}
static void active_lan_arp_sweep(void) {
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) return;
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp < 0) { freeifaddrs(ifaddr); return; }
    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (strcmp(ifa->ifa_name, "lo") == 0) continue;
        struct sockaddr_in sa_copy;
        memcpy(&sa_copy, ifa->ifa_addr, sizeof(sa_copy));
        uint32_t ip_host = ntohl(sa_copy.sin_addr.s_addr);
        uint32_t base = ip_host & 0xFFFFFF00u;
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(9);
        for (uint32_t i = 1; i <= 254; i++) {
            uint32_t target = base | i;
            if (target == ip_host) continue;
            dst.sin_addr.s_addr = htonl(target);
            (void)sendto(udp, "", 1, 0, (struct sockaddr *)&dst, sizeof(dst));
        }
    }
    close(udp);
    freeifaddrs(ifaddr);
    struct timespec ts = {0, 180000000L};
    nanosleep(&ts, NULL);
}

int fmx_tool_net_discover(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    (void)args;
    if (!out_buf || out_len == 0) return -1;
    active_lan_arp_sweep();
    FILE *fp = fopen("/proc/net/arp", "r");
    if (!fp) { snprintf(out_buf, out_len, "[NET_DISCOVER] No se pudo leer /proc/net/arp"); return -1; }
    size_t pos = (size_t)snprintf(out_buf, out_len, "=== INVENTARIO DE RED LOCAL (BARRIDO /24 + OUI + DETECCION SO) ===\n");
    char *line = calloc(256, 1), *ip = calloc(64, 1), *mac = calloc(64, 1), *dev = calloc(64, 1), *vendor = calloc(96, 1);
    int found_hosts = 0;
    if (line && ip && mac && dev && vendor && fgets(line, 256, fp) != NULL) {
        while (fgets(line, 256, fp) != NULL && pos + 240 < out_len) {
            unsigned int flags = 0;
            if (sscanf(line, "%63s %*s 0x%x %63s %*s %63s", ip, &flags, mac, dev) == 4) {
                if (strcmp(mac, "00:00:00:00:00:00") == 0) continue;
                found_hosts++;
                lookup_mac_vendor(mac, vendor, 96);
                const char *os_est = detect_os_multifactor(ip, mac, vendor);
                pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  #%d IP: %-15s | MAC: %-17s | Fabricante: %-18s | SO: %s | IF: %s\n", found_hosts, ip, mac, vendor, os_est, dev);
            }
        }
    }
    if (found_hosts == 0 && pos + 80 < out_len) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "  (Sin vecinos activos en red local)\n");
    else if (pos + 80 < out_len) pos += (size_t)snprintf(out_buf + pos, out_len - pos, "Total dispositivos conectados detectados: %d\n", found_hosts);
    if (shm) (void)fmx_shm_add_report_sev(shm, "net_scanner", "net_discover", "LAN", out_buf, FMX_RISK_LOW);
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
        (void)fmx_shm_add_report_sev(shm, "net_scanner", "net_sniff", "localhost",
                                     "Telemetria de interfaces de red capturada", FMX_RISK_LOW);
    }
    return 0;
}
