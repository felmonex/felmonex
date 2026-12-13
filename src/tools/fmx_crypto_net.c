#include "felmonex/tools.h"
#include "felmonex/core.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>

static void parse_host_port(const char *args, const char *def_host, int def_port,
                            char *out_host, size_t max_len, int *out_port) {
    snprintf(out_host, max_len, "%s", def_host);
    *out_port = def_port;
    if (!args || !*args) return;

    const char *p = args;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "https://", 8) == 0) p += 8;
    else if (strncmp(p, "http://", 7) == 0) p += 7;

    size_t l = strcspn(p, "/ \t\r\n");
    if (l == 0 || l >= max_len) return;
    char *tmp = calloc(l + 1, 1);
    if (!tmp) return;
    memcpy(tmp, p, l);

    char *colon = strchr(tmp, ':');
    if (colon) {
        *colon = '\0';
        int pt = atoi(colon + 1);
        if (pt > 0 && pt <= 65535) *out_port = pt;
    }
    if (*tmp) snprintf(out_host, max_len, "%s", tmp);
    free(tmp);
}

static int connect_tcp_timeout(const char *host, int port, int timeout_sec) {
    char *port_str = calloc(16, 1);
    if (!port_str) return -1;
    snprintf(port_str, 16, "%d", port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        free(port_str);
        return -1;
    }
    free(port_str);

    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

int fmx_tool_tls_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *host = calloc(256, 1);
    if (!host) return -1;
    int port = 443;
    parse_host_port(args, "127.0.0.1", 443, host, 256, &port);

    if (!fmx_is_safe_host(host)) {
        snprintf(out_buf, out_len, "[TLS_AUDIT] Error: host invalido (%s)", host);
        free(host); return -1;
    }

    int fd = connect_tcp_timeout(host, port, 4);
    if (fd < 0) {
        snprintf(out_buf, out_len, "[TLS_AUDIT] No se pudo conectar a %s:%d", host, port);
        free(host); return -1;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); free(host); return -1; }
    SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    (void)SSL_set_tlsext_host_name(ssl, host); (void)SSL_set1_host(ssl, host);

    /* Timeout anti-cuelgue para SSL_connect */
    int flags = fcntl(fd, F_GETFL, 0);
    (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int poll_rc = poll(&pfd, 1, 5000);
    if (poll_rc <= 0) {
        snprintf(out_buf, out_len, "[TLS_AUDIT] Timeout en handshake TLS hacia %s:%d", host, port);
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd); free(host);
        return -1;
    }
    (void)fcntl(fd, F_SETFL, flags);


    if (SSL_connect(ssl) != 1) {
        snprintf(out_buf, out_len, "[TLS_AUDIT] Handshake TLS fallido en %s:%d", host, port);
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd); free(host);
        return -1;
    }

    const char *ver    = SSL_get_version(ssl);
    const char *cipher = SSL_get_cipher_name(ssl);
    long verify_res    = SSL_get_verify_result(ssl);

    char *subj = calloc(256, 1);
    char *issr = calloc(256, 1);
    X509 *cert = SSL_get_peer_certificate(ssl);
    if (cert) {
        if (subj) (void)X509_NAME_oneline(X509_get_subject_name(cert), subj, 256);
        if (issr) (void)X509_NAME_oneline(X509_get_issuer_name(cert), issr, 256);
        X509_free(cert);
    }

    bool weak_tls = (ver && (strcmp(ver, "TLSv1") == 0 || strcmp(ver, "TLSv1.1") == 0 || strcmp(ver, "SSLv3") == 0));
    bool invalid_cert = (verify_res != X509_V_OK);

    snprintf(out_buf, out_len,
             "=== AUDITORIA CRIPTOGRAFICA TLS/SSL (%s:%d) ===\n"
             "Protocolo Negociado: %s %s\n"
             "Cipher Suite:        %s\n"
             "Validacion Cadena:   %s (code=%ld)\n"
             "Subject X.509:       %s\n"
             "Issuer X.509:        %s\n",
             host, port,
             ver ? ver : "N/D", weak_tls ? "[DEBIL / OBSOLETO]" : "[OK]",
             cipher ? cipher : "N/D",
             invalid_cert ? "NO CONFIABLE / AUTOFIRMADO" : "VALIDO", verify_res,
             (subj && *subj) ? subj : "N/D",
             (issr && *issr) ? issr : "N/D");

    if (shm) {
        char *det = calloc(512, 1);
        if (det) {
            snprintf(det, 512, "TLS %s (%s) en %s:%d | Cert=%s",
                     ver ? ver : "?", cipher ? cipher : "?", host, port,
                     invalid_cert ? "UNTRUSTED" : "OK");
            fmx_risk_t sev = weak_tls ? FMX_RISK_HIGH : (invalid_cert ? FMX_RISK_MEDIUM : FMX_RISK_LOW);
            (void)fmx_shm_add_report_sev(shm, "crypto_audit", "tls_audit", host, det, sev);
            free(det);
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    free(subj); free(issr); free(host);
    return 0;
}
int fmx_tool_ssh_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *host = calloc(256, 1);
    if (!host) return -1;
    int port = 22;
    parse_host_port(args, "127.0.0.1", 22, host, 256, &port);

    int fd = connect_tcp_timeout(host, port, 3);
    if (fd < 0) {
        snprintf(out_buf, out_len, "[SSH_AUDIT] Puerto SSH %s:%d cerrado o filtrado.", host, port);
        free(host); return -1;
    }

    char *banner = calloc(256, 1);

    /* Timeout anti-retraso para recv del banner SSH */
    struct pollfd pfd_ssh = { .fd = fd, .events = POLLIN };
    if (poll(&pfd_ssh, 1, 1000) <= 0) {
        close(fd);
        snprintf(out_buf, out_len, "[SSH_AUDIT] Timeout esperando banner de %s:%d", host, port);
        free(banner); free(host);
        return -1;
    }

    if (banner) {
        ssize_t n = recv(fd, banner, 255, 0);
        if (n > 0) *(banner + strcspn(banner, "\r\n")) = '\0';
    }
    close(fd);

    bool legacy_v1 = (banner && strncmp(banner, "SSH-1.", 6) == 0);
    snprintf(out_buf, out_len,
             "=== AUDITORIA DE SERVICIO SSH (%s:%d) ===\n"
             "Banner Identificado: %s\n"
             "Evaluacion:          %s\n",
             host, port,
             (banner && *banner) ? banner : "(sin banner)",
             legacy_v1 ? "CRITICO: Protocolo SSHv1 vulnerable" : "SSHv2 activo (verificar DisableRootLogin y PubkeyAuth)");

    if (shm) {
        char *det = calloc(384, 1);
        if (det) {
            snprintf(det, 384, "SSH en %s:%d -> %s", host, port, (banner && *banner) ? banner : "unknown");
            (void)fmx_shm_add_report_sev(shm, "crypto_audit", "ssh_audit", host, det,
                                         legacy_v1 ? FMX_RISK_CRITICAL : FMX_RISK_LOW);
            free(det);
        }
    }

    free(banner); free(host);
    return 0;
}

int fmx_tool_smb_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *host = calloc(256, 1);
    if (!host) return -1;
    int port = 445;
    parse_host_port(args, "127.0.0.1", 445, host, 256, &port);

    int fd445 = connect_tcp_timeout(host, 445, 2);
    int fd139 = connect_tcp_timeout(host, 139, 2);
    bool open445 = (fd445 >= 0);
    bool open139 = (fd139 >= 0);
    if (fd445 >= 0) close(fd445);
    if (fd139 >= 0) close(fd139);

    snprintf(out_buf, out_len,
             "=== AUDITORIA SMB / NETBIOS (%s) ===\n"
             "Puerto 445/tcp (SMB Directo): %s\n"
             "Puerto 139/tcp (NetBIOS):     %s\n"
             "Riesgo Lateral:               %s\n",
             host,
             open445 ? "ABIERTO [ALTO]" : "Cerrado",
             open139 ? "ABIERTO [MEDIO]" : "Cerrado",
             (open445 || open139) ? "Superficie SMB expuesta (auditar SMBv1 y SMB Signing)" : "Sin exposicion SMB");

    if (shm && (open445 || open139)) {
        char *det = calloc(256, 1);
        if (det) {
            snprintf(det, 256, "SMB expuesto en %s (445=%s, 139=%s)", host, open445 ? "OPEN" : "CLOSED", open139 ? "OPEN" : "CLOSED");
            (void)fmx_shm_add_report_sev(shm, "crypto_audit", "smb_audit", host, det, FMX_RISK_HIGH);
            free(det);
        }
    }
    free(host);
    return 0;
}

int fmx_tool_dns_enum(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *dom = calloc(256, 1);
    if (!dom) return -1;
    int dummy = 0;
    parse_host_port(args, "example.com", 53, dom, 256, &dummy);

    if (!fmx_is_safe_host(dom)) {
        snprintf(out_buf, out_len, "[DNS_ENUM] Dominio invalido: %s", dom);
        free(dom);
        return -1;
    }

    char *res_a  = calloc(512, 1);
    char *res_ns = calloc(512, 1);
    char *res_mx = calloc(512, 1);
    char *res_tx = calloc(1024, 1);

    if (res_a)  (void)fmx_dns_query_raw("A", dom, res_a, 512);
    if (res_ns) (void)fmx_dns_query_raw("NS", dom, res_ns, 512);
    if (res_mx) (void)fmx_dns_query_raw("MX", dom, res_mx, 512);
    if (res_tx) (void)fmx_dns_query_raw("TXT", dom, res_tx, 1024);

    snprintf(out_buf, out_len,
             "=== ENUMERACION DNS NATIVA (%s) ===\n"
             "  [A]   %s\n"
             "  [NS]  %s\n"
             "  [MX]  %s\n"
             "  [TXT] %s\n",
             dom,
             (res_a  && *res_a)  ? res_a  : "(sin registros)",
             (res_ns && *res_ns) ? res_ns : "(sin registros)",
             (res_mx && *res_mx) ? res_mx : "(sin registros)",
             (res_tx && *res_tx) ? res_tx : "(sin registros)");

    if (shm && res_a && *res_a) {
        char *det = calloc(512, 1);
        if (det) {
            snprintf(det, 512, "DNS A(%s) -> %s | NS -> %s", dom, res_a, (res_ns && *res_ns) ? res_ns : "N/D");
            (void)fmx_shm_add_report_sev(shm, "osint_module", "dns_enum", dom, det, FMX_RISK_LOW);
            free(det);
        }
    }

    free(res_a); free(res_ns); free(res_mx); free(res_tx); free(dom);
    return 0;
}

int fmx_tool_dns_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    return fmx_tool_dns_enum(shm, args, out_buf, out_len);
}

int fmx_tool_mail_sec_audit(fmx_shm_handle_t *shm, const char *args, char *out_buf, size_t out_len) {
    char *dom = calloc(256, 1);
    char *dmarc_dom = calloc(300, 1);
    char *txt_root  = calloc(1024, 1);
    char *txt_dmarc = calloc(1024, 1);
    if (!dom || !dmarc_dom || !txt_root || !txt_dmarc) {
        free(dom); free(dmarc_dom); free(txt_root); free(txt_dmarc); return -1;
    }

    int dummy = 0;
    parse_host_port(args, "example.com", 53, dom, 256, &dummy);
    snprintf(dmarc_dom, 300, "_dmarc.%s", dom);

    int r_spf = fmx_dns_query_raw("TXT", dom, txt_root, 1024);
    int r_dmc = fmx_dns_query_raw("TXT", dmarc_dom, txt_dmarc, 1024);
    if (r_spf < 0 || r_dmc < 0) { snprintf(out_buf, out_len, "[MAIL_SEC_AUDIT] Error de red consultando DNS para %s", dom); free(dom); free(dmarc_dom); free(txt_root); free(txt_dmarc); return -1; }

    bool has_spf   = (strstr(txt_root, "v=spf1") != NULL);
    bool has_dmarc = (strstr(txt_dmarc, "v=DMARC1") != NULL);
    bool strict_p  = (strstr(txt_dmarc, "p=reject") != NULL || strstr(txt_dmarc, "p=quarantine") != NULL);

    snprintf(out_buf, out_len,
             "=== AUDITORIA DE SEGURIDAD DE CORREO (%s) ===\n"
             "  - Registro SPF:   %s\n"
             "  - Registro DMARC: %s\n"
             "  - Politica Anti-Spoofing: %s\n",
             dom,
             has_spf ? "CONFIGURADO" : "AUSENTE [MEDIO]",
             has_dmarc ? txt_dmarc : "AUSENTE [MEDIO]",
             strict_p ? "ROBUSTA (reject/quarantine)" : "DEBIL / VULNERABLE A SPOOFING");

    if (shm) {
        char *det = calloc(384, 1);
        if (det) {
            snprintf(det, 384, "MailSec(%s): SPF=%s DMARC=%s", dom, has_spf ? "OK" : "MISSING", has_dmarc ? "OK" : "MISSING");
            (void)fmx_shm_add_report_sev(shm, "osint_module", "mail_sec_audit", dom, det,
                                         (!has_spf || !has_dmarc) ? FMX_RISK_MEDIUM : FMX_RISK_LOW);
            free(det);
        }
    }

    free(dom); free(dmarc_dom); free(txt_root); free(txt_dmarc);
    return 0;
}
