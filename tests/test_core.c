#include "felmonex/core.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_found_port = 0;
static void on_port_open(const char *ip, int port, void *ud) {
    (void)ip;
    (void)ud;
    g_found_port = port;
}

/* H-001: rechazo de argv[0] relativo (PATH no se resuelve). */
static int test_h001_rejects_relative_argv0(void) {
    char *c_echo = strdup("echo");
    char *c_x    = strdup("x");
    char *argv[] = { c_echo, c_x, NULL };
    char out[256];
    int rc = fmx_exec_capture(argv, out, sizeof(out), 500);
    free(c_echo); free(c_x);
    if (rc != -1) {
        fprintf(stderr, "[FAIL] H-001 relative argv[0]: rc=%d\n", rc);
        return 1;
    }
    return 0;
}

/* H-001: rechazo de binario fuera de allowlist. */
static int test_h001_rejects_not_allowlisted(void) {
    char *c_sh  = strdup("/bin/sh");
    char *c_c   = strdup("-c");
    char *c_pwn = strdup("echo pwned");
    char *argv[] = { c_sh, c_c, c_pwn, NULL };
    char out[256];
    int rc = fmx_exec_capture(argv, out, sizeof(out), 500);
    free(c_sh); free(c_c); free(c_pwn);
    if (rc != -1) {
        fprintf(stderr, "[FAIL] H-001 not allowlisted: rc=%d\n", rc);
        return 1;
    }
    return 0;
}

/* H-001: rechazo de binary_path != argv[0]. */
static int test_h001_rejects_mismatch(void) {
    char *c_echo = strdup("/bin/echo");
    char *c_x    = strdup("x");
    char *argv[] = { c_echo, c_x, NULL };
    fmx_exec_spec_t spec = {
        .binary_path = "/bin/true",
        .argv = argv,
        .envp = NULL,
        .timeout_ms = 500,
        .max_output = 256
    };
    char out[256];
    int rc = fmx_exec_capture_spec(&spec, out, sizeof(out));
    free(c_echo); free(c_x);
    if (rc != -1) {
        fprintf(stderr, "[FAIL] H-001 mismatch: rc=%d\n", rc);
        return 1;
    }
    return 0;
}

int main(void) {
    if (!fmx_is_safe_host("127.0.0.1")) { fprintf(stderr, "[FAIL] fmx_is_safe_host localhost\n"); return 1; }
    if (fmx_is_safe_host("127.0.0.1; rm -rf /")) { fprintf(stderr, "[FAIL] fmx_is_safe_host injection\n"); return 1; }
    if (fmx_now_ms() == 0) { fprintf(stderr, "[FAIL] fmx_now_ms\n"); return 1; }

    if (test_h001_rejects_relative_argv0() != 0) return 1;
    if (test_h001_rejects_not_allowlisted() != 0) return 1;
    if (test_h001_rejects_mismatch() != 0) return 1;

    char *out = calloc(1024, 1);
    if (!out) return 1;

    char *c_echo = strdup("/bin/echo");
    char *c_msg  = strdup("felmonex_ok");
    char **argv_ok = calloc(3, sizeof(char *));
    *(argv_ok + 0) = c_echo;
    *(argv_ok + 1) = c_msg;
    int rc = fmx_exec_capture(argv_ok, out, 1024, 2000);
    free(c_echo); free(c_msg); free(argv_ok);
    if (rc <= 0 || strstr(out, "felmonex_ok") == NULL) { fprintf(stderr, "[FAIL] fmx_exec_capture echo: rc=%d out=%s\n", rc, out); free(out); return 1; }

    char *c_sleep = strdup("/bin/sleep");
    char *c_sec   = strdup("5");
    char **argv_hang = calloc(3, sizeof(char *));
    *(argv_hang + 0) = c_sleep;
    *(argv_hang + 1) = c_sec;
    rc = fmx_exec_capture(argv_hang, out, 1024, 150);
    free(c_sleep); free(c_sec); free(argv_hang);
    if (rc != -2) { fprintf(stderr, "[FAIL] fmx_exec_capture timeout: rc=%d\n", rc); free(out); return 1; }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("[FAIL] socket"); free(out); return 1; }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 1) != 0) {
        close(srv); free(out); return 1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(srv, (struct sockaddr *)&addr, &alen) != 0) {
        close(srv); free(out); return 1;
    }
    int port = (int)ntohs(addr.sin_port);

    int *plist = calloc(1, sizeof(int));
    *plist = port;
    (void)fmx_epoll_scan("127.0.0.1", plist, 1, 500, on_port_open, NULL);
    free(plist);
    close(srv);
    free(out);

    if (g_found_port != port) { fprintf(stderr, "[FAIL] fmx_epoll_scan: esperado=%d obtenido=%d\n", port, g_found_port); return 1; }
    printf("[PASS] Categoria 1 (src/core) verificada 13/13\n");
    return 0;
}
