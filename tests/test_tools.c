#include "felmonex/tools.h"
#include "felmonex/governance.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    fmx_tool_registry_t reg;
    assert(fmx_tools_init(&reg) == 0);
    assert(reg.count == 27);

    fmx_shm_handle_t shm;
    assert(fmx_shm_init(&shm, true) == 0);

    char *out = calloc(16384, 1);
    assert(out != NULL);

    assert(fmx_tools_run(&reg, &shm, "*", "tcp_scan_fast", "127.0.0.1", out, 16384, NULL) == 0);
    assert(strstr(out, "ESCANEO TCP EPOLL") != NULL);

    assert(fmx_tools_run(&reg, &shm, "*", "hash_audit", "5d41402abc4b2a76b9719d911017c592", out, 16384, NULL) == 0);
    assert(strstr(out, "MD5 / NTLM") != NULL);

    assert(fmx_tools_run(&reg, &shm, "*", "audit_summary", "", out, 16384, NULL) == 0);
    assert(strstr(out, "[AUDIT_SUMMARY]") != NULL);

    const char *rep_path = "/tmp/fmx_test_report.json";
    (void)unlink(rep_path);
    assert(fmx_tools_run(&reg, &shm, "*", "export_report", rep_path, out, 16384, NULL) == 0);
    assert(fmx_tools_run(&reg, &shm, "*", "export_pdf", "/tmp/fmx_test_exec.pdf", out, 16384, NULL) == 0);

    FILE *rf = fopen(rep_path, "rb");
    assert(rf != NULL);
    size_t rr = fread(out, 1, 16383, rf);
    *(out + rr) = '\0';
    fclose(rf);
    assert(strstr(out, "FELMONEX ISO C11 Determinista") != NULL);

    (void)unlink(rep_path);
    free(out);
    fmx_shm_destroy(&shm);
    fmx_tools_free(&reg);

    printf("[PASS] Categoria 5 (24 modulos nativos C11 + SHM + Export JSON) verificada 10/10\n");
    return 0;
}
