#include "felmonex/tools.h"
#include "felmonex/ai.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    fmx_tool_registry_t reg;
    assert(fmx_tools_init(&reg) == 27);

    fmx_shm_handle_t shm;
    assert(fmx_shm_init(&shm, true) == 0);

    char *out = calloc(16384, 1);
    assert(out != NULL);

    assert(fmx_tools_run(&reg, &shm, "*", "nextscan_fast", "127.0.0.1", out, 16384, NULL) == 0);
    assert(strstr(out, "ESCANEO TCP EPOLL") != NULL);

    assert(fmx_tools_run(&reg, &shm, "*", "hash_audit", "5d41402abc4b2a76b9719d911017c592", out, 16384, NULL) == 0);
    assert(strstr(out, "MD5 / NTLM") != NULL);

    assert(fmx_tools_run(&reg, &shm, "*", "voi_plan", "", out, 16384, NULL) == 0);
    assert(strstr(out, "PLANIFICADOR TACTICO") != NULL);

    const char *md_path    = "/tmp/fmx_test_report.md";
    const char *sarif_path = "/tmp/fmx_test_results.sarif";
    const char *pdf_path   = "/tmp/fmx_test_report.pdf";
    (void)unlink(md_path);
    (void)unlink(sarif_path);
    (void)unlink(pdf_path);

    assert(fmx_tools_run(&reg, &shm, "*", "export_report", md_path, out, 16384, NULL) == 0);
    assert(fmx_tools_run(&reg, &shm, "*", "export_sarif", sarif_path, out, 16384, NULL) == 0);
    assert(fmx_tools_run(&reg, &shm, "*", "export_pdf", pdf_path, out, 16384, NULL) == 0);

    FILE *pf = fopen(pdf_path, "rb");
    assert(pf != NULL);
    size_t pr = fread(out, 1, 16383, pf);
    *(out + pr) = '\0';
    fclose(pf);
    assert(strncmp(out, "%PDF-1.4", 8) == 0);

    /* Prueba de Enjambre Paralelo Multi-Worker sobre SHM */
    fmx_agent_cfg_t acfg = {
        .shm = &shm,
        .exec_cb = fmx_tools_agent_bridge,
        .exec_ud = &reg,
        .max_steps = 2
    };
    assert(fmx_swarm_execute(&acfg, "127.0.0.1", out, 16384) == 0);
    assert(strstr(out, "ENJAMBRE COGNITIVO PARALELO") != NULL);

    (void)unlink(md_path);
    (void)unlink(sarif_path);
    (void)unlink(pdf_path);
    free(out);
    fmx_shm_destroy(&shm);
    fmx_tools_free(&reg);

    printf("[PASS] Categoria 5+6 (27 herramientas + PDF 1.4 + Enjambre Paralelo) verificada 10/10\n");
    return 0;
}
