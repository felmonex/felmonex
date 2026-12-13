#include "felmonex/security.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    fmx_license_info_t info;
    assert(fmx_license_verify(&info) == 0);
    assert(info.valid == 1);
    assert(strlen(info.hwid) == 64);
    fmx_license_free(&info);

    const char *chain_file = "/tmp/fmx_test_audit_chain.jsonl";
    (void)unlink(chain_file);

    fmx_audit_config_t cfg = {
        .kind = FMX_ANCHOR_STDOUT,
        .target = "stdout",
        .allow_legacy = 1,
    };
    assert(fmx_audit_chain_init_cfg(&cfg, chain_file) == 0);
    assert(fmx_audit_append(NULL, "{\"event\":\"boot\",\"ok\":true}") == 0);
    assert(fmx_audit_append(NULL, "{\"event\":\"scan\",\"target\":\"127.0.0.1\"}") == 0);
    fmx_audit_chain_close();

    uint64_t count = 0;
    assert(fmx_audit_verify_chain(chain_file, &count) == 0);
    assert(count == 2);

    FILE *fp = fopen(chain_file, "r+");
    assert(fp != NULL);
    assert(fseek(fp, 20, SEEK_SET) == 0);
    assert(fputc('X', fp) == 'X');
    fclose(fp);

    assert(fmx_audit_verify_chain(chain_file, &count) != 0);
    (void)unlink(chain_file);

    printf("[PASS] Categoria 2 (src/security) verificada 10/10\n");
    return 0;
}
