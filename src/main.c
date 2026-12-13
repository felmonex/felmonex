#include "felmonex/core.h"
#include "felmonex/governance.h"
#include "felmonex/net.h"
#include "felmonex/security.h"
#include "felmonex/tools.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

static void on_sigint(int sig) {
    (void)sig;
    fmx_webui_stop();
}

static void print_usage(const char *prog) {
    printf("Uso: %s [opciones]\n"
           "  --list                 Lista los 27 modulos nativos en C11\n"
           "  --tool <nombre>        Ejecuta un modulo directamente\n"
           "  --playbook <tipo>      Ejecuta auditoria encadenada (lan | web | host) + PDF\n"
           "  --args <argumentos>    Objetivo o parametros para --tool o --playbook\n"
           "  --pdf <ruta.pdf>       Ruta de salida del informe PDF (opcional)\n"
           "  --webui                Inicia la interfaz web local (127.0.0.1:8080)\n"
           "  --port <puerto>        Puerto para --webui (por defecto 8080)\n"
           "  --gov <ruta.json>      Politica JSON (por defecto data/governance.json)\n"
           "  --scope <ruta.txt>     Alcance autorizado (por defecto data/scope.txt)\n"
           "  --gov <ruta.json>      Politica JSON (por defecto data/governance.json)\n"
           "  --help                 Muestra esta ayuda\n",
           prog ? prog : "felmonex");
}

static int run_deterministic_playbook(fmx_tool_registry_t *reg,
                                      fmx_shm_handle_t *shm,
                                      fmx_policy_t *pol,
                                      const char *pb_name,
                                      const char *target,
                                      const char *custom_pdf) {
    const char *lan_steps[]  = { "net_discover", "tcp_scan_fast", "my_vuls", NULL };
    const char *web_steps[]  = { "web_audit", "waf_probe", "tls_audit", "my_vuls", NULL };
    const char *host_steps[] = { "post_audit", "ssh_audit", "my_vuls", NULL };

    const char **steps = NULL;
    const char *def_target = "127.0.0.1";
    char pdf_out[512];

    const char *default_pdf = "/tmp/felmonex_playbook_lan.pdf";
    if (strcmp(pb_name, "lan") == 0) {
        steps = lan_steps;
    } else if (strcmp(pb_name, "web") == 0) {
        steps = web_steps;
        def_target = "http://127.0.0.1:8080";
        default_pdf = "/tmp/felmonex_playbook_web.pdf";
    } else if (strcmp(pb_name, "host") == 0) {
        steps = host_steps;
        default_pdf = "/tmp/felmonex_playbook_host.pdf";
    } else {
        fprintf(stderr, "[ERROR] Playbook desconocido '%s'. Opciones validas: lan, web, host\n", pb_name);
        return 1;
    }

    if (custom_pdf && *custom_pdf) {
        if (strlen(custom_pdf) >= sizeof(pdf_out)) {
            fprintf(stderr, "[ERROR] La ruta del PDF es demasiado larga (max %zu caracteres).\n", sizeof(pdf_out) - 1);
            return 1;
        }
        snprintf(pdf_out, sizeof(pdf_out), "%s", custom_pdf);
    } else {
        snprintf(pdf_out, sizeof(pdf_out), "%s", default_pdf);
    }


    const char *eff_target = (target && *target) ? target : def_target;
    char *out_buf = calloc(32768, 1);
    if (!out_buf) return 1;

    printf("=== FELMONEX PLAYBOOK [%s] | Objetivo: %s ===\n", pb_name, eff_target);
    for (size_t i = 0; steps[i] != NULL; i++) {
        memset(out_buf, 0, 32768);
        const char *step_arg = (strcmp(steps[i], "my_vuls") == 0 || strcmp(steps[i], "local_hardening") == 0)
                               ? "" : eff_target;
        printf("\n[Paso %zu] Ejecutando modulo '%s'...\n", i + 1, steps[i]);
        (void)fmx_tools_run(reg, shm, "*", steps[i], step_arg, out_buf, 32768, pol);
        printf("%s\n", out_buf);
    }

    memset(out_buf, 0, 32768);
    printf("\n[Cierre] Generando Informe Ejecutivo PDF 1.4...\n");
    int pdf_rc = fmx_tools_run(reg, shm, "*", "export_pdf", pdf_out, out_buf, 32768, pol);
    printf("%s\n", out_buf);

    free(out_buf);
    return (pdf_rc < 0) ? 1 : 0;
}

int main(int argc, char **argv) {
    const char *tool_name  = NULL;
    const char *pb_name    = NULL;
    const char *tool_args  = "";
    const char *pdf_path   = NULL;
    const char *gov_path   = "data/governance.json";
    const char *sys_gov    = "/usr/share/felmonex/data/governance.json";
    const char *scope_path = "data/scope.txt";
    const char *sys_scope  = "/usr/share/felmonex/data/scope.txt";
    bool list_mode = false;
    bool web_mode  = false;
    uint16_t web_port = 8080;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--list") == 0) {
            list_mode = true;
        } else if (strcmp(argv[i], "--webui") == 0) {
            web_mode = true;
        } else if (strcmp(argv[i], "--tool") == 0 && i + 1 < argc) {
            tool_name = argv[++i];
        } else if (strcmp(argv[i], "--playbook") == 0 && i + 1 < argc) {
            pb_name = argv[++i];
        } else if (strcmp(argv[i], "--args") == 0 && i + 1 < argc) {
            tool_args = argv[++i];
        } else if (strcmp(argv[i], "--pdf") == 0 && i + 1 < argc) {
            pdf_path = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            char *endptr;
            long p_val = strtol(argv[++i], &endptr, 10);
            if (*endptr != '\0' || p_val < 1 || p_val > 65535) {
                fprintf(stderr, "[ERROR] Puerto invalido '%s'. Debe ser un numero entre 1 y 65535.\n", argv[i]);
                return 1;
            }
            web_port = (uint16_t)p_val;
        } else if (strcmp(argv[i], "--gov") == 0 && i + 1 < argc) {
            gov_path = argv[++i];
        } else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) {
            scope_path = argv[++i];
        } else {
            fprintf(stderr, "Opcion desconocida: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (web_mode && (getenv("DISPLAY") || getenv("WAYLAND_DISPLAY")) && !getenv("FMX_NO_BROWSER")) {
        int rpipe[2];
        if (pipe2(rpipe, O_CLOEXEC) == 0) {
            pid_t p1 = fork();
            if (p1 == 0) {
                close(rpipe[1]);
                pid_t p2 = fork();
                if (p2 == 0) {
                    char ok = 0; ssize_t rn = read(rpipe[0], &ok, 1); close(rpipe[0]);
                    if (rn == 1 && ok == '1') {
                        int dn = open("/dev/null", O_RDWR);
                        if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
                        char u[128]; snprintf(u, sizeof(u), "http://127.0.0.1:%u/", web_port);
                        execl("/usr/bin/firefox", "firefox", "--new-tab", u, (char *)NULL);
                        execl("/usr/bin/xdg-open", "xdg-open", u, (char *)NULL);
                    }
                    _exit(0);
                }
                close(rpipe[0]); _exit(0);
            } else if (p1 > 0) {
                close(rpipe[0]); (void)waitpid(p1, NULL, 0);
                char fdbuf[16]; snprintf(fdbuf, sizeof(fdbuf), "%d", rpipe[1]);
                setenv("FMX_READY_FD", fdbuf, 1);
            } else { close(rpipe[0]); close(rpipe[1]); }
        }
    }
    if (fmx_security_harden_process() != 0) { fprintf(stderr, "[FATAL] Fallo al aplicar seccomp/hardening del proceso.\n"); return 1; }

    fmx_tool_registry_t reg;
    if (fmx_tools_init(&reg) != 0) {
        fprintf(stderr, "[ERROR] No se pudo inicializar el registro de modulos\n");
        return 1;
    }

    if (list_mode) {
        printf("FELMONEX C11 - %zu modulos disponibles:\n", reg.count);
        for (size_t i = 0; i < reg.count; i++) {
            const fmx_tool_t *t = reg.items + i;
            printf("  %-16s [%-8s] %s\n", t->name, fmx_risk_to_str(t->default_risk), t->description);
        }
        fmx_tools_free(&reg);
        return 0;
    }

    fmx_shm_handle_t shm;
    bool has_shm = (fmx_shm_init(&shm, true) == 0);
    if (access(gov_path, R_OK) != 0) { gov_path = sys_gov; }
    if (access(scope_path, R_OK) != 0) { scope_path = sys_scope; }
    fmx_policy_t *pol = fmx_policy_load(gov_path, scope_path);
    if (!pol) { fprintf(stderr, "[FATAL] No se pudo cargar politica de gobernanza (%s). Modo fail-closed.\n", gov_path); if (has_shm) fmx_shm_destroy(&shm); fmx_tools_free(&reg); return 1; }
    const char *home = getenv("HOME"); char ac_path[512] = "/tmp/felmonex_audit.jsonl", an_path[256] = "/tmp/felmonex_anchor.jsonl";
    if (home && *home) { char fdir[256]; snprintf(fdir, sizeof(fdir), "%s/.felmonex", home); (void)mkdir(fdir, 0700); snprintf(ac_path, sizeof(ac_path), "%s/.felmonex/audit_trail.log", home); snprintf(an_path, sizeof(an_path), "%s/.felmonex/audit_anchor.log", home); }
    fmx_audit_config_t acfg = { .kind = FMX_ANCHOR_FILE, .allow_legacy = 1 }; snprintf(acfg.target, sizeof(acfg.target), "%s", an_path);
    (void)fmx_audit_chain_init_cfg(&acfg, ac_path);

    int exit_code = 0;
    if (web_mode) {
        signal(SIGINT, on_sigint);
        signal(SIGTERM, on_sigint);
        fmx_webui_cfg_t wcfg = {
            .bind_addr = "127.0.0.1",
            .port      = web_port,
            .registry  = &reg,
            .shm       = has_shm ? &shm : NULL,
            .policy    = pol
        };
        if (fmx_webui_start(&wcfg) != 0) exit_code = 1;
    } else if (pb_name) {
        exit_code = run_deterministic_playbook(&reg, has_shm ? &shm : NULL, pol,
                                               pb_name, tool_args, pdf_path);
    } else if (tool_name) {

    char *out_buf = calloc(32768, 1);
        if (!out_buf) {
            exit_code = 1;
        } else {
            int rc = fmx_tools_run(&reg, has_shm ? &shm : NULL, "*",
                                   tool_name, tool_args, out_buf, 32768, pol);
            printf("%s\n", out_buf);
            if (rc < 0) exit_code = 1;
            free(out_buf);
        }
    } else {
        print_usage(argv[0]);
    }

    fmx_audit_chain_close();
    if (pol) fmx_policy_free(pol);
    if (has_shm) fmx_shm_destroy(&shm);
    fmx_tools_free(&reg);
    return exit_code;
}
