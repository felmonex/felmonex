#include "felmonex/security.h"
#include "cJSON.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Estado global                                                       */
/* ------------------------------------------------------------------ */

static FILE *g_log = NULL;
static pthread_mutex_t g_chain_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_seq = 0;
static char *g_prev = NULL;

static unsigned char g_key[32];
static int g_key_ready = 0;
static fmx_audit_config_t g_cfg;
static char g_chain_path[1024];
static uint64_t g_session_start_ts = 0;
static char g_last_hmac[65] = {0};

/* ------------------------------------------------------------------ */
/* Utilidades                                                          */
/* ------------------------------------------------------------------ */

static int sha256_hex(const void *data, size_t len, char *out_hex) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (EVP_Digest(data, len, md, &md_len, EVP_sha256(), NULL) != 1 || md_len != 32)
        return -1;
    for (unsigned int i = 0; i < 32; i++)
        snprintf(out_hex + (i * 2), 3, "%02x", md[i]);
    out_hex[64] = '\0';
    return 0;
}

static int hmac_sha256_hex(const void *data, size_t len,
                           const unsigned char *key, size_t key_len,
                           char *out_hex) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (!HMAC(EVP_sha256(), key, (int)key_len, data, len, md, &md_len)) return -1;
    if (md_len != 32) return -1;
    for (unsigned int i = 0; i < 32; i++)
        snprintf(out_hex + (i * 2), 3, "%02x", md[i]);
    out_hex[64] = '\0';
    return 0;
}

static int load_key(void) {
    if (g_key_ready) return 0;
    /* TODO TPM: si /dev/tpm0 y --require-tpm, aquí va TPM2_Unseal.
     * Por ahora, clave efímera con getrandom(2). */
    ssize_t r = getrandom(g_key, sizeof(g_key), 0);
    if (r != (ssize_t)sizeof(g_key)) return -1;
    if (mlock(g_key, sizeof(g_key)) != 0) {
        fprintf(stderr, "[audit] mlock falló (%s); clave no bloqueada en RAM\n",
                strerror(errno));
    }
    g_key_ready = 1;
    return 0;
}

static void wipe_key(void) {
    if (!g_key_ready) return;
    explicit_bzero(g_key, sizeof(g_key));
    (void)munlock(g_key, sizeof(g_key));
    g_key_ready = 0;
}

static uint64_t now_epoch(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec;
}

/* ------------------------------------------------------------------ */
/* Anclaje externo                                                     */
/* ------------------------------------------------------------------ */

static int send_anchor(uint64_t last_seq, const char *last_hash,
                       const char *last_hmac) {
    if (g_cfg.kind == FMX_ANCHOR_NONE) return 0;
    char line[512];
    int n = snprintf(line, sizeof(line),
        "{\"anchor\":\"felmonex\",\"seq\":%llu,\"hash\":\"%s\","
        "\"hmac\":\"%s\",\"session_start\":%llu,\"session_end\":%llu}\n",
        (unsigned long long)last_seq, last_hash ? last_hash : "",
        last_hmac ? last_hmac : "",
        (unsigned long long)g_session_start_ts,
        (unsigned long long)now_epoch());
    if (n < 0 || (size_t)n >= sizeof(line)) return -1;

    switch (g_cfg.kind) {
    case FMX_ANCHOR_STDOUT:
        fputs(line, stdout);
        fflush(stdout);
        return 0;
    case FMX_ANCHOR_FILE: {
        int fd = open(g_cfg.target,
                      O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return -1;
        ssize_t w = write(fd, line, (size_t)n);
        close(fd);
        return (w == n) ? 0 : -1;
    }
    case FMX_ANCHOR_SYSLOG:
        /* TODO: cliente TLS a syslog remoto. Fail-closed hasta implementarlo. */
        return -ENOSYS;
    default:
        return -EINVAL;
    }
}

/* ------------------------------------------------------------------ */
/* API pública                                                         */
/* ------------------------------------------------------------------ */

int fmx_audit_chain_init_cfg(const fmx_audit_config_t *cfg, const char *path) {
    if (!path) return -EINVAL;
    if (!cfg || cfg->kind == FMX_ANCHOR_NONE) {
        fprintf(stderr,
            "[audit] FATAL: sin --audit-anchor ni TPM, la cadena de auditoría\n"
            "        no puede detectar reescritura completa. Configure\n"
            "        --audit-anchor {stdout|file:<path>|syslog:<host>:<port>}\n");
        return -EINVAL;
    }
    if (cfg->kind == FMX_ANCHOR_FILE && cfg->target[0] == '\0') return -EINVAL;
    if (cfg->kind == FMX_ANCHOR_SYSLOG && cfg->target[0] == '\0') return -EINVAL;

    pthread_mutex_lock(&g_chain_mtx);
    if (g_log) { fclose(g_log); g_log = NULL; }
    if (!g_prev) g_prev = calloc(65, 1);
    if (!g_prev) { pthread_mutex_unlock(&g_chain_mtx); return -ENOMEM; }
    g_seq = 0;
    memset(g_prev, '0', 64);
    g_prev[64] = '\0';
    g_cfg = *cfg;
    snprintf(g_chain_path, sizeof(g_chain_path), "%s", path);
    g_session_start_ts = now_epoch();

    if (load_key() != 0) {
        pthread_mutex_unlock(&g_chain_mtx);
        return -EIO;
    }

    g_log = fopen(path, "a+");
    if (!g_log) { pthread_mutex_unlock(&g_chain_mtx); return -errno; }

    /* Recuperar seq y prev de la última línea (parser simple, sin cJSON). */
    fseek(g_log, 0, SEEK_END);
    long sz = ftell(g_log);
    if (sz > 0) {
        long start = (sz > 16384) ? (sz - 16384) : 0;
        fseek(g_log, start, SEEK_SET);
        size_t to_read = (size_t)(sz - start);
        char *buf = calloc(to_read + 1, 1);
        if (buf) {
            size_t r = fread(buf, 1, to_read, g_log);
            buf[r] = '\0';
            char *last = strrchr(buf, '\n');
            if (last && last > buf) {
                *last = '\0';
                char *prev = strrchr(buf, '\n');
                prev = prev ? prev + 1 : buf;
                char *h = strstr(prev, "\"hash\":\"");
                char *s = strstr(prev, "\"seq\":");
                if (h && h + 72 <= last) memcpy(g_prev, h + 8, 64);
                if (s && s < last) g_seq = strtoull(s + 6, NULL, 10);
            }
            free(buf);
        }
    }
    fseek(g_log, 0, SEEK_END);
    pthread_mutex_unlock(&g_chain_mtx);
    return 0;
}

int fmx_audit_chain_init(const char *path) {
    fmx_audit_config_t cfg = { .kind = FMX_ANCHOR_STDOUT,
                                .target = "stdout",
                                .allow_legacy = 1 };
    fprintf(stderr, "[audit] WARN: fmx_audit_chain_init() deprecado; "
                    "use fmx_audit_chain_init_cfg()\n");
    return fmx_audit_chain_init_cfg(&cfg, path);
}

void fmx_audit_chain_close(void) {
    pthread_mutex_lock(&g_chain_mtx);
    if (g_log) {
        char last_hash[65] = {0};
        memcpy(last_hash, g_prev, 64);
        (void)send_anchor(g_seq, last_hash, g_last_hmac);
        fclose(g_log);
        g_log = NULL;
    }
    free(g_prev); g_prev = NULL;
    wipe_key();
    pthread_mutex_unlock(&g_chain_mtx);
}

int fmx_audit_append(FILE *log, const char *json_entry) {
    pthread_mutex_lock(&g_chain_mtx);
    FILE *out = log ? log : g_log;
    if (!out || !json_entry || !g_prev || !g_key_ready) {
        pthread_mutex_unlock(&g_chain_mtx);
        return -1;
    }
    int fd = fileno(out);
    if (fd >= 0) (void)flock(fd, LOCK_EX);
    char *payload = calloc(8192, 1);
    char *h_sha = calloc(65, 1);
    char *h_mac = calloc(65, 1);
    if (!payload || !h_sha || !h_mac) {
        free(payload); free(h_sha); free(h_mac);
        if (fd >= 0) (void)flock(fd, LOCK_UN);
        pthread_mutex_unlock(&g_chain_mtx);
        return -1;
    }
    int n = snprintf(payload, 8192,
                     "{\"seq\":%llu,\"prev\":\"%s\",\"payload\":%s",
                     (unsigned long long)(g_seq + 1), g_prev, json_entry);
    if (n < 0 || (size_t)n >= 8192
        || sha256_hex(payload, (size_t)n, h_sha) != 0
        || hmac_sha256_hex(payload, (size_t)n, g_key, sizeof(g_key), h_mac) != 0) {
        free(payload); free(h_sha); free(h_mac);
        if (fd >= 0) (void)flock(fd, LOCK_UN);
        pthread_mutex_unlock(&g_chain_mtx);
        return -1;
    }
    fprintf(out, "%s,\"hash\":\"%s\",\"hmac\":\"%s\"}\n", payload, h_sha, h_mac);
    fflush(out);
    memcpy(g_prev, h_sha, 65);
    memcpy(g_last_hmac, h_mac, 65);
    g_seq++;
    free(payload); free(h_sha); free(h_mac);
    if (fd >= 0) (void)flock(fd, LOCK_UN);
    pthread_mutex_unlock(&g_chain_mtx);
    return 0;
}

int fmx_audit_verify_chain_ex(const char *path, int allow_legacy,
                              uint64_t *out_verified_records) {
    if (!path) return -EINVAL;
    FILE *fp = fopen(path, "r");
    if (!fp) return -errno;

    char *line = NULL;
    size_t line_cap = 0;
    char expected_prev[65];
    memset(expected_prev, '0', 64);
    expected_prev[64] = '\0';
    uint64_t expected_seq = 1;
    int status = 0;

    while (getline(&line, &line_cap, fp) != -1) {
        size_t llen = strlen(line);
        while (llen > 0 && (line[llen-1] == '\n' || line[llen-1] == '\r'))
            line[--llen] = '\0';
        if (llen == 0) continue;

        cJSON *obj = cJSON_Parse(line);
        if (!obj) { status = -2; break; }

        cJSON *jseq  = cJSON_GetObjectItemCaseSensitive(obj, "seq");
        cJSON *jprev = cJSON_GetObjectItemCaseSensitive(obj, "prev");
        cJSON *jhash = cJSON_GetObjectItemCaseSensitive(obj, "hash");
        cJSON *jhmac = cJSON_GetObjectItemCaseSensitive(obj, "hmac");
        cJSON *jpay  = cJSON_GetObjectItemCaseSensitive(obj, "payload");

        if (!cJSON_IsNumber(jseq) || !cJSON_IsString(jprev) ||
            !cJSON_IsString(jhash) || !jpay) {
            cJSON_Delete(obj); status = -2; break;
        }
        if ((uint64_t)jseq->valuedouble != expected_seq) {
            cJSON_Delete(obj); status = -4; break;
        }
        if (strcmp(jprev->valuestring, expected_prev) != 0) {
            cJSON_Delete(obj); status = -4; break;
        }
        if (!cJSON_IsString(jhmac) && !allow_legacy) {
            cJSON_Delete(obj); status = -5; break;
        }

        /* Extraer el prefijo original byte a byte del propio registro.
         * cJSON NO preserva el orden de claves, así que reconstruir el
         * prefijo con cJSON_PrintUnformatted produce un hash distinto.
         * Se usa strstr(",\"hash\":\"") como en el código original. */
        if (strlen(jhash->valuestring) != 64) { cJSON_Delete(obj); status = -3; break; }
        char *hash_tag = NULL;
        for (char *p = line; (p = strstr(p, ",\"hash\":\"")) != NULL; p++) {
            hash_tag = p;
        }
        if (!hash_tag) { cJSON_Delete(obj); status = -2; break; }
        *hash_tag = '\0';   /* trunca line: ahora es el prefijo exacto */
        size_t plen = strlen(line);

        char sha_calc[65], hmac_calc[65];
        if (sha256_hex(line, plen, sha_calc) != 0
            || CRYPTO_memcmp(sha_calc, jhash->valuestring, 64) != 0) {
            *hash_tag = ',';
            cJSON_Delete(obj); status = -3; break;
        }
        if (cJSON_IsString(jhmac)) {
            if (!g_key_ready && !allow_legacy) {
                *hash_tag = ',';
                cJSON_Delete(obj); status = -6; break;
            }
            if (g_key_ready)
            if (strlen(jhmac->valuestring) != 64
                || hmac_sha256_hex(line, plen, g_key, sizeof(g_key), hmac_calc) != 0
                || CRYPTO_memcmp(hmac_calc, jhmac->valuestring, 64) != 0) {
                *hash_tag = ',';
                cJSON_Delete(obj); status = -3; break;
            }
        }
        *hash_tag = ',';
        memcpy(expected_prev, sha_calc, 65);

        expected_seq++;
        cJSON_Delete(obj);
    }

    free(line);
    fclose(fp);
    if (status == 0 && out_verified_records) *out_verified_records = expected_seq - 1;
    return status;
}

int fmx_audit_verify_chain(const char *path, uint64_t *out_verified_records) {
    return fmx_audit_verify_chain_ex(path, 1, out_verified_records);
}
