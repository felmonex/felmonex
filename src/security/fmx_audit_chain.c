#include "felmonex/security.h"
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>

static FILE *g_log = NULL;
static pthread_mutex_t g_chain_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_seq = 0;
static char *g_prev = NULL;

static int sha256_hex(const void *data, size_t len, char *out_hex) {
    unsigned char *md = calloc(32, 1);
    if (!md) return -1;
    unsigned int md_len = 0;
    int ok = EVP_Digest(data, len, md, &md_len, EVP_sha256(), NULL);
    if (ok != 1 || md_len != 32) { free(md); return -1; }
    for (unsigned int i = 0; i < 32; i++) {
        snprintf(out_hex + (i * 2), 3, "%02x", *(md + i));
    }
    *(out_hex + 64) = '\0';
    free(md);
    return 0;
}

int fmx_audit_chain_init(const char *path) {
    if (!path) return -1;
    pthread_mutex_lock(&g_chain_mtx);
    if (g_log) { fclose(g_log); g_log = NULL; }
    if (!g_prev) g_prev = calloc(65, 1);
    if (!g_prev) { pthread_mutex_unlock(&g_chain_mtx); return -1; }
    g_seq = 0;
    memset(g_prev, '0', 64);
    *(g_prev + 64) = '\0';

    g_log = fopen(path, "a+");
    if (!g_log) { pthread_mutex_unlock(&g_chain_mtx); return -1; }

    fseek(g_log, 0, SEEK_END);
    long sz = ftell(g_log);
    if (sz > 0) {
        long start = (sz > 16384) ? (sz - 16384) : 0;
        fseek(g_log, start, SEEK_SET);
        size_t to_read = (size_t)(sz - start);
        char *buf = calloc(to_read + 1, 1);
        if (buf) {
            size_t r = fread(buf, 1, to_read, g_log);
            *(buf + r) = '\0';
            char *last = strrchr(buf, '\n');
            if (last && last > buf) {
                char *prev = last - 1;
                while (prev > buf && *(prev - 1) != '\n') prev--;
                char *h = strstr(prev, "\"hash\":\"");
                char *s = strstr(prev, "\"seq\":");
                if (h && h + 72 <= last) { memcpy(g_prev, h + 8, 64); *(g_prev + 64) = '\0'; }
                if (s && s < last) g_seq = strtoull(s + 6, NULL, 10);
            }
            free(buf);
        }
    }
    fseek(g_log, 0, SEEK_END);
    pthread_mutex_unlock(&g_chain_mtx);
    return 0;
}

void fmx_audit_chain_close(void) {
    pthread_mutex_lock(&g_chain_mtx);
    if (g_log) { fclose(g_log); g_log = NULL; }
    free(g_prev); g_prev = NULL;
    pthread_mutex_unlock(&g_chain_mtx);
}

int fmx_audit_append(FILE *log, const char *json_entry) {
    pthread_mutex_lock(&g_chain_mtx);
    FILE *out = log ? log : g_log;
    if (!out || !json_entry || !g_prev) { pthread_mutex_unlock(&g_chain_mtx); return -1; }
    int fd = fileno(out);
    if (fd >= 0) (void)flock(fd, LOCK_EX);
    char *payload = calloc(8192, 1);
    char *hex = calloc(65, 1);
    if (!payload || !hex) {
        free(payload); free(hex);
        if (fd >= 0) (void)flock(fd, LOCK_UN);
        pthread_mutex_unlock(&g_chain_mtx);
        return -1;
    }
    int n = snprintf(payload, 8192, "{\"seq\":%llu,\"prev\":\"%s\",\"payload\":%s",
                     (unsigned long long)(g_seq + 1), g_prev, json_entry);
    if (n < 0 || (size_t)n >= 8192 || sha256_hex(payload, (size_t)n, hex) != 0) {
        free(payload); free(hex);
        if (fd >= 0) (void)flock(fd, LOCK_UN);
        pthread_mutex_unlock(&g_chain_mtx);
        return -1;
    }
    fprintf(out, "%s,\"hash\":\"%s\"}\n", payload, hex);
    fflush(out);
    memcpy(g_prev, hex, 65);
    g_seq++;
    free(payload); free(hex);
    if (fd >= 0) (void)flock(fd, LOCK_UN);
    pthread_mutex_unlock(&g_chain_mtx);
    return 0;
}

int fmx_audit_verify_chain(const char *path, uint64_t *out_verified_records) {
    if (!path) return -1;
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    char *expected_prev = calloc(65, 1);
    char *recorded_hash = calloc(65, 1);
    char *computed_hash = calloc(65, 1);
    char *prefix_check  = calloc(256, 1);
    char *line          = calloc(16384, 1);
    if (!expected_prev || !recorded_hash || !computed_hash || !prefix_check || !line) {
        free(expected_prev); free(recorded_hash); free(computed_hash); free(prefix_check); free(line);
        fclose(fp); return -1;
    }
    memset(expected_prev, '0', 64);
    uint64_t expected_seq = 1;
    int status = 0;
    while (fgets(line, 16384, fp)) {
        *(line + strcspn(line, "\r\n")) = '\0';
        if (*line == '\0') continue;
        char *hash_tag = strstr(line, ",\"hash\":\"");
        if (!hash_tag || strlen(hash_tag) != 75) { status = -2; break; }
        memcpy(recorded_hash, hash_tag + 9, 64);
        *(recorded_hash + 64) = '\0';
        *hash_tag = '\0';
        if (sha256_hex(line, strlen(line), computed_hash) != 0 || strcmp(recorded_hash, computed_hash) != 0) {
            status = -3; break;
        }
        snprintf(prefix_check, 256, "{\"seq\":%llu,\"prev\":\"%s\",", (unsigned long long)expected_seq, expected_prev);
        if (strncmp(line, prefix_check, strlen(prefix_check)) != 0) { status = -4; break; }
        memcpy(expected_prev, computed_hash, 65);
        expected_seq++;
    }
    free(expected_prev); free(recorded_hash); free(computed_hash); free(prefix_check); free(line);
    fclose(fp);
    if (status == 0 && out_verified_records) *out_verified_records = expected_seq - 1;
    return status;
}
