#include "felmonex/net.h"
#include <curl/curl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define FMX_HTTP_MAX_RESP_BYTES (16U * 1024U * 1024U)

typedef struct {
    char  *data;
    size_t size;
    size_t cap;
    bool   overflow;
} http_buf_t;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *ud) {
    size_t realsize = size * nmemb;
    http_buf_t *b = (http_buf_t *)ud;
    if (!b || b->overflow) return 0;

    if (b->size + realsize + 1 > FMX_HTTP_MAX_RESP_BYTES) {
        b->overflow = true;
        return 0;
    }

    if (b->size + realsize + 1 > b->cap) {
        size_t new_cap = (b->cap == 0) ? 4096U : (b->cap * 2U);
        while (new_cap < b->size + realsize + 1) new_cap *= 2U;
        char *nb = realloc(b->data, new_cap);
        if (!nb) return 0;
        b->data = nb;
        b->cap  = new_cap;
    }

    memcpy(b->data + b->size, ptr, realsize);
    b->size += realsize;
    *(b->data + b->size) = '\0';
    return realsize;
}

int fmx_http_post_json(const char *url, const char *json_body,
                       int timeout_ms, char **out_response) {
    if (!url || !*url || !json_body || !out_response) return -1;
    *out_response = NULL;

    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    http_buf_t chunk;
    memset(&chunk, 0, sizeof(chunk));

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, "Accept: application/json");

    long eff_timeout = (timeout_ms > 0) ? (long)timeout_ms : 15000L;

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 3L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &chunk);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 5000L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, eff_timeout);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || chunk.overflow || http_code >= 400L) {
        free(chunk.data);
        return -1;
    }

    *out_response = chunk.data ? chunk.data : strdup("");
    return 0;
}
