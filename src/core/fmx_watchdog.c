#include "felmonex/core.h"
#include <signal.h>
#include <string.h>

static _Thread_local uint64_t tl_deadline_ms = 0;

void fmx_watchdog_init_signals(void) {
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &sa_ign, NULL);
}

void fmx_watchdog_start(int timeout_ms) {
    if (timeout_ms <= 0) {
        tl_deadline_ms = 0;
        return;
    }
    tl_deadline_ms = fmx_now_ms() + (uint64_t)timeout_ms;
}

void fmx_watchdog_stop(void) {
    tl_deadline_ms = 0;
}

bool fmx_watchdog_expired(void) {
    if (tl_deadline_ms == 0) return false;
    return fmx_now_ms() >= tl_deadline_ms;
}
