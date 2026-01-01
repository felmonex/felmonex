#include "felmonex/core.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define FMX_EPOLL_MAX_CONCURRENT 2048

typedef struct {
    int      fd;
    int      port;
    uint64_t deadline_ms;
    bool     in_use;
} pending_slot_t;

int fmx_epoll_scan(const char *ip, const int *ports, size_t nports,
                   int timeout_ms,
                   void (*cb)(const char *ip, int port, void *ud),
                   void *ud) {
    if (!ip || !ports || nports == 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) return -2;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -3;

    pending_slot_t *pend = calloc(FMX_EPOLL_MAX_CONCURRENT, sizeof(pending_slot_t));
    if (!pend) { close(ep); return -4; }

    int eff_timeout = (timeout_ms > 0) ? timeout_ms : 250;
    size_t next = 0, inflight = 0;

    while (next < nports || inflight > 0) {
        if (fmx_watchdog_expired()) break;

        while (inflight < FMX_EPOLL_MAX_CONCURRENT && next < nports) {
            int port = ports[next];
            if (port < 1 || port > 65535) { next++; continue; }

            int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0) { next++; continue; }

            addr.sin_port = htons((uint16_t)port);
            int r = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
            if (r == 0) {
                if (cb) cb(ip, port, ud);
                close(fd);
            } else if (errno == EINPROGRESS) {
                size_t slot = FMX_EPOLL_MAX_CONCURRENT;
                for (size_t s = 0; s < FMX_EPOLL_MAX_CONCURRENT; s++) {
                    if (!pend[s].in_use) { slot = s; break; }
                }
                if (slot == FMX_EPOLL_MAX_CONCURRENT) {
                    close(fd);
                } else {
                    struct epoll_event ev;
                    memset(&ev, 0, sizeof(ev));
                    ev.events = EPOLLOUT | EPOLLERR | EPOLLHUP;
                    ev.data.u32 = (uint32_t)slot;
                    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
                        close(fd);
                    } else {
                        pend[slot].fd          = fd;
                        pend[slot].port        = port;
                        pend[slot].deadline_ms = fmx_now_ms() + (uint64_t)eff_timeout;
                        pend[slot].in_use      = true;
                        inflight++;
                    }
                }
            } else {
                close(fd);
            }
            next++;
        }

        struct epoll_event events[64];
        int wait_ms = (eff_timeout < 100) ? eff_timeout : 100;
        int n = epoll_wait(ep, events, 64, wait_ms);
        if (n < 0 && errno != EINTR) break;

        for (int i = 0; i < n; i++) {
            uint32_t s = events[i].data.u32;
            if (s < FMX_EPOLL_MAX_CONCURRENT && pend[s].in_use) {
                int fd = pend[s].fd;
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                    if (cb) cb(ip, pend[s].port, ud);
                }
                (void)epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
                close(fd);
                pend[s].in_use = false;
                inflight--;
            }
        }

        uint64_t now = fmx_now_ms();
        for (size_t s = 0; s < FMX_EPOLL_MAX_CONCURRENT; s++) {
            if (pend[s].in_use && pend[s].deadline_ms <= now) {
                (void)epoll_ctl(ep, EPOLL_CTL_DEL, pend[s].fd, NULL);
                close(pend[s].fd);
                pend[s].in_use = false;
                inflight--;
            }
        }
    }

    for (size_t s = 0; s < FMX_EPOLL_MAX_CONCURRENT; s++) {
        if (pend[s].in_use) {
            (void)epoll_ctl(ep, EPOLL_CTL_DEL, pend[s].fd, NULL);
            close(pend[s].fd);
        }
    }

    free(pend);
    close(ep);
    return 0;
}
