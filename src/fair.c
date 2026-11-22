#include "fair.h"

#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#define FAIR_SCALE (UINT64_C(1) << 20)

static void wake(fair_group_t *g, unsigned index) {
    unsigned char one = 1;
    ssize_t n;
    do { n = write(g->wake_write[index], &one, sizeof(one)); } while (n < 0 && errno == EINTR);
    /* EAGAIN means an earlier wake is already pending. */
}

int fair_group_init(fair_group_t *g, unsigned count) {
    memset(g, 0, sizeof(*g));
    for (unsigned i = 0; i < FAIR_MAX_CONNECTIONS; i++) g->wake_fd[i] = g->wake_write[i] = -1;
    if (!count || count > FAIR_MAX_CONNECTIONS || pthread_mutex_init(&g->lock, NULL) != 0) return -1;
    for (; g->count < count; g->count++) {
        /* Vendor 2.6 kernels may omit eventfd; a nonblocking pipe also wakes
         * poll() and works on the MIPS target. */
        int fds[2];
        if (pipe(fds) != 0) { fair_group_destroy(g); return -1; }
        for (unsigned i = 0; i < 2; i++) {
            if (fcntl(fds[i], F_SETFL, O_NONBLOCK) < 0 ||
                fcntl(fds[i], F_SETFD, FD_CLOEXEC) < 0) {
                close(fds[0]); close(fds[1]); fair_group_destroy(g); return -1;
            }
        }
        g->wake_fd[g->count] = fds[0];
        g->wake_write[g->count] = fds[1];
    }
    return 0;
}

void fair_group_destroy(fair_group_t *g) {
    for (unsigned i = 0; i < g->count; i++) { close(g->wake_fd[i]); close(g->wake_write[i]); }
    g->count = 0;
    pthread_mutex_destroy(&g->lock);
}

void fair_group_drain_wake(fair_group_t *g, unsigned index) {
    unsigned char value[256];
    ssize_t n;
    do { n = read(g->wake_fd[index], value, sizeof(value)); } while (n > 0 || (n < 0 && errno == EINTR));
}

void fair_group_update(fair_group_t *g, int dir, unsigned index, unsigned flows) {
    pthread_mutex_lock(&g->lock);
    unsigned old = g->direction[dir].slots[index].flows;
    if (!old && flows) {
        uint64_t floor = UINT64_MAX;
        for (unsigned i = 0; i < g->count; i++)
            if (i != index && g->direction[dir].slots[i].flows &&
                g->direction[dir].slots[i].finish < floor) floor = g->direction[dir].slots[i].finish;
        /* An idle connection cannot accumulate credit or historical debt. */
        g->direction[dir].slots[index].finish = floor == UINT64_MAX ? g->direction[dir].clock : floor;
    }
    g->direction[dir].slots[index].flows = flows;
    if (old && !flows)
        for (unsigned i = 0; i < g->count; i++) if (i != index && g->direction[dir].slots[i].flows) wake(g, i);
    pthread_mutex_unlock(&g->lock);
}

int fair_group_take(fair_group_t *g, int dir, unsigned index, size_t bytes) {
    if (!bytes) return 1;
    pthread_mutex_lock(&g->lock);
    unsigned next = g->count;
    uint64_t floor = UINT64_MAX;
    for (unsigned i = 0; i < g->count; i++) {
        if (g->direction[dir].slots[i].flows && g->direction[dir].slots[i].finish < floor) {
            floor = g->direction[dir].slots[i].finish;
            next = i;
        }
    }
    int granted = g->direction[dir].slots[index].flows &&
                  g->direction[dir].slots[index].finish == floor;
    if (granted) {
        if (floor >= (UINT64_C(1) << 48)) {
            for (unsigned i = 0; i < g->count; i++)
                g->direction[dir].slots[i].finish = g->direction[dir].slots[i].flows
                    ? g->direction[dir].slots[i].finish - floor : 0;
            floor = 0;
        }
        g->direction[dir].clock = floor;
        uint64_t charge = (uint64_t)bytes * FAIR_SCALE / g->direction[dir].slots[index].flows;
        g->direction[dir].slots[index].finish += charge ? charge : 1;
        floor = UINT64_MAX;
        for (unsigned i = 0; i < g->count; i++) {
            if (g->direction[dir].slots[i].flows && g->direction[dir].slots[i].finish < floor) {
                floor = g->direction[dir].slots[i].finish;
                next = i;
            }
        }
    }
    if (next < g->count && next != index) wake(g, next);
    pthread_mutex_unlock(&g->lock);
    return granted;
}
