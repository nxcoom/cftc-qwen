#pragma once

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define FAIR_MAX_CONNECTIONS 16
#define FAIR_SEND 0
#define FAIR_RECEIVE 1
#define FAIR_QUANTUM 4096

/* A connection's weight is the number of runnable logical flows it carries.
 * Separate virtual clocks account for the two directions of the link. */
typedef struct {
    pthread_mutex_t lock;
    unsigned count;
    int wake_fd[FAIR_MAX_CONNECTIONS];
    int wake_write[FAIR_MAX_CONNECTIONS];
    struct {
        uint64_t clock;
        struct { unsigned flows; uint64_t finish; } slots[FAIR_MAX_CONNECTIONS];
    } direction[2];
} fair_group_t;

int fair_group_init(fair_group_t *group, unsigned connections);
void fair_group_destroy(fair_group_t *group);
void fair_group_update(fair_group_t *group, int direction, unsigned index, unsigned flows);
int fair_group_take(fair_group_t *group, int direction, unsigned index, size_t bytes);
void fair_group_drain_wake(fair_group_t *group, unsigned index);
