#include "fair.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    fair_group_t g;
    assert(fair_group_init(&g, 4) == 0);
    fair_group_update(&g, FAIR_SEND, 0, 1);
    fair_group_update(&g, FAIR_SEND, 1, 3);
    unsigned grants[2] = {0};
    for (unsigned round = 0; round < 10000; round++)
        for (unsigned i = 0; i < 2; i++)
            if (fair_group_take(&g, FAIR_SEND, i, FAIR_QUANTUM)) grants[i]++;
    assert(grants[1] >= grants[0] * 3 - 3 && grants[1] <= grants[0] * 3 + 3);
    /* A blocked HA worker relinquishes its share. Rejoining has no idle bonus. */
    fair_group_update(&g, FAIR_SEND, 1, 0);
    for (unsigned i = 0; i < 1000; i++) assert(fair_group_take(&g, FAIR_SEND, 0, FAIR_QUANTUM));
    fair_group_update(&g, FAIR_SEND, 1, 3);
    assert(fair_group_take(&g, FAIR_SEND, 1, FAIR_QUANTUM));
    assert(!fair_group_take(&g, FAIR_SEND, 1, FAIR_QUANTUM));
    /* Unequal packet sizes still receive equal bytes, not equal turns. */
    fair_group_update(&g, FAIR_SEND, 0, 0);
    fair_group_update(&g, FAIR_SEND, 1, 0);
    fair_group_update(&g, FAIR_SEND, 0, 1);
    fair_group_update(&g, FAIR_SEND, 1, 1);
    uint64_t bytes[2] = {0};
    for (unsigned round = 0; round < 10000; round++) {
        if (fair_group_take(&g, FAIR_SEND, 0, 4096)) bytes[0] += 4096;
        if (fair_group_take(&g, FAIR_SEND, 1, 1024)) bytes[1] += 1024;
    }
    assert(bytes[0] <= bytes[1] + 4096 && bytes[1] <= bytes[0] + 4096);
    /* Long-lived tunnels normalize virtual counters before they overflow. */
    g.direction[FAIR_SEND].slots[0].finish = UINT64_C(1) << 49;
    g.direction[FAIR_SEND].slots[1].finish = UINT64_C(1) << 49;
    assert(fair_group_take(&g, FAIR_SEND, 0, 4096));
    assert(g.direction[FAIR_SEND].slots[0].finish < (UINT64_C(1) << 48));
    /* Full duplex: exhausting one direction cannot block the other. */
    fair_group_update(&g, FAIR_RECEIVE, 2, 1);
    for (unsigned i = 0; i < 1000; i++) assert(fair_group_take(&g, FAIR_RECEIVE, 2, FAIR_QUANTUM));
    fair_group_update(&g, FAIR_SEND, 0, 0);
    fair_group_update(&g, FAIR_SEND, 1, 0);
    fair_group_update(&g, FAIR_SEND, 3, 1);
    assert(fair_group_take(&g, FAIR_SEND, 3, FAIR_QUANTUM));
    for (unsigned i = 0; i < 4; i++) fair_group_drain_wake(&g, i);
    fair_group_destroy(&g);
    assert(fair_group_init(&g, 0) == -1);
    puts("HA weighted byte fairness, idle/blocked recovery, duplex isolation: PASS");
}
