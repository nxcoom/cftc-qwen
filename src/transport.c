#include "transport.h"

#include <string.h>

#define TROUBLE_THRESHOLD 3
#define TROUBLE_WINDOW_MS (30 * 60 * 1000)
#define QUIC_RETRY_AFTER_MS (30 * 60 * 1000)

void transport_selector_init(transport_selector_t *sel, const char *protocol) {
    memset(sel, 0, sizeof(*sel));
    if (protocol && !strcmp(protocol, "quic")) sel->mode = 1;
    else if (protocol && (!strcmp(protocol, "http2") || !strcmp(protocol, "h2") ||
                          !strcmp(protocol, "h2mux"))) sel->mode = 2;
    else sel->mode = 0;
    sel->current = sel->mode == 2 ? TRANSPORT_H2 : TRANSPORT_QUIC;
}

transport_kind_t transport_current(transport_selector_t *sel, int64_t now_ms) {
    if (sel->mode == 1) return TRANSPORT_QUIC;
    if (sel->mode == 2) return TRANSPORT_H2;
    if (sel->fell_back && now_ms - sel->fell_back_at_ms >= QUIC_RETRY_AFTER_MS) {
        /* Retry QUIC at this reconnect; a healthy h2 connection is never torn
         * down for the retry — the worker only asks when it reconnects. */
        sel->fell_back = 0;
        sel->trouble_count = 0;
        sel->current = TRANSPORT_QUIC;
    }
    return (transport_kind_t)sel->current;
}

void transport_note_trouble(transport_selector_t *sel, int64_t now_ms,
                            int dial_before_register) {
    if (sel->mode != 0) return;
    if (sel->current == TRANSPORT_QUIC && !sel->quic_ever_registered &&
        dial_before_register) {
        sel->fell_back = 1;
        sel->fell_back_at_ms = now_ms;
        sel->current = TRANSPORT_H2;
        return;
    }
    if (sel->fell_back) {
        /* Any QUIC trouble while fallen back restarts the 30-minute wait. */
        sel->fell_back_at_ms = now_ms;
        return;
    }
    /* prune old troubles */
    int n = 0;
    for (int i = 0; i < sel->trouble_count; i++)
        if (now_ms - sel->troubles[i] < TROUBLE_WINDOW_MS) sel->troubles[n++] = sel->troubles[i];
    sel->trouble_count = n;
    if (sel->trouble_count < 8) sel->troubles[sel->trouble_count++] = now_ms;
    if (sel->trouble_count >= TROUBLE_THRESHOLD) {
        sel->fell_back = 1;
        sel->fell_back_at_ms = now_ms;
        sel->current = TRANSPORT_H2;
    }
}

void transport_note_registered(transport_selector_t *sel, transport_kind_t kind, int64_t now_ms) {
    (void)now_ms;
    if (kind == TRANSPORT_QUIC) {
        sel->quic_ever_registered = 1;
        sel->fell_back = 0;
        sel->trouble_count = 0;
        sel->current = TRANSPORT_QUIC;
    }
}