#pragma once

#include <stdint.h>

/* Protocol selection shared by all HA workers, mirroring cf-tunnel's
 * transport selector: auto starts on QUIC, falls back to HTTP/2 after three
 * troubles in 30 minutes (or immediately on a dial failure before QUIC ever
 * registered), and retries QUIC at the next reconnect 30 minutes later. */
typedef enum { TRANSPORT_QUIC = 0, TRANSPORT_H2 = 1 } transport_kind_t;

typedef struct {
    int mode;               /* 0=auto 1=quic 2=http2 */
    int current;            /* transport_kind_t */
    int fell_back;
    int64_t fell_back_at_ms;
    int64_t troubles[8];
    int trouble_count;
    int quic_ever_registered;
} transport_selector_t;

void transport_selector_init(transport_selector_t *sel, const char *protocol);
transport_kind_t transport_current(transport_selector_t *sel, int64_t now_ms);
void transport_note_trouble(transport_selector_t *sel, int64_t now_ms, int dial_before_register);
void transport_note_registered(transport_selector_t *sel, transport_kind_t kind, int64_t now_ms);