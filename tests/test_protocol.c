#include "util.h"
#include "capnp_minimal.h"
#include "control_stream.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    tunnel_token_t token;
    assert(parse_token("====", &token) == -1);
    char huge[10000];
    memset(huge, 'A', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = 0;
    assert(parse_token(huge, &token) == -1);
    uint8_t empty_close[] = {0x88, 0}, out[16];
    size_t used = 0;
    int opcode = 0;
    assert(ws_read_frame(empty_close, sizeof(empty_close), &used, out, sizeof(out), &opcode) == 0);
    assert(used == 2 && opcode == 8);
    uint8_t oversized[] = {0x82, 127, 255, 255, 255, 255, 255, 255, 255, 255};
    assert(ws_read_frame(oversized, sizeof(oversized), &used, out, sizeof(out), &opcode) == -1);
    uint8_t malformed[] = {0,0,0,0,1,0,0,0, 0,0,0,0,255,255,255,255};
    registration_result_t result;
    assert(control_stream_decode_response(malformed, sizeof(malformed), &result) == -1);
    uint8_t data[512];
    for (unsigned seed = 0; seed < 20000; seed++) {
        unsigned state = seed;
        for (size_t i = 0; i < sizeof(data); i++) { state = state * 1664525 + 1013904223; data[i] = (uint8_t)(state >> 24); }
        data[0] = data[1] = data[2] = data[3] = 0;
        data[4] = 63; data[5] = data[6] = data[7] = 0;
        control_stream_decode_response(data, sizeof(data), &result);
    }
    return 0;
}
