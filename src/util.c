#include "util.h"
#include "config.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

int buffer_append(uint8_t **buffer, size_t *len, size_t *capacity, size_t limit,
                  const uint8_t *data, size_t count) {
    if (*len > limit || count > limit - *len) return -1;
    size_t need = *len + count;
    if (need > *capacity) {
        size_t cap = *capacity ? *capacity : 1024;
        while (cap < need) cap = cap > limit / 2 ? limit : cap * 2;
        uint8_t *next = realloc(*buffer, cap);
        if (!next) return -1;
        *buffer = next;
        *capacity = cap;
    }
    if (count) memcpy(*buffer + *len, data, count);
    *len = need;
    return 0;
}

int parse_token(const char *token, tunnel_token_t *out) {
    return credentials_parse_token(token, out);
}

int set_nonblock(int fd, bool nonblock) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nonblock) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags);
}

void uuid_v4(uint8_t out[16]) {
    if (RAND_bytes(out, 16) != 1) {
        for (int i = 0; i < 16; i++) out[i] = (uint8_t)rand();
    }
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
}

char *header_value(h2_header_t *headers, size_t count, const char *name) {
    for (size_t i = 0; i < count; i++) {
        if (strcasecmp(headers[i].name, name) == 0) return headers[i].value;
    }
    return NULL;
}

int websocket_accept(const char *key, char *out, size_t out_len) {
    const char *guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char tmp[256];
    unsigned char sha[SHA_DIGEST_LENGTH];
    snprintf(tmp, sizeof(tmp), "%s%s", key ? key : "", guid);
    SHA1((const unsigned char *)tmp, strlen(tmp), sha);
    int n = EVP_EncodeBlock((unsigned char *)out, sha, SHA_DIGEST_LENGTH);
    if (n < 0 || (size_t)n >= out_len) return -1;
    out[n] = 0;
    return 0;
}

ssize_t ws_read_frame(uint8_t *in, size_t in_len, size_t *used, uint8_t *out, size_t out_cap,
                      int *opcode) {
    *used = 0;
    if (in_len < 2) return 0;
    uint8_t b0 = in[0], b1 = in[1];
    *opcode = b0 & 0x0f;
    bool masked = (b1 & 0x80) != 0;
    uint64_t len = b1 & 0x7f;
    size_t pos = 2;
    if (len == 126) {
        if (in_len < 4) return 0;
        len = ((uint64_t)in[2] << 8) | in[3];
        pos = 4;
    } else if (len == 127) {
        if (in_len < 10) return 0;
        len = 0;
        for (int i = 0; i < 8; i++) len = (len << 8) | in[2 + i];
        pos = 10;
    }
    uint8_t mask[4] = {0};
    if (masked) {
        if (in_len < pos + 4) return 0;
        memcpy(mask, in + pos, 4);
        pos += 4;
    }
    if (len > out_cap) return -1;
    if (len > in_len - pos) return 0;
    for (uint64_t i = 0; i < len; i++) out[i] = in[pos + i] ^ (masked ? mask[i & 3] : 0);
    *used = pos + (size_t)len;
    return (ssize_t)len;
}

int ws_write_binary(int fd, const uint8_t *data, size_t len) {
    uint8_t hdr[10];
    size_t h = 0;
    hdr[h++] = 0x82;
    if (len < 126) {
        hdr[h++] = (uint8_t)len;
    } else if (len <= 0xffff) {
        hdr[h++] = 126;
        hdr[h++] = (uint8_t)(len >> 8);
        hdr[h++] = (uint8_t)len;
    } else {
        hdr[h++] = 127;
        for (int i = 7; i >= 0; i--) hdr[h++] = (uint8_t)((uint64_t)len >> (i * 8));
    }
    if (write(fd, hdr, h) != (ssize_t)h) return -1;
    return write(fd, data, len) == (ssize_t)len ? 0 : -1;
}
