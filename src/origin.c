/* Origin connections: TLS to https/wss/unix+tls origins, SNI/verification per
 * originRequest, and a shared keep-alive pool for plain HTTP origins.
 * Trust mirrors cloudflared: system roots + embedded Cloudflare Origin CAs +
 * optional caPool file; noTLSVerify disables verification; no ALPN is offered
 * so origins negotiate HTTP/1.1. */
#include "origin.h"
#include "cloudflare_ca_pem.h"
#include "log.h"
#include "net.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_TLS_CTX 32
#define MAX_POOL_KEYS 64
#define MAX_POOL_IDLE 32

typedef struct {
    char key[640]; /* sni|verify|match|caPool */
    SSL_CTX *ctx;
} tls_ctx_entry_t;

typedef struct pool_entry {
    int fd;
    int64_t expires;
    struct pool_entry *next;
} pool_entry_t;

typedef struct {
    char key[300]; /* http://host:port */
    pool_entry_t *head;
    size_t count;
} pool_key_t;

struct origin_runtime {
    pthread_mutex_t lock;
    tls_ctx_entry_t tls_ctx[MAX_TLS_CTX];
    size_t tls_ctx_count;
    pool_key_t pool[MAX_POOL_KEYS];
    size_t pool_count;
};

origin_runtime_t *origin_runtime_new(void) {
    origin_runtime_t *rt = calloc(1, sizeof(*rt));
    if (rt) pthread_mutex_init(&rt->lock, NULL);
    return rt;
}

void origin_runtime_free(origin_runtime_t *rt) {
    if (!rt) return;
    for (size_t i = 0; i < rt->tls_ctx_count; i++) SSL_CTX_free(rt->tls_ctx[i].ctx);
    for (size_t i = 0; i < rt->pool_count; i++) {
        pool_entry_t *e = rt->pool[i].head;
        while (e) {
            pool_entry_t *next = e->next;
            close(e->fd);
            free(e);
            e = next;
        }
    }
    pthread_mutex_destroy(&rt->lock);
    free(rt);
}

/* Strip :port and brackets for SNI/verification names. */
static void host_only(const char *host, char *out, size_t cap) {
    snprintf(out, cap, "%s", host ? host : "");
    size_t len = strlen(out);
    if (len && out[0] == '[' && out[len - 1] == ']') {
        memmove(out, out + 1, len - 2);
        out[len - 2] = 0;
    } else {
        char *colon = strrchr(out, ':');
        if (colon && !strchr(colon + 1, ':')) *colon = 0;
    }
}

static SSL_CTX *origin_tls_ctx(origin_runtime_t *rt, const route_t *rule, const char *sni) {
    char key[640];
    snprintf(key, sizeof(key), "%s|%d|%s", sni, rule->origin.no_tls_verify == 1,
             rule->origin.ca_pool);
    pthread_mutex_lock(&rt->lock);
    for (size_t i = 0; i < rt->tls_ctx_count; i++) {
        if (!strcmp(rt->tls_ctx[i].key, key)) {
            SSL_CTX *ctx = rt->tls_ctx[i].ctx;
            pthread_mutex_unlock(&rt->lock);
            return ctx;
        }
    }
    pthread_mutex_unlock(&rt->lock);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (rule->origin.no_tls_verify == 1) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        X509_STORE *store = SSL_CTX_get_cert_store(ctx);
        if (SSL_CTX_set_default_verify_paths(ctx) != 1)
            LOG_DEBUG("origin tls: system CA store unavailable");
        BIO *bio = BIO_new_mem_buf(CLOUDFLARE_CA_PEM, -1);
        if (bio) {
            X509 *cert;
            while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
                X509_STORE_add_cert(store, cert);
                X509_free(cert);
            }
            BIO_free(bio);
        }
        if (rule->origin.ca_pool[0] &&
            X509_STORE_load_locations(store, rule->origin.ca_pool, NULL) != 1) {
            LOG_ERROR("origin tls: failed to load caPool %s", rule->origin.ca_pool);
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    pthread_mutex_lock(&rt->lock);
    if (rt->tls_ctx_count < MAX_TLS_CTX) {
        snprintf(rt->tls_ctx[rt->tls_ctx_count].key, sizeof(rt->tls_ctx[0].key), "%s", key);
        rt->tls_ctx[rt->tls_ctx_count].ctx = ctx;
        rt->tls_ctx_count++;
        pthread_mutex_unlock(&rt->lock);
        return ctx;
    }
    pthread_mutex_unlock(&rt->lock);
    /* Cache full: use uncached (freed by caller after handshake setup). */
    return ctx;
}

int origin_conn_adopt(origin_runtime_t *rt, origin_conn_t *conn, int fd, const route_t *rule,
                      const char *request_host) {
    conn->fd = fd;
    conn->ssl = NULL;
    conn->tls_handshaking = 0;
    conn->tls_deadline = 0;
    int tls = rule->service == SERVICE_HTTPS || rule->service == SERVICE_UNIX_TLS;
    if (!tls) return 0;

    char sni[256];
    if (rule->origin.match_sni_to_host == 1 && request_host && *request_host)
        host_only(request_host, sni, sizeof(sni));
    else if (rule->origin.origin_server_name[0])
        snprintf(sni, sizeof(sni), "%s", rule->origin.origin_server_name);
    else
        host_only(rule->host, sni, sizeof(sni));

    SSL_CTX *ctx = origin_tls_ctx(rt, rule, sni);
    if (!ctx) return -1;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return -1;
    int cached = 0;
    pthread_mutex_lock(&rt->lock);
    for (size_t i = 0; i < rt->tls_ctx_count; i++)
        if (rt->tls_ctx[i].ctx == ctx) { cached = 1; break; }
    pthread_mutex_unlock(&rt->lock);
    if (!cached) SSL_CTX_free(ctx); /* uncached: SSL holds its own reference */

    if (SSL_set_fd(ssl, fd) != 1) { SSL_free(ssl); return -1; }
    if (sni[0] && strchr(sni, ':') == NULL) {
        SSL_set_tlsext_host_name(ssl, sni);
        if (rule->origin.no_tls_verify != 1) SSL_set1_host(ssl, sni);
    }
    SSL_set_connect_state(ssl);
    conn->ssl = ssl;
    conn->tls_handshaking = 1;
    int tls_ms = rule->origin.tls_timeout_ms >= 0 ? rule->origin.tls_timeout_ms : 10000;
    conn->tls_deadline = monotonic_ms() + tls_ms;
    return 0;
}

int origin_tls_step(origin_conn_t *conn) {
    if (!conn->tls_handshaking) return 1;
    int n = SSL_connect(conn->ssl);
    if (n == 1) {
        conn->tls_handshaking = 0;
        return 1;
    }
    int error = SSL_get_error(conn->ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        if (monotonic_ms() > conn->tls_deadline) {
            LOG_ERROR("origin TLS handshake deadline");
            return -1;
        }
        errno = EAGAIN;
        return 0;
    }
    LOG_ERROR("origin TLS handshake failed ssl_error=%d verify=%ld", error,
              SSL_get_verify_result(conn->ssl));
    return -1;
}

void origin_conn_close(origin_conn_t *conn) {
    if (conn->ssl) {
        SSL_shutdown(conn->ssl); /* nonblocking, best effort */
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
    if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
    conn->tls_handshaking = 0;
}

ssize_t origin_recv(origin_conn_t *conn, void *buf, size_t len) {
    if (!conn->ssl) return recv(conn->fd, buf, len, 0);
    int n = SSL_read(conn->ssl, buf, (int)len);
    if (n > 0) return n;
    int error = SSL_get_error(conn->ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        errno = EAGAIN;
        return -1;
    }
    if (error == SSL_ERROR_ZERO_RETURN) return 0;
    errno = EIO;
    return -1;
}

ssize_t origin_send(origin_conn_t *conn, const void *buf, size_t len) {
    if (!conn->ssl) return send(conn->fd, buf, len, MSG_NOSIGNAL);
    int n = SSL_write(conn->ssl, buf, (int)len);
    if (n > 0) return n;
    int error = SSL_get_error(conn->ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        errno = EAGAIN;
        return -1;
    }
    errno = EIO;
    return -1;
}

/* --- keep-alive pool -------------------------------------------------------- */

static pool_key_t *pool_find(origin_runtime_t *rt, const char *host, const char *port,
                             int create) {
    char key[300];
    snprintf(key, sizeof(key), "http://%s:%s", host, port);
    for (size_t i = 0; i < rt->pool_count; i++)
        if (!strcmp(rt->pool[i].key, key)) return &rt->pool[i];
    if (!create || rt->pool_count >= MAX_POOL_KEYS) return NULL;
    pool_key_t *k = &rt->pool[rt->pool_count++];
    snprintf(k->key, sizeof(k->key), "%s", key);
    k->head = NULL;
    k->count = 0;
    return k;
}

int origin_pool_take(origin_runtime_t *rt, const char *host, const char *port, int ttl_ms) {
    (void)ttl_ms;
    pthread_mutex_lock(&rt->lock);
    pool_key_t *k = pool_find(rt, host, port, 0);
    int fd = -1;
    int64_t now = monotonic_ms();
    while (k && k->head) {
        pool_entry_t *e = k->head;
        k->head = e->next;
        k->count--;
        if (e->expires > now) {
            fd = e->fd;
            free(e);
            break;
        }
        close(e->fd);
        free(e);
    }
    pthread_mutex_unlock(&rt->lock);
    return fd;
}

void origin_pool_put(origin_runtime_t *rt, const char *host, const char *port, int fd,
                     int ttl_ms, int max_idle) {
    if (fd < 0) return;
    if (max_idle <= 0 || ttl_ms <= 0) { close(fd); return; }
    pthread_mutex_lock(&rt->lock);
    pool_key_t *k = pool_find(rt, host, port, 1);
    if (!k || k->count >= (size_t)max_idle || k->count >= MAX_POOL_IDLE) {
        pthread_mutex_unlock(&rt->lock);
        close(fd);
        return;
    }
    pool_entry_t *e = calloc(1, sizeof(*e));
    if (!e) {
        pthread_mutex_unlock(&rt->lock);
        close(fd);
        return;
    }
    e->fd = fd;
    e->expires = monotonic_ms() + ttl_ms;
    e->next = k->head;
    k->head = e;
    k->count++;
    pthread_mutex_unlock(&rt->lock);
}

int origin_dial_unix(const char *path) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) return -1;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

void origin_apply_keepalive(int fd, int keepalive_ms) {
    if (keepalive_ms <= 0) return;
    int secs = keepalive_ms / 1000;
    if (secs < 1) secs = 1;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
#ifdef TCP_KEEPIDLE
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &secs, sizeof(secs));
    int intvl = secs > 5 ? 5 : secs;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    int cnt = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
}