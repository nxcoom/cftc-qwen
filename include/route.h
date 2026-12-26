#pragma once

#include "common.h"

void origin_request_defaults(origin_request_t *out);
/* Field-wise merge: fields set in `over` replace `base`. Durations use -1 and
 * flags use -1 for "unset"; strings use "" for unset. */
void origin_request_merge(origin_request_t *base, const origin_request_t *over);

/* Parse one ingress rule. `hostname`/`path` may be NULL. On success the rule
 * is appended-style written to *out (path_regex compiled, origin merged over
 * defaults by the caller). Returns 0 or -1 with a message in err. */
int route_parse(const char *hostname, const char *path, const char *service, route_t *out,
                char *err, size_t err_len);
void route_clear(route_t *r);

/* cloudflared validation: non-empty, last rule catch-all, no mid-list
 * catch-all, no ports in hostnames, wildcard only as leading "*.". */
int ingress_validate(const route_t *rules, size_t count, char *err, size_t err_len);
void ingress_clear(ingress_config_t *cfg);
/* Empty/absent ingress becomes a single http_status:503 catch-all. */
void ingress_default_503(ingress_config_t *cfg);

/* First-match lookup. host may carry :port (stripped); path is the request
 * path including query. Returns NULL when no rule matches. */
const route_t *route_match(const ingress_config_t *cfg, const char *host, const char *path);
int hostname_matches(const char *pattern, const char *host);