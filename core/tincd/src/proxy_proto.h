#ifndef TINC_PROXY_PROTO_H
#define TINC_PROXY_PROTO_H

/*
    proxy_proto.h -- HAProxy PROXY protocol v1 and v2 parser for inbound
    HTTPS front connections behind a local L4 SNI reverse proxy (Angie/Nginx).
*/

#include "system.h"
#include "netutl.h"

struct connection_t;

/* Maximum PROXY protocol header size accepted (v1 is <= 107 bytes;
   v2 is 16 bytes + up to 520 bytes of addresses and TLVs). */
#define PROXY_PROTO_MAX_LEN 536

typedef enum {
	PROXY_PROTO_OK = 0,
	PROXY_PROTO_NEED_MORE = 1,
	PROXY_PROTO_INVALID = -1,
} proxy_proto_rc_t;

/* Server option `HttpsProxyProtocol` (default false). */
extern bool https_proxy_protocol;

/* Read `HttpsProxyProtocol` from server config (safe to call on reload). */
void proxy_proto_read_config(void);

/* True when the immediate TCP peer is a trusted proxy source
   (loopback, RFC1918, ULA, or link-local). Public WAN IPs are rejected so
   an exposed HttpsPort can never be spoofed. */
bool proxy_proto_trusted_source(const sockaddr_t *sa);

/* Pure, allocation-free HAProxy PROXY protocol v1/v2 parser.
   On PROXY_PROTO_OK, `*consumed_out` is the exact header length to drain
   from the socket, and if `*has_addrs_out` is true, `*src_out` and `*dst_out`
   hold the client source and proxy destination endpoints. */
proxy_proto_rc_t proxy_proto_parse(const uint8_t *buf, size_t len,
                                   sockaddr_t *src_out, sockaddr_t *dst_out,
                                   bool *has_addrs_out, size_t *consumed_out);

/* Non-blocking socket dispatcher called from handle_meta_io() before
   transport_front_dispatch(). Returns true when the header has been consumed
   and the caller may immediately proceed to front classification. */
bool proxy_proto_dispatch(struct connection_t *c);

#endif /* TINC_PROXY_PROTO_H */
