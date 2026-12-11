/*
    proxy_proto.c -- HAProxy PROXY protocol v1 and v2 receiver for HttpsPort.

    When tincstack's HTTPS front sits behind a local L4 SNI multiplexer such as
    Angie/Nginx (`stream { ssl_preread on; proxy_protocol on; }`), the proxy
    prepends a PROXY v1 or v2 header carrying the real client source IP:port
    and the external destination IP:port before forwarding the untouched TLS
    ClientHello.

    This module parses and consumes that header before transport_front_dispatch
    peeks the TLS ClientHello, updates connection_t's address/hostname to the
    real client endpoint, and records the external destination endpoint so the
    HTTPS decoy never leaks internal loopback backend addresses/ports.
*/

#include "system.h"

#include "conf.h"
#include "connection.h"
#include "logger.h"
#include "net.h"
#include "netutl.h"
#include "proxy_proto.h"
#define TINC_TRANSPORT_DAEMON
#include "transport.h"
#include "utils.h"
#include "xalloc.h"

#define PROXY_V1_MAX_LEN 107

static const uint8_t proxy_v1_prefix[6] = { 'P', 'R', 'O', 'X', 'Y', ' ' };
static const uint8_t proxy_v2_sig[12] = {
	0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
};

bool https_proxy_protocol = false;

static config_t *lookup_server_option(const char *option) {
	for(config_t *cfg = lookup_config(&config_tree, option); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		if(!cfg->file || !strstr(cfg->file, SLASH "hosts" SLASH)) {
			return cfg;
		}
	}

	return NULL;
}

void proxy_proto_read_config(void) {
	bool val = false;
	get_config_bool(lookup_server_option("HttpsProxyProtocol"), &val);
	https_proxy_protocol = val;
}

bool proxy_proto_trusted_source(const sockaddr_t *sa) {
	if(!sa) {
		return false;
	}

	sockaddr_t copy = *sa;
	sockaddrunmap(&copy);

	if(copy.sa.sa_family == AF_INET) {
		uint32_t ip = ntohl(copy.in.sin_addr.s_addr);

		/* 127.0.0.0/8 loopback */
		if((ip & 0xFF000000U) == 0x7F000000U) {
			return true;
		}

		/* 10.0.0.0/8 RFC1918 */
		if((ip & 0xFF000000U) == 0x0A000000U) {
			return true;
		}

		/* 172.16.0.0/12 RFC1918 */
		if((ip & 0xFFF00000U) == 0xAC100000U) {
			return true;
		}

		/* 192.168.0.0/16 RFC1918 */
		if((ip & 0xFFFF0000U) == 0xC0A80000U) {
			return true;
		}

		/* 169.254.0.0/16 link-local */
		if((ip & 0xFFFF0000U) == 0xA9FE0000U) {
			return true;
		}

		return false;
	}

	if(copy.sa.sa_family == AF_INET6) {
		const uint8_t *b = copy.in6.sin6_addr.s6_addr;

		/* ::1 loopback */
		if(IN6_IS_ADDR_LOOPBACK(&copy.in6.sin6_addr)) {
			return true;
		}

		/* fc00::/7 unique local (ULA) */
		if((b[0] & 0xFEU) == 0xFCU) {
			return true;
		}

		/* fe80::/10 link-local */
		if(b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) {
			return true;
		}

		return false;
	}

	return false;
}

static bool parse_strict_port(const char *s, uint16_t *out) {
	if(!s || !*s) {
		return false;
	}

	/* HAProxy PROXY v1 forbids leading zeroes in port numbers. */
	if(s[0] == '0') {
		return false;
	}

	unsigned long val = 0;

	for(const char *p = s; *p; p++) {
		if(*p < '0' || *p > '9') {
			return false;
		}

		val = val * 10UL + (unsigned long)(*p - '0');

		if(val > 65535UL) {
			return false;
		}
	}

	if(val < 1UL || val > 65535UL) {
		return false;
	}

	*out = (uint16_t)val;
	return true;
}

static proxy_proto_rc_t parse_v1(const uint8_t *buf, size_t len,
                                 sockaddr_t *src_out, sockaddr_t *dst_out,
                                 bool *has_addrs_out, size_t *consumed_out) {
	size_t limit = len < PROXY_V1_MAX_LEN ? len : PROXY_V1_MAX_LEN;
	size_t cr_pos = 0;
	bool found_crlf = false;

	for(size_t i = 6; i < limit; i++) {
		if(buf[i] == '\0') {
			return PROXY_PROTO_INVALID;
		}

		if(buf[i] == '\n') {
			/* Bare LF without preceding CR is forbidden by the spec. */
			return PROXY_PROTO_INVALID;
		}

		if(buf[i] == '\r') {
			if(i + 1 < limit) {
				if(buf[i + 1] != '\n') {
					return PROXY_PROTO_INVALID;
				}

				cr_pos = i;
				found_crlf = true;
				break;
			}

			/* '\r' at the very last allowed byte (index 106) cannot be followed by '\n'. */
			if(i + 1 >= PROXY_V1_MAX_LEN) {
				return PROXY_PROTO_INVALID;
			}

			return PROXY_PROTO_NEED_MORE;
		}
	}

	if(!found_crlf) {
		/* If we already have 107 bytes (or 106 with no trailing '\r'), no valid CRLF can fit. */
		if(len >= PROXY_V1_MAX_LEN || (len == PROXY_V1_MAX_LEN - 1 && buf[len - 1] != '\r')) {
			return PROXY_PROTO_INVALID;
		}

		return PROXY_PROTO_NEED_MORE;
	}

	size_t line_len = cr_pos + 2;
	size_t body_len = cr_pos - 6;
	char line[PROXY_V1_MAX_LEN];

	if(body_len == 0 || body_len >= sizeof(line)) {
		return PROXY_PROTO_INVALID;
	}

	memcpy(line, buf + 6, body_len);
	line[body_len] = '\0';

	/* "PROXY UNKNOWN\r\n" or "PROXY UNKNOWN <anything>\r\n" */
	if(!strcmp(line, "UNKNOWN") || !strncmp(line, "UNKNOWN ", 8)) {
		*has_addrs_out = false;
		*consumed_out = line_len;
		return PROXY_PROTO_OK;
	}

	/* Strictly 5 space-separated tokens: <proto> <src> <dst> <sport> <dport> */
	char *tok[5];
	int ntok = 0;
	char *p = line;

	while(ntok < 5) {
		if(*p == '\0' || *p == ' ') {
			return PROXY_PROTO_INVALID;
		}

		tok[ntok++] = p;
		char *sp = strchr(p, ' ');

		if(!sp) {
			break;
		}

		if(ntok == 5) {
			/* Trailing space or extra 6th token is forbidden. */
			return PROXY_PROTO_INVALID;
		}

		*sp = '\0';
		p = sp + 1;
	}

	if(ntok != 5) {
		return PROXY_PROTO_INVALID;
	}

	int af = 0;

	if(!strcmp(tok[0], "TCP4")) {
		af = AF_INET;
	} else if(!strcmp(tok[0], "TCP6")) {
		af = AF_INET6;
	} else {
		return PROXY_PROTO_INVALID;
	}

	uint16_t sport = 0, dport = 0;

	if(!parse_strict_port(tok[3], &sport) || !parse_strict_port(tok[4], &dport)) {
		return PROXY_PROTO_INVALID;
	}

	sockaddr_t src, dst;
	memset(&src, 0, sizeof(src));
	memset(&dst, 0, sizeof(dst));

	if(af == AF_INET) {
		src.in.sin_family = AF_INET;
		dst.in.sin_family = AF_INET;

		if(inet_pton(AF_INET, tok[1], &src.in.sin_addr) != 1 ||
		                inet_pton(AF_INET, tok[2], &dst.in.sin_addr) != 1) {
			return PROXY_PROTO_INVALID;
		}

		src.in.sin_port = htons(sport);
		dst.in.sin_port = htons(dport);
	} else {
		if(strchr(tok[1], '%') || strchr(tok[2], '%')) {
			return PROXY_PROTO_INVALID;
		}

		src.in6.sin6_family = AF_INET6;
		dst.in6.sin6_family = AF_INET6;

		if(inet_pton(AF_INET6, tok[1], &src.in6.sin6_addr) != 1 ||
		                inet_pton(AF_INET6, tok[2], &dst.in6.sin6_addr) != 1) {
			return PROXY_PROTO_INVALID;
		}

		src.in6.sin6_port = htons(sport);
		dst.in6.sin6_port = htons(dport);
	}

	if(src_out) {
		*src_out = src;
	}

	if(dst_out) {
		*dst_out = dst;
	}

	*has_addrs_out = true;
	*consumed_out = line_len;
	return PROXY_PROTO_OK;
}

static proxy_proto_rc_t parse_v2(const uint8_t *buf, size_t len,
                                 sockaddr_t *src_out, sockaddr_t *dst_out,
                                 bool *has_addrs_out, size_t *consumed_out) {
	if(len < 16) {
		return PROXY_PROTO_NEED_MORE;
	}

	uint8_t ver = (uint8_t)(buf[12] >> 4);
	uint8_t cmd = (uint8_t)(buf[12] & 0x0FU);

	if(ver != 2 || (cmd != 0 && cmd != 1)) {
		return PROXY_PROTO_INVALID;
	}

	uint16_t plen = (uint16_t)(((uint16_t)buf[14] << 8) | buf[15]);
	size_t total = 16U + (size_t)plen;

	if(total > PROXY_PROTO_MAX_LEN) {
		return PROXY_PROTO_INVALID;
	}

	uint8_t fam_proto = buf[13];

	if(cmd == 1) {
		switch(fam_proto) {
		case 0x00: /* UNSPEC */
			break;

		case 0x11: /* AF_INET + STREAM */
		case 0x12: /* AF_INET + DGRAM */
			if(plen < 12) {
				return PROXY_PROTO_INVALID;
			}
			break;

		case 0x21: /* AF_INET6 + STREAM */
		case 0x22: /* AF_INET6 + DGRAM */
			if(plen < 36) {
				return PROXY_PROTO_INVALID;
			}
			break;

		case 0x31: /* AF_UNIX + STREAM */
		case 0x32: /* AF_UNIX + DGRAM */
			if(plen < 216) {
				return PROXY_PROTO_INVALID;
			}
			break;

		default:
			return PROXY_PROTO_INVALID;
		}
	}

	if(len < total) {
		return PROXY_PROTO_NEED_MORE;
	}

	/* LOCAL (health check) or UNSPEC/AF_UNIX: valid header, keep socket endpoint. */
	if(cmd == 0 || fam_proto == 0x00 || fam_proto == 0x31 || fam_proto == 0x32) {
		*has_addrs_out = false;
		*consumed_out = total;
		return PROXY_PROTO_OK;
	}

	sockaddr_t src, dst;
	memset(&src, 0, sizeof(src));
	memset(&dst, 0, sizeof(dst));

	if(fam_proto == 0x11 || fam_proto == 0x12) {
		uint16_t sport = (uint16_t)(((uint16_t)buf[24] << 8) | buf[25]);
		uint16_t dport = (uint16_t)(((uint16_t)buf[26] << 8) | buf[27]);

		if(sport == 0 || dport == 0) {
			return PROXY_PROTO_INVALID;
		}

		src.in.sin_family = AF_INET;
		dst.in.sin_family = AF_INET;
		memcpy(&src.in.sin_addr, buf + 16, 4);
		memcpy(&dst.in.sin_addr, buf + 20, 4);
		src.in.sin_port = htons(sport);
		dst.in.sin_port = htons(dport);
	} else {
		uint16_t sport = (uint16_t)(((uint16_t)buf[48] << 8) | buf[49]);
		uint16_t dport = (uint16_t)(((uint16_t)buf[50] << 8) | buf[51]);

		if(sport == 0 || dport == 0) {
			return PROXY_PROTO_INVALID;
		}

		src.in6.sin6_family = AF_INET6;
		dst.in6.sin6_family = AF_INET6;
		memcpy(&src.in6.sin6_addr, buf + 16, 16);
		memcpy(&dst.in6.sin6_addr, buf + 32, 16);
		src.in6.sin6_port = htons(sport);
		dst.in6.sin6_port = htons(dport);
	}

	if(src_out) {
		*src_out = src;
	}

	if(dst_out) {
		*dst_out = dst;
	}

	*has_addrs_out = true;
	*consumed_out = total;
	return PROXY_PROTO_OK;
}

proxy_proto_rc_t proxy_proto_parse(const uint8_t *buf, size_t len,
                                   sockaddr_t *src_out, sockaddr_t *dst_out,
                                   bool *has_addrs_out, size_t *consumed_out) {
	if(has_addrs_out) {
		*has_addrs_out = false;
	}

	if(consumed_out) {
		*consumed_out = 0;
	}

	if(!buf || len == 0) {
		return PROXY_PROTO_NEED_MORE;
	}

	/* Check v2 binary signature prefix first (starts with 0x0D). */
	if(buf[0] == proxy_v2_sig[0]) {
		size_t cmp = len < sizeof(proxy_v2_sig) ? len : sizeof(proxy_v2_sig);

		if(memcmp(buf, proxy_v2_sig, cmp) != 0) {
			return PROXY_PROTO_INVALID;
		}

		if(len < sizeof(proxy_v2_sig)) {
			return PROXY_PROTO_NEED_MORE;
		}

		return parse_v2(buf, len, src_out, dst_out, has_addrs_out, consumed_out);
	}

	/* Check v1 text signature prefix ("PROXY "). */
	if(buf[0] == proxy_v1_prefix[0]) {
		size_t cmp = len < sizeof(proxy_v1_prefix) ? len : sizeof(proxy_v1_prefix);

		if(memcmp(buf, proxy_v1_prefix, cmp) != 0) {
			return PROXY_PROTO_INVALID;
		}

		if(len < sizeof(proxy_v1_prefix)) {
			return PROXY_PROTO_NEED_MORE;
		}

		return parse_v1(buf, len, src_out, dst_out, has_addrs_out, consumed_out);
	}

	return PROXY_PROTO_INVALID;
}

bool proxy_proto_dispatch(connection_t *c) {
	uint8_t buf[PROXY_PROTO_MAX_LEN];
	ssize_t len = recv(c->socket, (char *)buf, sizeof(buf), MSG_PEEK);

	if(len < 0) {
		if(sockwouldblock(sockerrno)) {
			return false;
		}

		logger(DEBUG_CONNECTIONS, LOG_ERR, "HttpsPort: PROXY protocol peek error from %s: %s",
		       c->hostname, sockstrerror(sockerrno));
		c->status.no_tarpit = true;
		terminate_connection(c, false);
		return false;
	}

	if(len == 0) {
		logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection closed by %s before sending PROXY header",
		       c->hostname);
		c->status.no_tarpit = true;
		terminate_connection(c, false);
		return false;
	}

	sockaddr_t src, dst;
	bool has_addrs = false;
	size_t consumed = 0;

	proxy_proto_rc_t rc = proxy_proto_parse(buf, (size_t)len, &src, &dst, &has_addrs, &consumed);

	if(rc == PROXY_PROTO_NEED_MORE) {
		return transport_front_park_or_expire(c);
	}

	if(rc != PROXY_PROTO_OK || consumed == 0 || consumed > sizeof(buf)) {
		logger(DEBUG_CONNECTIONS, LOG_WARNING, "HttpsPort: invalid PROXY protocol header from %s; closing",
		       c->hostname);
		c->status.no_tarpit = true;
		terminate_connection(c, false);
		return false;
	}

	ssize_t drained = recv(c->socket, (char *)buf, consumed, 0);

	if(drained != (ssize_t)consumed) {
		logger(DEBUG_CONNECTIONS, LOG_ERR, "HttpsPort: failed to consume PROXY protocol header from %s",
		       c->hostname);
		c->status.no_tarpit = true;
		terminate_connection(c, false);
		return false;
	}

	c->status.proxy_proto_pending = false;

	if(has_addrs) {
		sockaddrunmap(&src);
		sockaddrunmap(&dst);
		c->address = src;
		c->base_address = src;
		c->proxy_dst_address = dst;
		c->status.has_proxy_dst = true;
		free(c->hostname);
		c->hostname = sockaddr2hostname(&c->address);
	}

	logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection from %s (PROXY protocol)", c->hostname);
	return true;
}
