/*
    transport.c -- carrier registry, Transports/PreferredTransports
                   negotiation, outbound selection and the inbound front.

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.
*/

#include "system.h"

#include "conf.h"
#include "connection.h"
#include "logger.h"
#include "net.h"
#include "netutl.h"
#include "node.h"
#include "utils.h"
#include "xalloc.h"

#define TINC_TRANSPORT_DAEMON
#include "transport.h"
#include "obfs.h"
#include "transport_quic.h"

#include "decoy.h"
#include "proxy_proto.h"

#ifdef HAVE_OPENSSL
#include "tls.h"
#endif

uint32_t transport_accept_mask;

/* Which carriers have had their `init' hook run, and whether transport_init()
   has run at all. Both are needed by transport_read_config(), which is called
   on every reload and must initialise a carrier the operator has just added
   to `Transports' -- but not before transport_init()'s own pass, which is the
   one that runs after the keys are in place. */
static uint32_t transport_init_done;
static bool transport_initialised;

transport_id_t transport_pref[TRANSPORT_MAX];
int transport_pref_count;
static bool transport_pref_explicit;
bool single_flow;
bool allow_plain_meta = true;
bool udp_meta_fallback = true;

#ifdef HAVE_TRANSPORT_TEST
/* The stub carrier exists to prove that fallback happens: it is selectable
   like a real carrier but every dial fails immediately, so the selector has
   to move on to the next candidate. */
static bool test_dial(connection_t *c) {
	logger(DEBUG_CONNECTIONS, LOG_INFO, "test carrier: simulated dial failure to %s (%s)", c->name, c->hostname);
	return false;
}
#endif

static bool transport_sftcp_dial(connection_t *c) {
	c->options |= OPTION_TCPONLY | OPTION_INDIRECT;
	return transport_plain_dial(c);
}

static const transport_t transports[TRANSPORT_MAX] = {
	[TRANSPORT_PLAIN] = {
		.id = TRANSPORT_PLAIN, .name = "plain",
		.caps = TRANSPORT_CAP_META_TCP | TRANSPORT_CAP_DATA_UDP,
		.dial = transport_plain_dial,
	},
	[TRANSPORT_SFTCP] = {
		.id = TRANSPORT_SFTCP, .name = "sftcp",
		.caps = TRANSPORT_CAP_SINGLE_FLOW | TRANSPORT_CAP_META_TCP,
		.dial = transport_sftcp_dial,
	},
	[TRANSPORT_SF] = {
		.id = TRANSPORT_SF, .name = "sf",
		.caps = TRANSPORT_CAP_SINGLE_FLOW | TRANSPORT_CAP_DATA_UDP,
		.exit = sf_exit,
		.dial = sf_dial,
		.send = sf_send,
		.close = sf_close,
		.local_address = sf_local_address,
		.udp_receive = sf_udp_receive,
	},
	/* obfs (M5): the single-flow engine with every frame sealed by an
	   authenticated obfs frame, plus SPTPS data datagrams sealed on the same
	   flow. See obfs.c and docs/transports.md. */
	[TRANSPORT_OBFS]  = {
		.id = TRANSPORT_OBFS, .name = "obfs",
		.caps = TRANSPORT_CAP_SINGLE_FLOW | TRANSPORT_CAP_DATA_UDP,
		.init = obfs_init,
		.exit = obfs_exit,
		.dial = obfs_dial,
		.send = sf_send,
		.close = obfs_close,
		.local_address = sf_local_address,
	},
	/* quic is filled in by M5/G3; the name is registered so option parsing
	   and peer advertisements already know it. */
#ifdef HAVE_OPENSSL
	[TRANSPORT_HTTPS] = {
		.id = TRANSPORT_HTTPS, .name = "https",
		.caps = TRANSPORT_CAP_SINGLE_FLOW | TRANSPORT_CAP_META_TCP,
		.init = https_init,
		.exit = https_exit,
		.dial = https_dial,
		.accept = https_accept,
		.send = https_send,
		.close = https_close,
	},
#else
	[TRANSPORT_HTTPS] = { .id = TRANSPORT_HTTPS, .name = "https", .caps = TRANSPORT_CAP_SINGLE_FLOW | TRANSPORT_CAP_META_TCP },
#endif
	/* quic (M5, G3): meta on one QUIC stream, SPTPS data in DATAGRAM frames,
	   over the shared UDP socket. Needs ngtcp2+GnuTLS (HAVE_QUIC) and the
	   node certificate (OpenSSL build). See transport_quic.c. */
#if defined(HAVE_QUIC) && defined(HAVE_OPENSSL)
	[TRANSPORT_QUIC]  = {
		.id = TRANSPORT_QUIC, .name = "quic",
		.caps = TRANSPORT_CAP_SINGLE_FLOW,
		.init = quic_init,
		.exit = quic_exit,
		.dial = quic_dial,
		.send = quic_send,
		.close = quic_close,
		.local_address = quic_local_address,
		.udp_receive = quic_udp_receive,
		.send_datagram = quic_send_datagram,
	},
#else
	[TRANSPORT_QUIC]  = { .id = TRANSPORT_QUIC,  .name = "quic",  .caps = TRANSPORT_CAP_SINGLE_FLOW },
#endif
#ifdef HAVE_TRANSPORT_TEST
	[TRANSPORT_TEST]  = { .id = TRANSPORT_TEST,  .name = "test",  .caps = TRANSPORT_CAP_META_TCP, .dial = test_dial },
#else
	[TRANSPORT_TEST]  = { .id = TRANSPORT_TEST,  .name = "test" },
#endif
};

const transport_t *transport_get(transport_id_t id) {
	if(id < 0 || id >= TRANSPORT_MAX) {
		return NULL;
	}

	return &transports[id];
}

/* ---- options ------------------------------------------------------------- */

/* Concatenate every value of a (possibly repeated) config variable into one
   comma-separated string, so "Transports = a, b" and the YAML list form
   (one line per item) parse identically. Caller frees. */
static char *config_join(splay_tree_t *tree, const char *variable) {
	char *joined = NULL;

	for(config_t *cfg = lookup_config(tree, variable); cfg; cfg = lookup_config_next(tree, cfg)) {
		char *value;

		if(!get_config_string(cfg, &value)) {
			continue;
		}

		if(joined) {
			char *tmp;
			xasprintf(&tmp, "%s,%s", joined, value);
			free(joined);
			free(value);
			joined = tmp;
		} else {
			joined = value;
		}
	}

	return joined;
}

bool transport_read_config(void) {
	char bad[TRANSPORT_LIST_MAX];
	char buf[TRANSPORT_LIST_MAX];
	uint32_t compiled = transport_compiled_mask();

	single_flow = false;
	bool sf_udp = false;
	bool sf_tcp = false;
	bool sf_tcp_first = false;
	char *sf_val = NULL;

	if(get_config_string(lookup_config(&config_tree, "SingleFlow"), &sf_val) && sf_val) {
		if(!strcasecmp(sf_val, "yes") || !strcasecmp(sf_val, "true") || !strcmp(sf_val, "1") ||
		                !strcasecmp(sf_val, "udp") || !strcasecmp(sf_val, "sf") ||
		                !strcasecmp(sf_val, "sf-udp") || !strcasecmp(sf_val, "udp-sf")) {
			single_flow = true;
			sf_udp = true;
		} else if(!strcasecmp(sf_val, "tcp") || !strcasecmp(sf_val, "sftcp") ||
		                !strcasecmp(sf_val, "sf-tcp") || !strcasecmp(sf_val, "tcp-sf")) {
			single_flow = true;
			sf_tcp = true;
			sf_tcp_first = true;
		} else if(!strcasecmp(sf_val, "both") || !strcasecmp(sf_val, "udp,tcp") || !strcasecmp(sf_val, "udp, tcp")) {
			single_flow = true;
			sf_udp = true;
			sf_tcp = true;
		} else if(!strcasecmp(sf_val, "tcp,udp") || !strcasecmp(sf_val, "tcp, udp")) {
			single_flow = true;
			sf_udp = true;
			sf_tcp = true;
			sf_tcp_first = true;
		} else if(!strcasecmp(sf_val, "no") || !strcasecmp(sf_val, "false") || !strcmp(sf_val, "0")) {
			single_flow = false;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid SingleFlow value `%s' (expected no, yes, udp, tcp, or both)", sf_val);
			free(sf_val);
			return false;
		}

		free(sf_val);
	}

	/* AllowPlainMeta: may an inbound *cleartext* tinc meta connection be
	   taken on the listening port? Default yes -- that is what every tinc
	   before this option did, and what an upstream peer or `tinc join'
	   needs. `no' takes `plain' out of the accept mask, which is both
	   advertised to peers and enforced by the front (see
	   transport_front_dispatch, TCP_CLASS_TINC). */
	allow_plain_meta = true;
	get_config_bool(lookup_config(&config_tree, "AllowPlainMeta"), &allow_plain_meta);

	/* UdpMetaFallback: may a meta connection fall back onto the peer's
	   confirmed direct UDP flow when every address we know for it refused a
	   meta connection? Default yes (defect E). `no' restores the pre-fix
	   behaviour: such a pair stays relayed. */
	udp_meta_fallback = true;
	get_config_bool(lookup_config(&config_tree, "UdpMetaFallback"), &udp_meta_fallback);

	/* Transports: accept list. Default: everything compiled in. */

	char *list = config_join(&config_tree, "Transports");
	uint32_t mask = compiled;

	if(list) {
		if(!transport_parse_list(list, &mask, NULL, NULL, bad)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid Transports: unknown carrier `%s'", bad);
			free(list);
			return false;
		}

		if(mask & TRANSPORT_BIT(TRANSPORT_SFTCP)) {
			mask = (mask & ~TRANSPORT_BIT(TRANSPORT_SFTCP)) | TRANSPORT_MASK_PLAIN;
		}

		if(mask & ~compiled) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Transports lists carriers not compiled into this build (%s); ignoring them", transport_mask_to_string(mask & ~compiled, buf));
			mask &= compiled;
		}

		free(list);
	}

	/* Cleartext meta connections. Historically `plain' was forced back into
	   the accept mask whatever `Transports' said, so a node could not refuse
	   an unwrapped tinc handshake on its own port and stayed fingerprintable
	   as tinc by a single probe. Refusing is now a deliberate act
	   (`AllowPlainMeta = no'); with the default `yes' this block reproduces
	   the old behaviour, warning included. */
	if(!allow_plain_meta) {
		mask &= ~TRANSPORT_MASK_PLAIN;
		logger(DEBUG_ALWAYS, LOG_WARNING, "AllowPlainMeta = no: cleartext tinc meta connections are refused on the listening port (upstream-tinc peers, peers dialling `plain' and `tinc join' against this node will not get in)");

		if(!mask) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "...and Transports lists no other carrier, so this node now answers nothing at all on its listening port");
		}
	} else if(!(mask & TRANSPORT_MASK_PLAIN)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Transports omits `plain'; it is always accepted (upstream peers and the control connection need it)");
		mask |= TRANSPORT_MASK_PLAIN;
	}

	/* Carrier `init' hooks run once, from transport_init(), and only for the
	   carriers that were in the accept mask at startup. A reload that widens
	   `Transports' used to leave the carriers it added uninitialised, so
	   their dial and accept hooks ran against state that was never set up.
	   Initialise them here instead. At startup this block does nothing:
	   transport_read_config() runs before the keys exist, so
	   transport_initialised is still false and transport_init() does the
	   work at the proper time. A carrier that fails to initialise on a
	   reload is dropped from the accept mask rather than taking the daemon
	   down: the running node keeps the carriers it already has. */
	if(transport_initialised) {
		for(int i = 0; i < TRANSPORT_MAX; i++) {
			uint32_t bit = TRANSPORT_BIT(i);

			if(!(mask & bit) || (transport_init_done & bit) || !transports[i].init) {
				continue;
			}

			if(transports[i].init()) {
				transport_init_done |= bit;
				logger(DEBUG_ALWAYS, LOG_INFO, "Carrier `%s' initialised on reload", transports[i].name);
			} else {
				logger(DEBUG_ALWAYS, LOG_ERR, "Carrier `%s' failed to initialise on reload; leaving it out of the accept list", transports[i].name);
				mask &= ~bit;
			}
		}
	}

	transport_accept_mask = mask;

	/* PreferredTransports: dial order. Default: plain. */

	transport_id_t order[TRANSPORT_MAX];
	int count = 0;
	list = config_join(&config_tree, "PreferredTransports");
	transport_pref_explicit = (list != NULL) || single_flow;

	if(list) {
		uint32_t pmask;

		if(!transport_parse_list(list, &pmask, order, &count, bad)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid PreferredTransports: unknown carrier `%s'", bad);
			free(list);
			return false;
		}

		free(list);
	}

	transport_pref_count = 0;

	/* SingleFlow = yes / udp / tcp / both means: dial the single-flow
	   carrier(s) first, whatever else is listed. It is sugar for putting
	   `sf' (UDP) and/or `sftcp' (TCP) at the head of PreferredTransports
	   (documented in docs/transports.md). */
	if(sf_tcp_first) {
		if(sf_tcp) {
			transport_pref[transport_pref_count++] = TRANSPORT_SFTCP;
		}
		if(sf_udp) {
			transport_pref[transport_pref_count++] = TRANSPORT_SF;
		}
	} else {
		if(sf_udp) {
			transport_pref[transport_pref_count++] = TRANSPORT_SF;
		}
		if(sf_tcp) {
			transport_pref[transport_pref_count++] = TRANSPORT_SFTCP;
		}
	}

	for(int i = 0; i < count; i++) {
		if(!transports[order[i]].dial) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "PreferredTransports: carrier `%s' cannot be dialled in this build; skipping", transport_name(order[i]));
			continue;
		}

		bool dup = false;

		for(int j = 0; j < transport_pref_count; j++) {
			if(transport_pref[j] == order[i]) {
				dup = true;
			}
		}

		if(!dup) {
			transport_pref[transport_pref_count++] = order[i];
		}
	}

	/* Every preference list ends at plain: it is the one carrier every tinc
	   peer accepts. */
	bool has_plain = false;

	for(int j = 0; j < transport_pref_count; j++) {
		if(transport_pref[j] == TRANSPORT_PLAIN) {
			has_plain = true;
		}
	}

	if(!has_plain) {
		transport_pref[transport_pref_count++] = TRANSPORT_PLAIN;
	}

	uint32_t pmask = 0;

	for(int j = 0; j < transport_pref_count; j++) {
		pmask |= TRANSPORT_BIT(transport_pref[j]);
	}

	char pbuf[TRANSPORT_LIST_MAX] = "";

	for(int j = 0; j < transport_pref_count; j++) {
		size_t l = strlen(pbuf);
		snprintf(pbuf + l, sizeof(pbuf) - l, "%s%s", l ? "," : "", transport_name(transport_pref[j]));
	}

	(void)pmask;

	/* obfs option surface (ObfsJunkPacket*, ObfsInit*, ...): re-read on every
	   (re)load so `tinc set Obfs... ; tinc reload' takes effect live. */
	obfs_read_config();

#if defined(HAVE_QUIC) && defined(HAVE_OPENSSL)

	/* quic: re-serve a replaced node certificate on reload. */
	if(!quic_read_config()) {
		if(!transport_initialised) {
			return false;
		}

		logger(DEBUG_ALWAYS, LOG_ERR,
		       "Could not reload the QUIC node certificate; keeping the one already in use");
	}

#endif

	logger(DEBUG_ALWAYS, LOG_INFO, "Transports accept=%s prefer=%s%s", transport_mask_to_string(transport_accept_mask, buf), pbuf, single_flow ? " (SingleFlow)" : "");

#ifdef HAVE_OPENSSL

	/* A node certificate replaced by `tinc cert issue' -- or by a hand-edited
	   TlsCert/TlsKey -- is served without a restart. tls_init() re-reads the
	   PEMs and rebuilds the contexts only when the fingerprint changed, so
	   this costs nothing on an ordinary reload; `tls_ready' keeps a node with
	   no TLS front from building contexts it never uses. The quic branch above
	   already did this for its own credential; the second call is the cheap
	   no-op path. */
	if(tls_ready && !tls_init()) {
		logger(DEBUG_ALWAYS, LOG_ERR,
		       "Could not reload the node certificate; keeping the one already in use");
	}

	if(tls_ready && tls_own_fp_hex[0] && myself) {
		if(!myself->tls_fingerprint || strcmp(myself->tls_fingerprint, tls_own_fp_hex)) {
			bool had_old = myself->tls_fingerprint != NULL;
			free(myself->tls_fingerprint);
			myself->tls_fingerprint = xstrdup(tls_own_fp_hex);

			if(had_old && myself->name) {
				replace_config_file(myself->name, "TlsFingerprint", tls_own_fp_hex);
			}
		}
	}

#endif

	/* Re-read the decoy and PROXY protocol configs so changes take
	   effect on reload (this runs on every setup_myself_reloadable). */
	decoy_read_config();
	proxy_proto_read_config();

	/* Reset cached candidate lists on all outgoing connections so a reload
	   of global or per-node PreferredTransports takes effect on the next dial. */
	for list_each(outgoing_t, outgoing, &outgoing_list) {
		outgoing->ncandidates = 0;
		outgoing->transport_idx = 0;
		outgoing->last_ok_mask = 0;
		outgoing->last_ok_failures = 0;
	}

	return true;
}

/* ---- init / exit --------------------------------------------------------- */

/* R-1: parked (unclassified, waiting for more bytes) front connections are
   re-armed from this one timer; see transport_front_dispatch(). */
static timeout_t front_poll_timer;

/* Checks if an IP packet (IPv4 or IPv6) is a TCP segment carrying a TLS ClientHello.
   Used by net_packet.c to trigger record padding (plan item A3) and obfs burst padding. */
bool is_tls_client_hello(const uint8_t *data, size_t len) {
	if(!data || len < 20) {
		return false;
	}

	uint8_t version = data[0] >> 4;
	size_t ip_hdr_len = 0;
	size_t total_ip_len = 0;

	if(version == 4) {
		ip_hdr_len = (data[0] & 0x0f) * 4;
		if(ip_hdr_len < 20 || len < ip_hdr_len + 20) {
			return false;
		}
		if(data[9] != 6) { /* IPPROTO_TCP */
			return false;
		}
		total_ip_len = ((size_t)data[2] << 8) | (size_t)data[3];
		if(total_ip_len > len) {
			total_ip_len = len;
		}
	} else if(version == 6) {
		ip_hdr_len = 40;
		if(len < ip_hdr_len + 20) {
			return false;
		}
		if(data[6] != 6) { /* Next Header: IPPROTO_TCP */
			return false;
		}
		size_t payload_len = ((size_t)data[4] << 8) | (size_t)data[5];
		total_ip_len = ip_hdr_len + payload_len;
		if(total_ip_len > len) {
			total_ip_len = len;
		}
	} else {
		return false;
	}

	const uint8_t *tcp = data + ip_hdr_len;
	size_t tcp_hdr_len = (((size_t)tcp[12] >> 4) & 0x0f) * 4;
	if(tcp_hdr_len < 20 || ip_hdr_len + tcp_hdr_len + 6 > total_ip_len) {
		return false;
	}

	const uint8_t *tls = tcp + tcp_hdr_len;
	size_t tls_len = total_ip_len - (ip_hdr_len + tcp_hdr_len);

	if(tls_len < 6) {
		return false;
	}

	/* TLS Record Header:
	   0: ContentType (0x16 == Handshake)
	   1: Version major (0x03)
	   2: Version minor (0x01..0x03)
	   3-4: Record length
	   5: HandshakeType (0x01 == ClientHello) */
	return (tls[0] == 0x16 && tls[1] == 0x03 && (tls[2] >= 0x01 && tls[2] <= 0x03) && tls[5] == 0x01);
}

/* ---- front ports ------------------------------------------------------- */

#define FRONT_PORT_DEFAULT 443

/* tinc merges this node's own host record into config_tree, and that record
   is where transport_advertise_port() writes HttpsPort/QuicPort/ObfsPort for peers.
   Read back as an option, our own advertisement would look like the
   operator's choice -- and a chosen port is also the port we dial every
   peer on. So only a line that did not come from a host record counts. */
static config_t *lookup_option_not_host(const char *option) {
	for(config_t *cfg = lookup_config(&config_tree, option); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		if(!cfg->file || !strstr(cfg->file, SLASH "hosts" SLASH)) {
			return cfg;
		}
	}

	return NULL;
}

int transport_front_port(const char *option, bool *configured) {
	int port = 0;
	*configured = get_config_int(lookup_option_not_host(option), &port);

	if(*configured) {
		return port > 0 && port < 65536 ? port : 0;
	}

	/* ObfsPort has no default front port when unset in config;
	   it stays on tinc's UDP port (0 = off/tinc port). */
	if(!strcmp(option, "ObfsPort")) {
		return 0;
	}

	/* Only a node others dial needs a front at all. Port 0 (every node that
	   joined by invitation) means "outbound only": binding 443 there would
	   open a public port on a laptop for nothing. */
	char *p = NULL;
	bool inbound = true;

	if(get_config_string(lookup_config(&config_tree, "Port"), &p) && p) {
		inbound = !is_decimal(p) || atoi(p) != 0;
	}

	free(p);
	return inbound ? FRONT_PORT_DEFAULT : 0;
}

/* <key>Public (HttpsPortPublic, QuicPortPublic): the port peers reach the
   front on when it is not the one bound -- a router forwarding 8443 to the
   node's 443, say. It only replaces a port the front actually bound: a front
   that is not listening has nothing to forward to and stays unadvertised. */
static int public_front_port(const char *key, int bound) {
	char option[32];
	snprintf(option, sizeof(option), "%sPublic", key);
	config_t *cfg = lookup_option_not_host(option);
	int port = 0;

	if(!cfg || !bound) {
		return bound;
	}

	if(!get_config_int(cfg, &port) || port < 1 || port > 65535) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "%s must be a port number (1-65535); advertising the bound port %d", option, bound);
		return bound;
	}

	if(port != bound) {
		logger(DEBUG_ALWAYS, LOG_INFO, "Advertising %s %d (%s); the front listens on %d", key, port, option, bound);
	}

	return port;
}

void transport_advertise_port(const char *key, int port) {
	port = public_front_port(key, port);
	splay_tree_t *tree = create_configuration();
	int current = 0;

	if(read_host_config(tree, myself->name, false)) {
		get_config_int(lookup_config(tree, key), &current);
	}

	exit_configuration(tree);

	if(current == port) {
		return;
	}

	char value[8];
	snprintf(value, sizeof(value), "%d", port);

	if(!replace_config_file(myself->name, key, port ? value : NULL)) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Could not record %s in this node's host record", key);
	}
}

bool transport_init(void) {
	/* The plain-HTTP decoy and PROXY protocol paths need their config even
	   before the https carrier's init runs. Idempotent. */
	decoy_read_config();
	proxy_proto_read_config();

	for(int i = 0; i < TRANSPORT_MAX; i++) {
		if(transports[i].init && (transport_accept_mask & TRANSPORT_BIT(i))) {
			if(!transports[i].init()) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Carrier `%s' failed to initialise", transports[i].name);
				return false;
			}

			transport_init_done |= TRANSPORT_BIT(i);
		}
	}

	/* A front this node no longer runs must not stay advertised, or peers
	   keep dialling a port nobody listens on. */
	if(!(transport_init_done & TRANSPORT_BIT(TRANSPORT_HTTPS))) {
		transport_advertise_port("HttpsPort", 0);
	}

	if(!(transport_init_done & TRANSPORT_BIT(TRANSPORT_QUIC))) {
		transport_advertise_port("QuicPort", 0);
		decoy_set_h3_port(0);
	}

	if(!(transport_init_done & TRANSPORT_BIT(TRANSPORT_OBFS))) {
		transport_advertise_port("ObfsPort", 0);
	}

	/* From here on transport_read_config() (i.e. every reload) initialises a
	   carrier the operator adds to `Transports'. */
	transport_initialised = true;
	return true;
}

void transport_exit(void) {
	timeout_del(&front_poll_timer);

	for(int i = 0; i < TRANSPORT_MAX; i++) {
		if(transports[i].exit) {
			transports[i].exit();
		}
	}

	transport_init_done = 0;
	transport_initialised = false;
}

/* ---- per-node accept lists ---------------------------------------------- */

uint32_t transport_node_mask(const node_t *n) {
	return n->transports ? n->transports : TRANSPORT_MASK_PLAIN;
}

void transport_node_read_config(node_t *n, splay_tree_t *config_tree) {
	/* The peer's pinned TLS certificate fingerprint, if its host record carries
	   one (from an invitation or a first-use pin). Used by the https carrier. */
	char *fp = NULL;
	free(n->tls_fingerprint);
	n->tls_fingerprint = NULL;

	if(get_config_string(lookup_config(config_tree, "TlsFingerprint"), &fp) && fp) {
		n->tls_fingerprint = fp;
	}

	/* Per-node PreferredTransports override (e.g. set via UI protocol selector). */
	n->pref_transports_count = 0;
	char *plist = config_join(config_tree, "PreferredTransports");

	if(!plist) {
		plist = config_join(config_tree, "PreferredTransport");
	}

	if(plist) {
		uint32_t pmask = 0;
		transport_id_t porder[TRANSPORT_MAX];
		int pcount = 0;
		char pbad[TRANSPORT_LIST_MAX];

		if(transport_parse_list(plist, &pmask, porder, &pcount, pbad) && pcount > 0) {
			for(int i = 0; i < pcount && n->pref_transports_count < sizeof(n->pref_transports); i++) {
				if(transports[porder[i]].dial) {
					n->pref_transports[n->pref_transports_count++] = (uint8_t)porder[i];
				}
			}
		} else {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring PreferredTransports of %s: unknown carrier `%s'", n->name, pbad);
		}

		free(plist);
	}

	char *list = config_join(config_tree, "Transports");

	if(!list) {
		if(!n->connection) {
			n->transports = 0;
		}
		return;
	}

	uint32_t mask;
	char bad[TRANSPORT_LIST_MAX];

	if(transport_parse_list(list, &mask, NULL, NULL, bad) && mask) {
		/* Taken as written, `plain' included or not: a host record saying
		   `Transports = obfs, https' is the operator stating that this peer
		   does not answer cleartext (it runs AllowPlainMeta = no), and
		   OR-ing plain back in would only produce dials it refuses. A peer
		   that does accept plain lists it, here and in its ACK. */
		n->transports = mask;
	} else {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring Transports of %s: unknown carrier `%s'", n->name, bad);
	}

	free(list);
}

const char *transport_accept_string(char *buf) {
	return transport_mask_to_string(transport_accept_mask, buf);
}

/* ---- outbound selection -------------------------------------------------- */

void transport_candidate_activated(outgoing_t *outgoing, const connection_t *c) {
	transport_id_t id = c->transport ? c->transport->id : TRANSPORT_PLAIN;

	/* Only a link we dialled ourselves proves that the candidate works: when
	   the peer dialled us first, id_h() moves the outgoing_t onto its inbound
	   connection, whose carrier is the peer's choice, not ours. */
	if(outgoing->ncandidates && outgoing->candidates[outgoing->transport_idx] == id) {
		outgoing->last_ok_mask = TRANSPORT_BIT(id);
		outgoing->last_ok_failures = 0;
	}

	outgoing->ncandidates = 0;
	outgoing->transport_idx = 0;

	/* Defect E: a link to this peer came up, whichever side dialled it and
	   over whichever carrier, so the give-up counter that quiets the "Could
	   not set up a meta connection" ERROR starts again from zero. A peer that
	   goes unreachable later is loud again, exactly once. */
	outgoing->failures = 0;
	outgoing->udp_fallback_used = false;
}

static void build_candidates(outgoing_t *outgoing) {
	uint32_t peer = transport_node_mask(outgoing->node);
	if(peer & TRANSPORT_MASK_PLAIN) {
		peer |= TRANSPORT_BIT(TRANSPORT_SFTCP);
	}
	uint32_t added = 0;
	outgoing->ncandidates = 0;
	outgoing->transport_idx = 0;

	if(outgoing->node && outgoing->node->pref_transports_count > 0) {
		for(int i = 0; i < outgoing->node->pref_transports_count && outgoing->ncandidates < TRANSPORT_MAX; i++) {
			transport_id_t id = (transport_id_t)outgoing->node->pref_transports[i];

			if(transports[id].dial && !(added & TRANSPORT_BIT(id))) {
				outgoing->candidates[outgoing->ncandidates++] = id;
				added |= TRANSPORT_BIT(id);
			}
		}
	}

	for(int i = 0; i < transport_pref_count && outgoing->ncandidates < TRANSPORT_MAX; i++) {
		transport_id_t id = transport_pref[i];

		if((peer & TRANSPORT_BIT(id)) && transports[id].dial && !(added & TRANSPORT_BIT(id))) {
			outgoing->candidates[outgoing->ncandidates++] = id;
			added |= TRANSPORT_BIT(id);
		}
	}

	/* When a per-host PreferredTransports override is set (e.g. via the UI
	   protocol selector), also append any other non-plain carriers the peer
	   accepts so that if both the host-preferred and global-preferred carriers
	   are blocked on the current ISP/network, the dial can still fall back to
	   a working obfuscated/encrypted carrier. */
	if(outgoing->node && outgoing->node->pref_transports_count > 0) {
		static const transport_id_t fallback_order[] = {
			TRANSPORT_QUIC, TRANSPORT_HTTPS, TRANSPORT_OBFS, TRANSPORT_SF, TRANSPORT_PLAIN
		};

		for(size_t i = 0; i < sizeof(fallback_order) / sizeof(fallback_order[0]) && outgoing->ncandidates < TRANSPORT_MAX; i++) {
			transport_id_t id = fallback_order[i];

			if((peer & TRANSPORT_BIT(id)) && transports[id].dial && !(added & TRANSPORT_BIT(id))) {
				outgoing->candidates[outgoing->ncandidates++] = id;
				added |= TRANSPORT_BIT(id);
			}
		}
	}

	if(!outgoing->ncandidates && !transport_pref_explicit) {
		static const transport_id_t auto_order[] = {
			TRANSPORT_QUIC, TRANSPORT_HTTPS, TRANSPORT_OBFS,
			TRANSPORT_SFTCP, TRANSPORT_SF, TRANSPORT_PLAIN
		};

		for(size_t i = 0; i < sizeof(auto_order) / sizeof(auto_order[0]) && outgoing->ncandidates < TRANSPORT_MAX; i++) {
			transport_id_t id = auto_order[i];

			if((peer & TRANSPORT_BIT(id)) && transports[id].dial && !(added & TRANSPORT_BIT(id))) {
				outgoing->candidates[outgoing->ncandidates++] = id;
				added |= TRANSPORT_BIT(id);
			}
		}
	}

	if(!outgoing->ncandidates) {
		outgoing->candidates[outgoing->ncandidates++] = TRANSPORT_PLAIN;
	}

	if(debug_level >= DEBUG_CONNECTIONS) {
		char buf[TRANSPORT_LIST_MAX] = "";

		for(int i = 0; i < outgoing->ncandidates; i++) {
			size_t l = strlen(buf);
			snprintf(buf + l, sizeof(buf) - l, "%s%s", l ? "," : "", transport_name(outgoing->candidates[i]));
		}

		char pbuf[TRANSPORT_LIST_MAX];
		char obuf[TRANSPORT_LIST_MAX];

		if(outgoing->last_ok_mask) {
			snprintf(obuf, sizeof(obuf), ", last activated %s", transport_mask_to_string(outgoing->last_ok_mask, pbuf));
		} else {
			*obuf = 0;
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Carrier candidates for %s: %s (peer accepts %s%s)", outgoing->node->name, buf, transport_mask_to_string(peer, pbuf), obuf);
	}
}

const transport_t *transport_current(outgoing_t *outgoing) {
	if(!outgoing->ncandidates) {
		build_candidates(outgoing);
	}

	return &transports[outgoing->candidates[outgoing->transport_idx]];
}

static void append_pool_candidate(transport_id_t id, uint32_t peer, transport_id_t primary_id,
                                  uint32_t *added, transport_id_t out[TRANSPORT_MAX], int *count) {
	if(id >= TRANSPORT_TEST || *count >= TRANSPORT_MAX) {
		return;
	}

	/* Single-flow UDP carriers (`sf`, `obfs`) demux by peer UDP endpoint rather
	   than per-socket connection objects in n->connections. */
	if(id == TRANSPORT_SF || id == TRANSPORT_OBFS) {
		return;
	}

	/* Never mix cleartext `plain` or `sftcp` legs into a secondary pool when
	   the primary connection runs over a masked carrier (`https`/`quic`), so
	   traffic stays hidden and free of ISP :445 throttling. */
	if((id == TRANSPORT_PLAIN || id == TRANSPORT_SFTCP) &&
	                primary_id != TRANSPORT_PLAIN && primary_id != TRANSPORT_SFTCP) {
		return;
	}

	uint32_t bit = TRANSPORT_BIT(id);

	if(*added & bit) {
		return;
	}

	if(!(peer & bit) || !transports[id].dial) {
		return;
	}

	if(transports[id].init && !(transport_init_done & bit)) {
		return;
	}

	out[(*count)++] = id;
	*added |= bit;
}

int transport_pool_candidates(const node_t *n, transport_id_t out[TRANSPORT_MAX]) {
	int count = 0;
	uint32_t added = 0;

	if(!n || !n->connection) {
		return 0;
	}

	uint32_t peer = transport_node_mask(n);

	if(peer & TRANSPORT_MASK_PLAIN) {
		peer |= TRANSPORT_BIT(TRANSPORT_SFTCP);
	}

	transport_id_t primary_id = n->connection->transport ? n->connection->transport->id : TRANSPORT_PLAIN;

	/* Explicit per-node PreferredTransports override takes priority (up to
	   all masked carriers listed before `plain`). */
	if(n->pref_transports_count > 0) {
		for(int i = 0; i < n->pref_transports_count; i++) {
			transport_id_t id = (transport_id_t)n->pref_transports[i];

			if(id == TRANSPORT_PLAIN && primary_id != TRANSPORT_PLAIN) {
				break;
			}

			append_pool_candidate(id, peer, primary_id, &added, out, &count);
		}
	} else if(transport_pref_explicit) {
		for(int i = 0; i < transport_pref_count; i++) {
			transport_id_t id = transport_pref[i];

			if(id == TRANSPORT_PLAIN && primary_id != TRANSPORT_PLAIN) {
				break;
			}

			append_pool_candidate(id, peer, primary_id, &added, out, &count);
		}
	} else {
		static const transport_id_t auto_pool_order[] = {
			TRANSPORT_QUIC, TRANSPORT_HTTPS, TRANSPORT_SFTCP, TRANSPORT_PLAIN
		};

		for(size_t i = 0; i < sizeof(auto_pool_order) / sizeof(auto_pool_order[0]); i++) {
			append_pool_candidate(auto_pool_order[i], peer, primary_id, &added, out, &count);
		}
	}

	/* Ensure at least the active primary carrier itself is included if dialable. */
	if(primary_id < TRANSPORT_TEST && primary_id != TRANSPORT_SF && primary_id != TRANSPORT_OBFS &&
	                transports[primary_id].dial && !(added & TRANSPORT_BIT(primary_id)) && count < TRANSPORT_MAX) {
		out[count++] = primary_id;
	}

	return count;
}

bool transport_next_candidate(outgoing_t *outgoing) {
	if(!outgoing->ncandidates) {
		build_candidates(outgoing);
	}

	transport_id_t cur = outgoing->candidates[outgoing->transport_idx];

	/* A carrier that already activated a link to this peer is not given up
	   on the first pre-activation failure (peer restarting, a single reset
	   or blocked handshake): it is retried, with the normal reconnect
	   backoff, until it has failed TRANSPORT_STICKY_FAILURES times in a row.
	   Anything less would let one reset downgrade an https/quic link to
	   plain (review L-2). */
	if(outgoing->last_ok_mask == TRANSPORT_BIT(cur)) {
		outgoing->last_ok_failures++;

		if(outgoing->last_ok_failures < TRANSPORT_STICKY_FAILURES) {
			logger(DEBUG_CONNECTIONS, LOG_INFO, "Carrier %s failed for %s before activation (%d/%d) but worked before, retrying it",
			       transport_name(cur), outgoing->node->name, outgoing->last_ok_failures, TRANSPORT_STICKY_FAILURES);
			return false;
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Carrier %s failed %d times in a row for %s, no longer preferred",
		       transport_name(cur), outgoing->last_ok_failures, outgoing->node->name);
		outgoing->last_ok_mask = 0;
		outgoing->last_ok_failures = 0;
	}

	if(outgoing->transport_idx + 1 < outgoing->ncandidates) {
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Carrier %s failed for %s, falling back to %s",
		       transport_name(outgoing->candidates[outgoing->transport_idx]), outgoing->node->name,
		       transport_name(outgoing->candidates[outgoing->transport_idx + 1]));
		outgoing->transport_idx++;
		return true;
	}

	/* Exhausted: the next cycle restarts from the operator's first
	   preference, so a walk never settles on plain. */
	logger(DEBUG_CONNECTIONS, LOG_INFO, "Every carrier failed for %s, restarting from %s",
	       outgoing->node->name, transport_name(outgoing->candidates[0]));
	outgoing->ncandidates = 0;
	outgoing->transport_idx = 0;
	return false;
}

transport_id_t transport_udp_meta_fallback(outgoing_t *outgoing, sockaddr_t *sa) {
	if(!udp_meta_fallback || !outgoing || outgoing->udp_fallback_used) {
		return TRANSPORT_MAX;
	}

	node_t *n = outgoing->node;

	/* DirectSeal (obfs.h): when either side seals its direct path, the meta
	   connection on that path must not be cleartext single-flow frames (a
	   fixed six-byte magic on every datagram). Use the sealed single flow,
	   obfs, when both ends take it; otherwise there is no fallback. */
	transport_id_t t = TRANSPORT_SF;

	if(n && (dseal_self_wants() || (n->dseal & DSEAL_WANTS))) {
		t = TRANSPORT_OBFS;
	}

	if(!(transport_accept_mask & TRANSPORT_BIT(t)) || !transports[t].dial) {
		return TRANSPORT_MAX;
	}

	if(!n || n == myself || !n->status.reachable || !n->status.udp_confirmed) {
		return TRANSPORT_MAX;
	}

	/* The UDP path must go to the peer itself. `via' is the node the data
	   actually travels through, so `via != n' means the "direct" path is a
	   relay and dialling a meta connection at that address would talk to the
	   wrong node. */
	if(n->via != n || n->address.sa.sa_family == AF_UNKNOWN || !n->address.sa.sa_family) {
		return TRANSPORT_MAX;
	}

	if(!(transport_node_mask(n) & TRANSPORT_BIT(t))) {
		return TRANSPORT_MAX;
	}

	outgoing->udp_fallback_used = true;
	*sa = n->address;
	return t;
}

/* Global carrier ranking for the acceptor-side rule. The transport_id_t order
   (plain < sf < obfs < https < quic) doubles as "how much wrapping the carrier
   puts around SPTPS", and every build compiles the same table, so both ends
   agree on it without negotiating anything. The `test' stub carrier takes part
   in no comparison. */
static int carrier_rank(transport_id_t id) {
	return id < TRANSPORT_TEST ? (int) id : -1;
}

bool transport_outranks_connection(outgoing_t *outgoing, const connection_t *c) {
	if(!outgoing || !c || c->status.control || !c->node) {
		return false;
	}

	int have = carrier_rank(c->transport ? c->transport->id : TRANSPORT_PLAIN);

	if(have < 0) {
		return false;
	}

	int want = carrier_rank(transport_current(outgoing)->id);
	return want > have;
}

/* ---- meta-channel plumbing ----------------------------------------------- */

void transport_meta_flush(connection_t *c) {
	if(c->transport && c->transport->send) {
		c->transport->send(c);
	} else {
		io_set(&c->io, IO_READ | IO_WRITE);
	}
}

void transport_connection_close(connection_t *c) {
	if(c->transport && c->transport->close) {
		c->transport->close(c);
	}

	c->transport = NULL;
}

bool transport_local_address(connection_t *c, sockaddr_t *sa) {
	bool ok;

	if(c->transport && c->transport->local_address) {
		ok = c->transport->local_address(c, sa);
	} else {
		socklen_t salen = sizeof(*sa);
		ok = getsockname(c->socket, &sa->sa, &salen) >= 0;
	}

	if(!ok) {
		return false;
	}

	sockaddrunmap(sa);

	/* Unconnected UDP sockets (e.g. QUIC / single-flow bound to 0.0.0.0 or ::)
	   report a wildcard IP in getsockname(), which breaks LocalDiscovery when
	   advertised in ADD_EDGE. Resolve the kernel's outgoing interface IP toward
	   the peer while preserving the local socket port. */
	bool is_wildcard_v4 = (sa->sa.sa_family == AF_INET && sa->in.sin_addr.s_addr == INADDR_ANY);
	bool is_wildcard_v6 = (sa->sa.sa_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&sa->in6.sin6_addr));

	if((is_wildcard_v4 || is_wildcard_v6) &&
	                (c->address.sa.sa_family == AF_INET || c->address.sa.sa_family == AF_INET6)) {
		sockaddr_t probe = c->address;
		sockaddrunmap(&probe);

		if(probe.sa.sa_family == AF_INET && !probe.in.sin_port) {
			probe.in.sin_port = htons(655);
		} else if(probe.sa.sa_family == AF_INET6 && !probe.in6.sin6_port) {
			probe.in6.sin6_port = htons(655);
		}

		int fd = socket(probe.sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);

		if(fd >= 0) {
			sockaddr_t resolved = {0};
			socklen_t rlen = sizeof(resolved);

			if(!connect(fd, &probe.sa, SALEN(probe.sa)) && !getsockname(fd, &resolved.sa, &rlen)) {
				sockaddrunmap(&resolved);

				if(resolved.sa.sa_family == AF_INET && sa->sa.sa_family == AF_INET &&
				                resolved.in.sin_addr.s_addr != INADDR_ANY) {
					sa->in.sin_addr = resolved.in.sin_addr;
				} else if(resolved.sa.sa_family == AF_INET6 && sa->sa.sa_family == AF_INET6 &&
				                !IN6_IS_ADDR_UNSPECIFIED(&resolved.in6.sin6_addr)) {
					sa->in6.sin6_addr = resolved.in6.sin6_addr;
				}
			}

			closesocket(fd);
		}
	}

	return true;
}

/* ---- inbound TCP front --------------------------------------------------- */

/* Security review R-1. The front peeks (MSG_PEEK) so that the bytes stay in
   the socket for the carrier that claims them (https_accept hands the socket
   to SSL_accept, which must see the ClientHello itself). When the classifier
   wants more bytes than have arrived, the pending bytes keep the socket
   readable and the level-triggered select() would call us again on every
   loop turn: one client sending a single `G', `0' or 0x16 0x03 pinned the
   daemon at 100 % CPU until pingtimeout. So an undecided connection is
   *parked*: its read interest is dropped and one global timer re-arms every
   parked connection FRONT_POLL_MS later (one peek per tick per parked client,
   never a spin). A connection that is still undecided FRONT_DEADLINE seconds
   after it was accepted is closed and tarpitted, instead of living until
   pingtimeout. A client that sends nothing at all is not parked (select never
   fires for it) and is reaped by the authentication timeout as before. */
#define FRONT_POLL_MS 200
#define FRONT_DEADLINE 2

static bool front_expired(connection_t *c) {
	return c->last_ping_time + FRONT_DEADLINE <= now.tv_sec;
}

static void front_close_undecided(connection_t *c) {
	logger(DEBUG_CONNECTIONS, LOG_INFO, "Front: %s sent no recognisable preamble within %d s; closing", c->hostname, FRONT_DEADLINE);

	if(c->status.web_front) {
		c->status.no_tarpit = true;
	} else {
		c->status.tarpit = true;
	}

	terminate_connection(c, false);
}

static void front_poll(void *data) {
	(void)data;
	bool parked = false;

	for list_each(connection_t, c, &connection_list) {
		if(!c->status.front_pending || c->io.flags) {
			continue;
		}

		if(front_expired(c)) {
			front_close_undecided(c);
			continue;
		}

		/* Re-arm: the next loop turn peeks again; if the client still has not
		   sent enough, the dispatcher parks it again until the next tick. */
		io_set(&c->io, IO_READ);
		parked = true;
	}

	if(parked) {
		timeout_set(&front_poll_timer, &(struct timeval) {
			0, FRONT_POLL_MS * 1000
		});
	}
}

static void front_park(connection_t *c) {
	io_set(&c->io, 0);

	struct timeval tv = { 0, FRONT_POLL_MS * 1000 };

	/* timeout_execute() deletes the timer (cb = NULL) after a tick that did
	   not re-arm it, so cb != NULL means a tick is already scheduled. */
	if(!front_poll_timer.cb) {
		timeout_add(&front_poll_timer, front_poll, NULL, &tv);
	}
}

bool transport_front_park_or_expire(connection_t *c) {
	if(front_expired(c)) {
		front_close_undecided(c);
		return false;
	}

	front_park(c);
	return false;
}

bool transport_front_dispatch(connection_t *c) {
	uint8_t peek[TRANSPORT_TCP_PEEK];
	ssize_t len = recv(c->socket, peek, sizeof(peek), MSG_PEEK);

	if(len < 0) {
		if(sockwouldblock(sockerrno)) {
			return false;
		}

		logger(DEBUG_CONNECTIONS, LOG_ERR, "Front peek error for %s: %s", c->hostname, sockstrerror(sockerrno));
		terminate_connection(c, false);
		return false;
	}

	if(len == 0) {
		logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Connection closed by %s before sending anything", c->hostname);
		terminate_connection(c, false);
		return false;
	}

	/* The HttpsPort listener is a web server's TLS port: no tinc, no obfs.
	   It decides on the first byte, as nginx does (ngx_http_ssl_handshake):
	   a TLS handshake record goes to TLS -- a partial ClientHello is
	   OpenSSL's to wait for, not ours to time out; an SSLv2-style byte
	   (0x80+) is closed without an answer, which is what nginx's OpenSSL
	   ends up doing with one that is not a real SSLv2 hello; anything else
	   is read as plain HTTP and answered with nginx's 400 (measured,
	   testing/transports/decoy-conformance-test.sh). */
	if(c->status.front_tls_only) {
		c->status.front_pending = false;

		if(peek[0] == 0x16 && (transport_accept_mask & TRANSPORT_BIT(TRANSPORT_HTTPS)) && transports[TRANSPORT_HTTPS].accept) {
			c->transport = &transports[TRANSPORT_HTTPS];
			return transports[TRANSPORT_HTTPS].accept(c, peek, (size_t)len);
		}

		if(peek[0] & 0x80 || peek[0] == 0x16) {
			logger(DEBUG_CONNECTIONS, LOG_INFO, "Front: %s sent no TLS on the https port; closing", c->hostname);
			terminate_connection(c, false);
			return false;
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Front: plain bytes from %s on the https port; answering as a web server", c->hostname);
		decoy_serve_plain_tls_port(c);
		return false;
	}

	transport_tcp_class_t class = transport_classify_tcp(peek, (size_t)len);

	switch(class) {
	case TCP_CLASS_NEED_MORE:
		/* Wait for more bytes without spinning on the ones already there
		   (R-1): park the connection; front_poll() re-arms it or closes it
		   once FRONT_DEADLINE has passed. */
		if(front_expired(c)) {
			front_close_undecided(c);
			return false;
		}

		logger(DEBUG_META, LOG_DEBUG, "Front: %ld undecided byte(s) from %s; parking for %d ms", (long)len, c->hostname, FRONT_POLL_MS);
		front_park(c);
		return false;

	case TCP_CLASS_TINC:

		/* Symmetric with the TLS branch below: a carrier is only taken when
		   it is in the accept mask. `plain' is in that mask unless the
		   operator set AllowPlainMeta = no.

		   Loopback is exempt on purpose. This is not a carrier decision: on
		   Windows there is no UNIX control socket, so the tinc CLI reaches
		   its own daemon by opening a TCP connection to this very port and
		   sending `0 ^<cookie> ...' -- a tinc ID line, classified TCP_CLASS_TINC.
		   Refusing that would lock the operator out of their own node while
		   buying nothing: an attacker who can already connect from 127.0.0.1
		   does not need to fingerprint the port. (POSIX control connections
		   arrive on the UNIX socket and never reach this function.) */
		if(!(transport_accept_mask & TRANSPORT_MASK_PLAIN) && !is_local_connection(&c->address)) {
			logger(DEBUG_CONNECTIONS, LOG_WARNING, "Front: refusing cleartext tinc meta connection from %s: `plain' is not in this node's Transports accept list (AllowPlainMeta = no)", c->hostname);
			c->status.tarpit = true;
			terminate_connection(c, false);
			return false;
		}

		c->status.front_pending = false;
		c->transport = &transports[TRANSPORT_PLAIN];
		logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Front: tinc connection from %s", c->hostname);
		return true;

	case TCP_CLASS_TLS:
		if((transport_accept_mask & TRANSPORT_BIT(TRANSPORT_HTTPS)) && transports[TRANSPORT_HTTPS].accept) {
			c->status.front_pending = false;
			c->transport = &transports[TRANSPORT_HTTPS];
			return transports[TRANSPORT_HTTPS].accept(c, peek, (size_t)len);
		}

		/* No https carrier / decoy in this build (M5): close without a word. */
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Front: TLS ClientHello from %s but no TLS front is built; closing", c->hostname);
		c->status.tarpit = true;
		terminate_connection(c, false);
		return false;

	case TCP_CLASS_HTTP:
		/* A cleartext prober gets the same decoy content over plain HTTP. */
		c->status.front_pending = false;
		decoy_serve_plain(c);
		return false;

	case TCP_CLASS_OBFS:
		if((transport_accept_mask & TRANSPORT_BIT(TRANSPORT_OBFS)) && transports[TRANSPORT_OBFS].accept) {
			c->status.front_pending = false;
			c->transport = &transports[TRANSPORT_OBFS];
			return transports[TRANSPORT_OBFS].accept(c, peek, (size_t)len);
		}

		logger(DEBUG_CONNECTIONS, LOG_INFO, "Front: obfs preamble from %s but no obfs carrier is built; closing", c->hostname);
		c->status.tarpit = true;
		terminate_connection(c, false);
		return false;

	case TCP_CLASS_UNKNOWN:
	default:
		logger(DEBUG_CONNECTIONS, LOG_INFO, "Front: unrecognised bytes from %s; closing", c->hostname);
		c->status.tarpit = true;
		terminate_connection(c, false);
		return false;
	}
}

/* ---- inbound UDP front --------------------------------------------------- */

bool transport_udp_dispatch(listen_socket_t *ls, const uint8_t *buf, size_t len, const sockaddr_t *addr) {
	switch(transport_classify_udp(buf, len, transport_accept_mask)) {
	case UDP_CLASS_SF:
		sf_udp_receive(ls, buf, len, addr);
		return true;

	case UDP_CLASS_QUIC:
#if defined(HAVE_QUIC) && defined(HAVE_OPENSSL)

		/* A live session's packet, or a valid Initial. A long-header
		   lookalike that ngtcp2 does not accept is NOT claimed: it falls
		   through to the obfs keyed check and the SPTPS path below. */
		if(quic_udp_try(ls, buf, len, addr)) {
			return true;
		}

#else

		if(debug_level >= DEBUG_TRAFFIC) {
			char *hostname = sockaddr2hostname(addr);
			logger(DEBUG_TRAFFIC, LOG_INFO, "Dropping QUIC datagram from %s: no quic carrier in this build", hostname);
			free(hostname);
		}

		return true;
#endif

	/* fall through */
	case UDP_CLASS_OBFS:
	case UDP_CLASS_SPTPS:
	default:
		/* obfs frames look random, so the pattern classifier cannot spot
		   them; the carrier's keyed check claims them here. It re-injects the
		   inner datagram straight into the SF or SPTPS receive path (not back
		   through this dispatcher), so there is no re-entrancy and a plain
		   SPTPS datagram is never scanned when obfs is not in use. */
		if(dseal_self_reads() && obfs_udp_try(ls, buf, len, addr)) {
			return true;
		}

		return false;
	}
}
