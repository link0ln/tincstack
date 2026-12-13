#ifndef TINC_CONNECTION_H
#define TINC_CONNECTION_H

/*
    connection.h -- header for connection.c
    Copyright (C) 2000-2013 Guus Sliepen <guus@tinc-vpn.org>,
                  2000-2005 Ivo Timmermans

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "buffer.h"
#include "cipher.h"
#include "digest.h"
#include "rsa.h"
#include "list.h"
#include "sptps.h"
#include "logger.h"
#include "yamlconf.h"

#define OPTION_INDIRECT         0x0001
#define OPTION_TCPONLY          0x0002
#define OPTION_PMTU_DISCOVERY   0x0004
#define OPTION_CLAMP_MSS        0x0008
/* The node that advertises the edge set IndirectData itself (not the
   INDIRECT that TCPOnly or the https carrier imply). Never merged from the
   peer's ACK, so it is on a node's own edges only and says who declared it:
   nobody without a meta connection to that node may contact it directly,
   and AutoConnect does not dial it. */
#define OPTION_DECLARED_INDIRECT 0x0010
#define OPTION_VERSION(x) ((x) >> 24) /* Top 8 bits are for protocol minor version */

typedef union connection_status_t {
	struct {
		bool pinged: 1;                 /* sent ping */
		bool active: 1;                 /* 1 if authentication completed (ACK exchanged) */
		bool connecting: 1;             /* 1 if we are waiting for a non-blocking connect() to finish */
		bool unused_termreq: 1;         /* the termination of this connection was requested */
		bool remove_unused: 1;          /* Set to 1 if you want this connection removed */
		bool timeout_unused: 1;         /* 1 if gotten timeout */
		bool encryptout: 1;             /* 1 if we can encrypt outgoing traffic */
		bool decryptin: 1;              /* 1 if we have to decrypt incoming traffic */
		bool mst: 1;                    /* 1 if this connection is part of a minimum spanning tree */
		bool control: 1;                /* 1 if this is a control connection */
		bool pcap: 1;                   /* 1 if this is a control connection requesting packet capture */
		bool log: 1;                    /* 1 if this is a control connection requesting log dump */
		bool log_color: 1;              /* 1 if this connection supports ANSI escape codes */
		bool invitation: 1;             /* 1 if this is an invitation */
		bool invitation_used: 1;        /* 1 if the invitation has been consumed */
		bool tarpit: 1;                 /* 1 if the connection should be added to the tarpit */
		bool front_pending: 1;          /* 1 if an inbound TCP connection has not been classified by the front yet */
		bool front_tls_only: 1;         /* 1 if it arrived on the HttpsPort listener: TLS or nothing */
		bool web_front: 1;              /* answers like a web server: nginx timeouts, no tarpit */
		bool udp_fallback: 1;           /* 1 if dialled via UdpMetaFallback onto a confirmed UDP flow */
		bool custom_weight: 1;          /* 1 if Weight was explicitly configured in tinc.conf or hosts/ */
		bool multipath_sub: 1;          /* 1 if secondary parallel connection in node_t->connections */
		bool no_tarpit: 1;              /* 1 if closed cleanly (e.g. glare tie-break), never tarpit */
		bool we_dialled: 1;             /* 1 if this connection was originally initiated by us */
		bool tier_rejected: 1;          /* 1 if closed cleanly by TierGate admission/redirect policy */
		bool tier_managed_by_peer: 1;   /* 1 if remote TierGate accepted fallback and manages failback */
		bool proxy_proto_pending: 1;    /* 1 if awaiting HAProxy PROXY protocol header before front dispatch */
		bool via_local_proxy: 1;        /* 1 if accepted TCP socket came from loopback (TCP_INFO is local hop) */
		bool has_proxy_dst: 1;          /* 1 if proxy_dst_address holds external destination from PROXY header */
	};
	uint32_t value;
} connection_status_t;

#include "ecdsa.h"
#include "edge.h"
#include "net.h"
#include "node.h"

#ifndef DISABLE_LEGACY
typedef struct legacy_crypto_t {
	cipher_t cipher;
	digest_t digest;
	uint64_t budget;
} legacy_crypto_t;

bool init_crypto_by_nid(legacy_crypto_t *c, nid_t cipher, nid_t digest) ATTR_WARN_UNUSED;
bool init_crypto_by_name(legacy_crypto_t *c, const char *cipher, const char *digest) ATTR_WARN_UNUSED;
bool decrease_budget(legacy_crypto_t *c, size_t bytes) ATTR_WARN_UNUSED;

typedef struct legacy_ctx_t {
	rsa_t *rsa;                    /* his public RSA key or my private RSA key */
	legacy_crypto_t in;            /* cipher/digest he will use to send data to us */
	legacy_crypto_t out;           /* cipher/digest we will use to send data to him */
} legacy_ctx_t;

legacy_ctx_t *new_legacy_ctx(rsa_t *rsa);
void free_legacy_ctx(legacy_ctx_t *ctx);
#endif

typedef struct connection_t {
	char *name;                     /* name he claims to have */
	char *hostname;                 /* the hostname of its real ip */

	union sockaddr_t address;       /* his real (internet) ip and active carrier port */
	union sockaddr_t base_address;  /* base Address ip:port before carrier-specific port override */
	union sockaddr_t proxy_dst_address; /* external dst ip:port from HAProxy PROXY protocol header */
	int protocol_major;             /* used protocol */
	int protocol_minor;             /* used protocol */

	int socket;                     /* socket used for this connection */
	uint16_t local_tcp_port;        /* local bound TCP port (host byte order) for self-loop guard */
	uint32_t options;               /* options for this connection */
	connection_status_t status;     /* status info */
	int estimated_weight;           /* estimation for the weight of the edge for this connection */
	struct timeval start;           /* time this connection was started, used for above estimation */
	struct outgoing_t *outgoing;    /* used to keep track of outgoing connections */

	struct node_t *node;            /* node associated with the other end */
	struct edge_t *edge;            /* edge associated with this connection */

#ifndef DISABLE_LEGACY
	legacy_ctx_t *legacy;
#endif

	ecdsa_t *ecdsa;                 /* his public ECDSA key */
	sptps_t sptps;

	int outmaclength;
	debug_t log_level;              /* used for REQ_LOG */

	uint8_t *hischallenge;          /* The challenge we sent to him */
	uint8_t *mychallenge;           /* The challenge we received */

	struct buffer_t inbuf;
	struct buffer_t outbuf;
	io_t io;                        /* input/output event on this metadata connection */
	uint32_t tcplen;                /* length of incoming TCPpacket */
	uint32_t sptpslen;              /* length of incoming SPTPS packet */
	int allow_request;              /* defined if there's only one request possible */

	time_t last_ping_time;          /* last time we saw some activity from the other end or pinged them */

	splay_tree_t *config_tree;      /* Pointer to configuration tree belonging to him */
	char *invitation_file;          /* invitation consumed by this connection, until finalised (protocol_auth.c) */

	const struct transport_t *transport; /* carrier this connection runs on (NULL = plain TCP / control) */
	void *transport_data;           /* carrier-private state (e.g. the single-flow session) */
	size_t transport_outbuf_len;    /* unsent meta stream bytes queued inside the carrier */
	int uplink_idx;                 /* multipath uplink index (-1 = OS default route) */

	/* YAML mode only: fingerprint of the peer's host record as it stood when
	   we last read it, so reload_configuration() can spot a real change
	   (see connection_snapshot_host_config()). */
	uint8_t host_digest[YAMLCONF_DIGEST_LEN];
	bool host_digest_valid;
	time_t activated_at;            /* timestamp when ACK activated this connection */
	bool post_activate_verified;    /* true once post-ACK traffic arrived (guards against DPI post-handshake freeze) */
	uint32_t tcp_min_rtt_us;        /* cached Linux TCP_INFO tcpi_min_rtt in us (0 = unknown) */
	uint32_t tcp_rtt_us;            /* cached Linux TCP_INFO tcpi_rtt in us */
	uint32_t tcp_cwnd;              /* cached Linux TCP_INFO tcpi_snd_cwnd */
	uint64_t tcp_pacing_bps;        /* cached Linux TCP_INFO tcpi_pacing_rate in bits/s */
	uint32_t tcp_segs_out;          /* cached Linux TCP_INFO tcpi_segs_out */
	uint32_t tcp_total_retrans;     /* cached Linux TCP_INFO tcpi_total_retrans */
	uint32_t tcp_prev_segs_out;     /* previous maintenance sample of tcpi_segs_out */
	uint32_t tcp_prev_retrans;      /* previous maintenance sample of tcpi_total_retrans */
	time_t tcp_diag_at;             /* last second TCP_INFO was sampled */
	bool tcp_degraded;              /* true when active severe window loss + collapsed cwnd indicates throttling */
	uint8_t tcp_bad_windows;        /* consecutive 5s maintenance windows with severe active loss + collapsed cwnd */
	uint32_t relay_slot;            /* per-node slot index for deterministic multi-hop ECMP striping */
	uint32_t target_pacing_rate;    /* computed per-socket TCP pacing target in bytes/sec (0 = unlimited) */
	uint32_t applied_pacing_rate;   /* last SO_MAX_PACING_RATE value applied via setsockopt (0 = unlimited) */
	time_t last_tx_sec;             /* timestamp when data was last selected/queued on this connection */
	time_t prev_tx_sec;             /* previous 1s TX byte window timestamp */
	uint32_t cur_tx_bytes;          /* payload bytes queued on this connection in last_tx_sec */
	uint32_t prev_tx_bytes;         /* payload bytes queued in last_tx_sec - 1 */
	uint32_t peak_tx_Bps;           /* peak healthy 1s TX rate in bytes/sec (for AutoPacing backoff) */
	time_t peak_tx_at;              /* timestamp when peak_tx_Bps was last updated */
	uint8_t health_score;           /* unified 0..100 link health score */
	bool is_canary;                 /* true while selected for +10% TcpAutoPacing probe */
} connection_t;

extern list_t connection_list;
extern connection_t *everyone;

extern void init_connections(void);
extern void exit_connections(void);
extern void free_connection(connection_t *c);
extern connection_t *new_connection(void) ATTR_MALLOC ATTR_DEALLOCATOR(free_connection);
extern void connection_add(connection_t *c);
extern void connection_del(connection_t *c);
extern bool connection_is_live(const connection_t *target);
extern bool dump_connections(struct connection_t *c);

/* Remember the current content of this peer's host record (YAML mode; a no-op
   in classic mode, where reload_configuration() keeps the upstream mtime
   check). Called whenever we read the record for the connection, and --
   through config_host_written_cb -- whenever the daemon itself appends a line
   to it (a learned Ed25519 key, a TlsFingerprint pin), so that our own write
   is not mistaken for an operator edit on the next reload. */
extern void connection_snapshot_host_config(connection_t *c);

#endif
