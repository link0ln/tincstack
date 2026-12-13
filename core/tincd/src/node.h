#ifndef TINC_NODE_H
#define TINC_NODE_H

/*
    node.h -- header for node.c
    Copyright (C) 2001-2013 Guus Sliepen <guus@tinc-vpn.org>,
                  2001-2005 Ivo Timmermans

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

#include "splay_tree.h"
#include "cipher.h"
#include "connection.h"
#include "digest.h"
#include "event.h"
#include "list.h"
#include "multipath.h"
#include "subnet.h"
#include "compression.h"

typedef union node_status_t {
	struct {
		bool unused_active: 1;          /* 1 if active (not used for nodes) */
		bool validkey: 1;               /* 1 if we currently have a valid key for him */
		bool waitingforkey: 1;          /* 1 if we already sent out a request */
		bool visited: 1;                /* 1 if this node has been visited by one of the graph algorithms */
		bool reachable: 1;              /* 1 if this node is reachable in the graph */
		bool indirect: 1;               /* 1 if this node is not directly reachable by us */
		bool sptps: 1;                  /* 1 if this node supports SPTPS */
		bool udp_confirmed: 1;          /* 1 if the address is one that we received UDP traffic on */
		bool send_locally: 1;           /* 1 if the next UDP packet should be sent on the local network */
		bool udppacket: 1;              /* 1 if the most recently received packet was UDP */
		bool validkey_in: 1;            /* 1 if we have sent a valid key to him */
		bool has_address: 1;            /* 1 if we know an external address for this node */
		bool ping_sent: 1;              /* 1 if we sent a UDP probe but haven't received the reply yet */
		bool sptps_route_stale: 1;      /* 1 if the route changed under a pending key exchange (graph.c) */
		bool udp_addr_confirmed: 1;     /* 1 if n->address was confirmed by a raw UDP packet (!via_carrier) */
		bool no_direct: 1;              /* 1 if direct connections and direct UDP to this node are forbidden */
	};
	uint32_t value;
} node_status_t;

typedef struct node_t {
	char *name;                             /* name of this node */
	char *hostname;                         /* the hostname of its real ip */
	node_id_t id;                           /* unique node ID (name hash) */
	uint32_t options;                       /* options turned on for this node */

	size_t sock;                            /* Socket to use for outgoing UDP packets */
	sockaddr_t address;                     /* his real (internet) ip to send UDP packets to */

	node_status_t status;
	time_t last_state_change;
	time_t last_req_key;

	ecdsa_t *ecdsa;                         /* His public ECDSA key */
	sptps_t sptps;

#ifndef DISABLE_LEGACY
	cipher_t *incipher;                     /* Cipher for UDP packets */
	digest_t *indigest;                     /* Digest for UDP packets */

	cipher_t *outcipher;                    /* Cipher for UDP packets */
	digest_t *outdigest;                    /* Digest for UDP packets */
#endif

	compression_level_t incompression;      /* Compression level, 0 = no compression */
	compression_level_t outcompression;     /* Compression level, 0 = no compression */

	int distance;
	int weighted_distance;
	struct node_t *nexthop;                 /* nearest node from us to him */
	struct edge_t *prevedge;                /* nearest node from him to us */
	struct node_t *via;                     /* next hop for UDP packets */

	splay_tree_t subnet_tree;               /* Pointer to a tree of subnets belonging to this node */

	splay_tree_t edge_tree;                 /* Edges with this node as one of the endpoints */

	struct connection_t *connection;        /* Primary connection associated with this node (if a direct connection exists) */
	list_t connections;                     /* All active parallel connections to this node (multipath.c) */
	node_path_t paths[MAX_NODE_PATHS];      /* Confirmed / candidate UDP paths to this node (multipath.c) */
	uint32_t mp_rr_cursor;                  /* Round-robin / burst cursor for multipath scheduling */
	uint32_t mp_burst_pkts;                 /* Current burst packet count in MULTIPATH_SPLIT mode */
	uint32_t next_relay_slot;               /* Monotonic per-node connection slot for multi-hop ECMP striping */
	uint8_t mp_slot_hwm;                    /* High-water slot width (1..MAX_MULTIPATH_CONNECTIONS) for stable flowhash */

	uint32_t sent_seqno;                    /* Sequence number last sent to this node */
	uint32_t received_seqno;                /* Sequence number last received from this node */
	uint32_t received;                      /* Total valid packets received from this node */
	uint32_t farfuture;                     /* Packets in a row that have arrived from the far future */
	uint8_t *late;                          /* Bitfield marking late packets */

	struct timeval udp_reply_sent;          /* Last time a (gratuitous) UDP probe reply was sent */
	struct timeval udp_ping_sent;           /* Last time a UDP probe was sent */
	int udp_ping_rtt;                       /* Round trip time of UDP ping (in microseconds; or -1 if !status.udp_confirmed) */
	int smoothed_rtt_ms;                    /* Smoothed UDP RTT in milliseconds for edge weight calibration */
	timeout_t udp_ping_timeout;             /* Ping timeout event */

	struct timeval mtu_ping_sent;           /* Last time a MTU probe was sent */

	struct timeval mtu_info_sent;           /* Last time a MTU_INFO message was sent */
	struct timeval udp_info_sent;           /* Last time a UDP_INFO message was sent */

	length_t maxrecentlen;                  /* Maximum size of recently received packets */

	length_t mtu;                           /* Maximum size of packets to send to this node */
	length_t minmtu;                        /* Probed minimum MTU */
	length_t maxmtu;                        /* Probed maximum MTU */
	int mtuprobes;                          /* Number of probes */

	uint64_t in_packets;
	uint64_t in_bytes;
	uint64_t out_packets;
	uint64_t out_bytes;

	struct address_cache_t *address_cache;

	uint32_t transports;                    /* carriers this node accepts (TRANSPORT_BIT mask); 0 = unknown, treated as plain */
	uint8_t pref_transports[8];             /* per-node PreferredTransports override from its host record */
	uint8_t pref_transports_count;          /* number of entries in pref_transports (0 = use global PreferredTransports) */
	char *tls_fingerprint;                  /* pinned SHA-256 of its TLS cert (hex), or NULL if unknown */
	time_t last_req_pubkey;                 /* Last time a bare REQ_PUBKEY was relayed towards this node (rate limit) */
	time_t last_req_transports;             /* Last time we asked this node for its carrier list (rate limit) */
	uint8_t dseal;                          /* direct-seal capability, DSEAL_* (obfs.h); 0 = not learned yet */
	time_t dseal_logged;                    /* rate limit for the "no direct UDP to it" log line */
	time_t carrier_beacon_sent;             /* last send_carrier_beacon() to it (net_packet.c) */
	time_t last_vpn_route_check;            /* last address_routes_via_vpn() check while udp_confirmed */
	time_t udp_loop_suppress_until;         /* suppress direct UDP to this peer after tunnel self-loop */
	time_t last_loop_warn;                  /* rate-limit timestamp for tunnel self-loop warnings */
	struct timeval punch_go;                /* coordinated hole punch: start of the current round (net_packet.c) */
	time_t punch_req_sent;                  /* last PUNCH_REQ asking for a round */
	time_t punch_backoff_until;             /* no probes to it before this, after a failed round */
	uint8_t punch_unanswered;               /* PUNCH_REQs sent without a GO since the last round */
	timeout_t punch_timer;                  /* fires the first burst of a round */
	int dseal_logged_verdict;               /* verdict that line was logged for */
	struct node_t *prev_nexthop;            /* nexthop as of the previous graph run; only meaningful inside graph() */
	bool in_config;                         /* true if a host record exists in tinc.yaml / hosts/ */
	bool has_config_address;                /* true if Address is explicitly configured in the host record */
	int udp_ping_unanswered;                /* consecutive unanswered UDP probes while udp_confirmed */
	time_t last_udp_rx;                     /* timestamp of last received UDP packet or probe reply */
	char *pending_pubkey;                   /* candidate Ed25519 pubkey (base64) awaiting mesh quorum */
	time_t pending_pubkey_time;             /* timestamp when quorum round started */
	char quorum_nonce[33];                  /* 32-char hex nonce binding current quorum round */
	uint32_t quorum_asked_peers;            /* number of reachable peers queried in current round */
	uint32_t quorum_votes_new;              /* peers confirming pending_pubkey */
	uint32_t quorum_votes_old;              /* peers reporting a different key */
	uint32_t quorum_direct_new;             /* direct graph neighbors of this node confirming pending_pubkey */
	uint32_t quorum_verified_old;           /* peers with active verified edge/SPTPS under old key */
	list_t quorum_voters;                   /* names of peers that already cast a verified vote in current round */
	struct node_t *quorum_voted_for;        /* target node this peer last cast a quorum vote for */
	time_t quorum_voted_at;                 /* round timestamp of that vote (deduplication) */
	bool remote_no_direct;                  /* true if peer signaled that direct connections with it are forbidden */
	time_t last_no_direct_sent;             /* rate limit for PUNCH_NO_DIRECT notifications to this peer */
	time_t last_lan_udp_rx;                 /* timestamp of last direct UDP packet received from a private LAN address */
	time_t last_lan_change;                 /* timestamp of last edge/local address change or retry (roaming LocalDiscovery) */
	time_t last_large_udp_rx;               /* timestamp of last direct UDP packet/probe >= MINMTU received */
	uint16_t punch_base_port;               /* reflexive UDP port reported by relay during hole punch */
	int16_t nat_port_delta;                 /* learned sequential port allocation stride across NAT mappings */
	uint8_t udp_probe_seq;                  /* per-node unconfirmed UDP address rotation counter */
	uint8_t sptps_cooldown;                 /* per-attempt randomized SPTPS retry timeout (24..36s) */
	uint32_t tcp_max_pacing_rate;           /* aggregate per-peer TCP pacing budget in bytes/sec (0 = use global/unlimited) */
	time_t mp_carrier_backoff_until[8];     /* per-transport_id_t secondary dial backoff until timestamp */
	uint8_t mp_carrier_failures[8];         /* consecutive secondary pre-activation failures per carrier */
	uint32_t auto_pacing_budget_Bps;        /* AIMD learned per-peer TCP pacing budget in bytes/sec (0 = inactive) */
	uint32_t auto_pacing_policer_Bps;       /* last detected per-flow policer ceiling in bytes/sec */
	time_t auto_pacing_last_backoff_at;     /* debounce timestamp for 0.85x AIMD reductions */
	time_t auto_pacing_next_probe_at;       /* next scheduled +10% canary probe timestamp */
	time_t auto_pacing_canary_started_at;   /* start time of active canary probe window */
	struct connection_t *auto_pacing_canary;/* secondary connection currently probing +10% */
	bool auto_pacing_canary_tested;         /* true if heavy TX hit the active canary leg */
	int8_t tcp_auto_pacing_override;        /* 0 = inherit global TcpAutoPacing, 1 = on, -1 = off */

	/* Authoritative TierGate & Smart Anti-Flap Failover state (tier_gate.c) */
	int peer_tier;                          /* Configured tier (0..100, default 1) */
	int tier_penalty;                       /* Accumulated flap/anomaly penalty (0..10000) */
	int tier_flap_count;                    /* Escalating flap counter (0..100) */
	time_t tier_connected_since;            /* Timestamp when current primary session became active */
	time_t tier_last_drop;                  /* Last time primary connection dropped */
	time_t tier_last_decay;                 /* Last time penalty decay was applied */
	time_t tier_last_probe_sent;            /* Last probation PING tier_probe sent timestamp */
	time_t tier_last_probation_log;         /* Rate-limited probation status log timestamp */
	struct timeval tier_probe_tx_tv;        /* Precise send time of inflight tier_probe PING */
	bool tier_probe_inflight;               /* True while awaiting PONG for tier_probe */
	int tier_baseline_rtt_ms;               /* EWMA baseline PING/PONG RTT in ms (-1 = unset) */
	int tier_last_rtt_ms;                   /* Last measured tier_probe RTT in ms (-1 = unset) */
	int tier_stable_sec;                    /* Consecutive clean connected seconds in current probation */
	bool tier_quarantined;                  /* True while higher-tier peer is held in anti-flap probation */
	time_t tier_redirect_grace_until;       /* Deadline for lower-tier peer make-before-break redirect */
	time_t tier_rejected_until;             /* Client-side cooldown until next fallback attempt after TERMREQ tier_gate */
	int tier_reject_streak;                 /* Consecutive TERMREQ tier_gate rejections for exponential backoff */
	bool was_exit_node;                     /* True if peer ever announced 0.0.0.0/0 or ::/0 */
} node_t;

extern struct node_t *myself;
extern splay_tree_t node_tree;

extern void exit_nodes(void);
extern void free_node(node_t *n);
extern node_t *new_node(const char *name) ATTR_MALLOC ATTR_DEALLOCATOR(free_node);
extern void node_add(node_t *n);
extern void node_del(node_t *n);
extern node_t *lookup_node(char *name);
extern node_t *lookup_node_id(const node_id_t *id);
extern node_t *lookup_node_udp(const sockaddr_t *sa);
extern bool dump_nodes(struct connection_t *c);
extern bool dump_traffic(struct connection_t *c);
extern void update_node_udp(node_t *n, const sockaddr_t *sa);
extern bool node_is_blocked(const char *name);
extern void setup_blocked_nodes(void);
extern bool node_is_no_direct(const char *name);
extern void setup_no_direct_nodes(void);
extern bool dnsrefresh_active(void);
extern size_t dnsrefresh_lookup_async(node_t *n, const char *host, const char *port, sockaddr_t *out, size_t max_out);

#endif
