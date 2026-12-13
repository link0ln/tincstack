/*
    net_setup.c -- Setup.
    Copyright (C) 1998-2005 Ivo Timmermans,
                  2000-2021 Guus Sliepen <guus@tinc-vpn.org>
                  2006      Scott Lamb <slamb@slamb.org>
                  2010      Brandon Black <blblack@gmail.com>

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

#include "system.h"

#include "address_cache.h"
#include "autoconnect.h"
#include "cipher.h"
#include "conf_net.h"
#include "conf.h"
#include "connection.h"
#include "compression.h"
#include "control.h"
#include "crypto.h"
#include "device.h"
#include "diag.h"
#include "digest.h"
#include "ecdsa.h"
#include "graph.h"
#include "logger.h"
#include "names.h"
#include "net.h"
#include "netutl.h"
#include "dnsrefresh.h"
#include "process.h"
#include "protocol.h"
#include "route.h"
#include "script.h"
#include "subnet.h"
#include "tier_gate.h"
#include "tls.h"
#include "utils.h"
#include "xalloc.h"

#define TINC_TRANSPORT_DAEMON
#include "transport.h"
#include "keys.h"
#include "sandbox.h"
#include "yamlconf.h"
#include "zeroconf.h"
#include "autoif.h"

#ifdef HAVE_MINIUPNPC
#include "upnp.h"
#endif

ports_t myport;
static io_t device_io;
devops_t devops;
bool device_standby = false;

char *proxyhost = NULL;
char *proxyport = NULL;
char *proxyuser = NULL;
char *proxypass = NULL;

proxytype_t proxytype;
bool autoconnect;
bool disablebuggypeers;

char *scriptinterpreter;
char *scriptextension;

bool node_read_ecdsa_public_key(node_t *n) {
	if(ecdsa_active(n->ecdsa)) {
		return true;
	}

	FILE *fp;
	char *pubname = NULL;
	char *p;

	splay_tree_t config;
	init_configuration(&config);

	/* Quiet: this is a lazy probe ("do we have a key for n yet?"), and for a
	   node we know only from the meta graph the answer is legitimately no
	   until ANS_PUBKEY arrives (defect C). It used to be verbose, i.e. one
	   LOG_ERR at DEBUG_ALWAYS per probe. */
	if(!read_host_config(&config, n->name, false)) {
		goto exit;
	}

	/* First, check for simple Ed25519PublicKey statement */

	if(get_config_string(lookup_config(&config, "Ed25519PublicKey"), &p)) {
		n->ecdsa = ecdsa_set_base64_public_key(p);
		free(p);
		goto exit;
	}

	/* Else, check for Ed25519PublicKeyFile statement and read it */

	if(!get_config_string(lookup_config(&config, "Ed25519PublicKeyFile"), &pubname)) {
		xasprintf(&pubname, "%s" SLASH "hosts" SLASH "%s", confbase, n->name);
	}

	fp = fopen(pubname, "r");

	if(!fp) {
		goto exit;
	}

	n->ecdsa = ecdsa_read_pem_public_key(fp);
	fclose(fp);

exit:
	splay_empty_tree(&config);
	free(pubname);
	return n->ecdsa;
}

static bool read_invitation_key(void) {
	FILE *fp;
	char fname[PATH_MAX];

	if(invitation_key) {
		ecdsa_free(invitation_key);
		invitation_key = NULL;
	}

	snprintf(fname, sizeof(fname), "%s" SLASH "invitations" SLASH "ed25519_key.priv", confbase);

	fp = fopen(fname, "r");

	if(fp) {
		invitation_key = ecdsa_read_pem_private_key(fp);
		fclose(fp);

		if(!invitation_key) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Reading Ed25519 private key file `%s' failed", fname);
		}
	}

	return invitation_key;
}

#ifndef DISABLE_LEGACY
static timeout_t keyexpire_timeout;

static void keyexpire_handler(void *data) {
	regenerate_key();
	timeout_set(data, &(struct timeval) {
		keylifetime, jitter()
	});
}
#endif

void regenerate_key(void) {
	logger(DEBUG_STATUS, LOG_INFO, "Expiring symmetric keys");
	send_key_changed();

	for splay_each(node_t, n, &node_tree) {
		n->status.validkey_in = false;
	}
}

static void load_one_node(const char *name) {
	if(!check_id(name) || node_is_blocked(name)) {
		return;
	}

	node_t *n = lookup_node((char *) name);

	splay_tree_t config;
	init_configuration(&config);
	read_config_options(&config, name);
	read_host_config(&config, name, true);

	bool is_new = !n;

	if(!n) {
		n = new_node((char *) name);
		node_add(n);
	}

	n->in_config = true;

	if(strictsubnets) {
		for(config_t *cfg = lookup_config(&config, "Subnet"); cfg; cfg = lookup_config_next(&config, cfg)) {
			subnet_t *s, *s2;

			if(!get_config_subnet(cfg, &s)) {
				continue;
			}

			s2 = lookup_subnet(n, s);

			if(s2) {
				s2->expires = -1;
				free(s);
			} else {
				subnet_add(n, s);
			}
		}
	}

	if(lookup_config(&config, "Address")) {
		n->status.has_address = true;
		n->has_config_address = true;
	} else {
		n->has_config_address = false;
	}

	if(!n->address_cache) {
		n->address_cache = open_address_cache(n);
	}

	if(n->address_cache && n->address_cache->data.used > 0) {
		n->status.has_address = true;
	}

	transport_node_read_config(n, &config);

	int node_pacing_Bps = 0;

	if(get_config_int(lookup_config(&config, "TcpMaxPacingRate"), &node_pacing_Bps) && node_pacing_Bps > 0) {
		n->tcp_max_pacing_rate = (uint32_t)node_pacing_Bps;
	} else {
		n->tcp_max_pacing_rate = 0;
	}

	bool node_auto_pacing = false;

	if(get_config_bool(lookup_config(&config, "TcpAutoPacing"), &node_auto_pacing)) {
		n->tcp_auto_pacing_override = node_auto_pacing ? 1 : -1;
	} else {
		n->tcp_auto_pacing_override = 0;
	}

	multipath_apply_node_tcp_pacing(n, NULL, 0);

	if(is_new && n != myself) {
		n->status.no_direct = node_is_no_direct(name);
	}

	int peer_tier = 1;

	if(get_config_int(lookup_config(&config, "PeerTier"), &peer_tier)) {
		n->peer_tier = CLAMP(peer_tier, 0, 100);
	} else {
		n->peer_tier = 1;
	}

	splay_empty_tree(&config);
}

void load_all_nodes(void) {
	setup_blocked_nodes();

	// YAML mode: there is no hosts/ directory; enumerate nodes from the YAML.
	if(yamlconf_global && netname) {
		const char **names = yamlconf_host_names(yamlconf_global, netname);

		if(names) {
			for(size_t i = 0; names[i]; i++) {
				load_one_node(names[i]);
			}

			free(names);
		}

		setup_no_direct_nodes();
		tier_gate_reload();
		return;
	}

	DIR *dir;
	struct dirent *ent;
	char dname[PATH_MAX];

	snprintf(dname, sizeof(dname), "%s" SLASH "hosts", confbase);
	dir = opendir(dname);

	if(!dir) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not open %s: %s", dname, strerror(errno));
		return;
	}

	while((ent = readdir(dir))) {
		load_one_node(ent->d_name);
	}

	closedir(dir);
	setup_no_direct_nodes();
	tier_gate_reload();
}

char *get_name(void) {
	char *name = NULL;
	char *returned_name;

	get_config_string(lookup_config(&config_tree, "Name"), &name);

	if(!name) {
		return NULL;
	}

	returned_name = replace_name(name);
	free(name);
	return returned_name;
}

static void read_interpreter(void) {
	char *interpreter = NULL;
	get_config_string(lookup_config(&config_tree, "ScriptsInterpreter"), &interpreter);

	if(!interpreter || (sandbox_can(START_PROCESSES, AFTER_SANDBOX) && sandbox_can(USE_NEW_PATHS, AFTER_SANDBOX))) {
		free(scriptinterpreter);
		scriptinterpreter = interpreter;
		return;
	}

	if(!string_eq(interpreter, scriptinterpreter)) {
		logger(DEBUG_ALWAYS, LOG_NOTICE, "Not changing ScriptsInterpreter because of sandbox.");
	}

	free(interpreter);
}

bool setup_myself_reloadable(void) {
	address_routes_via_vpn_flush();
	read_interpreter();
	setup_blocked_nodes();
	setup_no_direct_nodes();
	tier_gate_reload();

	free(scriptextension);

	if(!get_config_string(lookup_config(&config_tree, "ScriptsExtension"), &scriptextension)) {
		scriptextension = xstrdup("");
	}

	/* YAML mode: scripts.<name> from the (re-read) YAML are on disk before
	   anything can run them -- on start this precedes device_enable()'s
	   tinc-up decision, on reload it picks up edited, added and deleted
	   keys. A failed write is logged but does not stop the daemon: the
	   previous file, if any, is still in place. */
	if(zeroconf_sync_scripts() < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not sync scripts from `%s' into `%s': %s", yamlconf_path, confbase, strerror(errno));
	}

	char *proxy = NULL;

	get_config_string(lookup_config(&config_tree, "Proxy"), &proxy);

	if(proxy) {
		char *space = strchr(proxy, ' ');

		if(space) {
			*space++ = 0;
		}

		if(!strcasecmp(proxy, "none")) {
			proxytype = PROXY_NONE;
		} else if(!strcasecmp(proxy, "socks4")) {
			proxytype = PROXY_SOCKS4;
		} else if(!strcasecmp(proxy, "socks4a")) {
			proxytype = PROXY_SOCKS4A;
		} else if(!strcasecmp(proxy, "socks5")) {
			proxytype = PROXY_SOCKS5;
		} else if(!strcasecmp(proxy, "http")) {
			proxytype = PROXY_HTTP;
		} else if(!strcasecmp(proxy, "exec")) {
			if(sandbox_can(START_PROCESSES, AFTER_SANDBOX)) {
				proxytype = PROXY_EXEC;
			} else {
				logger(DEBUG_ALWAYS, LOG_ERR, "Cannot use exec proxies with current sandbox level.");
				return false;
			}
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Unknown proxy type %s!", proxy);
			free_string(proxy);
			return false;
		}

		free(proxyhost);
		proxyhost = NULL;

		free(proxyport);
		proxyport = NULL;

		free_string(proxyuser);
		proxyuser = NULL;

		free_string(proxypass);
		proxypass = NULL;

		switch(proxytype) {
		case PROXY_NONE:
		default:
			break;

		case PROXY_EXEC:
			if(!space || !*space) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Argument expected for proxy type exec!");
				free_string(proxy);
				return false;
			}

			if(!sandbox_can(USE_NEW_PATHS, AFTER_SANDBOX)) {
				logger(DEBUG_ALWAYS, LOG_NOTICE, "Changed exec proxy may fail to work because of sandbox.");
			}

			proxyhost = xstrdup(space);
			break;

		case PROXY_SOCKS4:
		case PROXY_SOCKS4A:
		case PROXY_SOCKS5:
		case PROXY_HTTP:
			proxyhost = space;

			if(space) {
				space = strchr(space, ' ');

				if(space) {
					*space++ = 0, proxyport = space;
				}
			}

			if(!proxyhost || !*proxyhost || !proxyport || !*proxyport) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Host and port argument expected for proxy!");
				proxyport = NULL;
				proxyhost = NULL;
				free_string(proxy);
				return false;
			}

			if(space) {
				space = strchr(space, ' ');

				if(space) {
					*space++ = 0, proxyuser = space;
				}
			}

			if(space) {
				space = strchr(space, ' ');

				if(space) {
					*space++ = 0, proxypass = space;
				}
			}

			proxyhost = xstrdup(proxyhost);
			proxyport = xstrdup(proxyport);

			if(proxyuser && *proxyuser) {
				proxyuser = xstrdup(proxyuser);
			}

			if(proxypass && *proxypass) {
				proxypass = xstrdup(proxypass);
			}

			break;
		}

		free_string(proxy);
	}

	bool choice;

	myself->options &= ~(OPTION_INDIRECT | OPTION_DECLARED_INDIRECT | OPTION_TCPONLY | OPTION_PMTU_DISCOVERY | OPTION_CLAMP_MSS);

	if(get_config_bool(lookup_config(&config_tree, "IndirectData"), &choice) && choice) {
		myself->options |= OPTION_INDIRECT | OPTION_DECLARED_INDIRECT;
	}

	if(get_config_bool(lookup_config(&config_tree, "TCPOnly"), &choice) && choice) {
		myself->options |= OPTION_TCPONLY;
	}

	if(myself->options & OPTION_TCPONLY) {
		myself->options |= OPTION_INDIRECT;
	}

	get_config_bool(lookup_config(&config_tree, "UDPDiscovery"), &udp_discovery);
	get_config_int(lookup_config(&config_tree, "UDPDiscoveryKeepaliveInterval"), &udp_discovery_keepalive_interval);
	get_config_int(lookup_config(&config_tree, "UDPDiscoveryInterval"), &udp_discovery_interval);
	get_config_int(lookup_config(&config_tree, "UDPDiscoveryTimeout"), &udp_discovery_timeout);
	get_config_int(lookup_config(&config_tree, "UDPDiscoveryBurst"), &udp_discovery_burst);

	free(address_pool);
	address_pool = NULL;

	if(get_config_string(lookup_config(&config_tree, "AddressPool"), &address_pool)) {
		char first[64];

		if(!zeroconf_pool_first_host(address_pool, first, sizeof(first))) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid AddressPool `%s' (expected IPv4 a.b.c.d/8..30)", address_pool);
			free(address_pool);
			address_pool = NULL;
			return false;
		}

		logger(DEBUG_ALWAYS, LOG_INFO, "AddressPool %s (first host %s)", address_pool, first);
	}

	if(udp_discovery_burst < 1) {
		udp_discovery_burst = 1;
	}

	if(!transport_read_config()) {
		return false;
	}

	get_config_bool(lookup_config(&config_tree, "UDPRebindOnWake"), &udp_rebind_on_wake);
	logger(DEBUG_ALWAYS, LOG_INFO, "UDPDiscoveryBurst %d, UDPRebindOnWake %s", udp_discovery_burst, udp_rebind_on_wake ? "yes" : "no");

	get_config_int(lookup_config(&config_tree, "MTUInfoInterval"), &mtu_info_interval);
	get_config_int(lookup_config(&config_tree, "UDPInfoInterval"), &udp_info_interval);

	get_config_bool(lookup_config(&config_tree, "DirectOnly"), &directonly);
	get_config_bool(lookup_config(&config_tree, "LocalDiscovery"), &localdiscovery);

	char *exit_val = NULL;
	char *new_exit = NULL;

	if(get_config_string(lookup_config(&config_tree, "ExitNode"), &exit_val) && exit_val) {
		if(*exit_val && strcasecmp(exit_val, "auto") != 0 && strcasecmp(exit_val, "default") != 0) {
			new_exit = xstrdup(exit_val);
		}

		free(exit_val);
	}

	if((preferred_exit_node == NULL) != (new_exit == NULL) ||
	                (preferred_exit_node && new_exit && strcmp(preferred_exit_node, new_exit) != 0)) {
		free(preferred_exit_node);
		preferred_exit_node = new_exit;
		subnet_cache_flush_tables();
		logger(DEBUG_ALWAYS, LOG_INFO, "ExitNode priority set to %s",
		       preferred_exit_node ? preferred_exit_node : "auto");
	} else {
		free(new_exit);
	}

	bool prev_low_power = low_power_mode;
	low_power_mode = false;
	get_config_bool(lookup_config(&config_tree, "LowPowerMode"), &low_power_mode);

	if(prev_low_power != low_power_mode && myself && myself->edge_tree.count > 0) {
		bool changed_edges = false;

		for splay_each(edge_t, e, &myself->edge_tree) {
			if(e->connection && !e->connection->status.custom_weight) {
				int new_w = e->weight;

				if(low_power_mode && new_w < 1000) {
					new_w += 1000;
				} else if(!low_power_mode && !myself->status.no_direct && new_w >= 1000) {
					new_w = MAX(new_w - 1000, 1);
				}

				if(new_w != e->weight) {
					splay_node_t *snode = splay_unlink(&edge_weight_tree, e);
					e->weight = new_w;
					splay_insert_node(&edge_weight_tree, snode);

					if(!tunnelserver) {
						send_add_edge(everyone, e);
					}

					changed_edges = true;
				}
			}
		}

		if(changed_edges) {
			graph();
		}
	}

	char *rmode = NULL;

	if(get_config_string(lookup_config(&config_tree, "Mode"), &rmode)) {
		if(!strcasecmp(rmode, "router")) {
			routing_mode = RMODE_ROUTER;
		} else if(!strcasecmp(rmode, "switch")) {
			routing_mode = RMODE_SWITCH;
		} else if(!strcasecmp(rmode, "hub")) {
			routing_mode = RMODE_HUB;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid routing mode!");
			free(rmode);
			return false;
		}

		free(rmode);
	}

	char *fmode = NULL;

	if(get_config_string(lookup_config(&config_tree, "Forwarding"), &fmode)) {
		if(!strcasecmp(fmode, "off")) {
			forwarding_mode = FMODE_OFF;
		} else if(!strcasecmp(fmode, "internal")) {
			forwarding_mode = FMODE_INTERNAL;
		} else if(!strcasecmp(fmode, "kernel")) {
			forwarding_mode = FMODE_KERNEL;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid forwarding mode!");
			free(fmode);
			return false;
		}

		free(fmode);
	}

	choice = !(myself->options & OPTION_TCPONLY);
	get_config_bool(lookup_config(&config_tree, "PMTUDiscovery"), &choice);

	if(choice) {
		myself->options |= OPTION_PMTU_DISCOVERY;
	}

	choice = true;
	get_config_bool(lookup_config(&config_tree, "ClampMSS"), &choice);

	if(choice) {
		myself->options |= OPTION_CLAMP_MSS;
	}

	get_config_bool(lookup_config(&config_tree, "PriorityInheritance"), &priorityinheritance);
	get_config_bool(lookup_config(&config_tree, "DecrementTTL"), &decrement_ttl);

	char *bmode = NULL;

	if(get_config_string(lookup_config(&config_tree, "Broadcast"), &bmode)) {
		if(!strcasecmp(bmode, "no")) {
			broadcast_mode = BMODE_NONE;
		} else if(!strcasecmp(bmode, "yes") || !strcasecmp(bmode, "mst")) {
			broadcast_mode = BMODE_MST;
		} else if(!strcasecmp(bmode, "direct")) {
			broadcast_mode = BMODE_DIRECT;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid broadcast mode!");
			free(bmode);
			return false;
		}

		free(bmode);
	}

	/* Delete all broadcast subnets before re-adding them */

	for splay_each(subnet_t, s, &subnet_tree) {
		if(!s->owner) {
			splay_delete_node(&subnet_tree, node);
		}
	}

	const char *const DEFAULT_BROADCAST_SUBNETS[] = { "ff:ff:ff:ff:ff:ff", "255.255.255.255", "224.0.0.0/4", "ff00::/8" };

	for(size_t i = 0; i < sizeof(DEFAULT_BROADCAST_SUBNETS) / sizeof(*DEFAULT_BROADCAST_SUBNETS); i++) {
		subnet_t *s = new_subnet();

		if(!str2net(s, DEFAULT_BROADCAST_SUBNETS[i])) {
			abort();
		}

		subnet_add(NULL, s);
	}

	for(config_t *cfg = lookup_config(&config_tree, "BroadcastSubnet"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		subnet_t *s;

		if(!get_config_subnet(cfg, &s)) {
			continue;
		}

		subnet_add(NULL, s);
	}

#if !defined(IP_TOS)

	if(priorityinheritance) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "%s not supported on this platform for IPv4 connections", "PriorityInheritance");
	}

#endif

#if !defined(IPV6_TCLASS)

	if(priorityinheritance) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "%s not supported on this platform for IPv6 connections", "PriorityInheritance");
	}

#endif

	if(!get_config_int(lookup_config(&config_tree, "MACExpire"), &macexpire)) {
		macexpire = 600;
	}

	if(get_config_int(lookup_config(&config_tree, "MaxTimeout"), &maxtimeout)) {
		if(maxtimeout <= 0) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Bogus maximum timeout!");
			return false;
		}
	} else {
		maxtimeout = 900;
	}

	char *afname = NULL;

	if(get_config_string(lookup_config(&config_tree, "AddressFamily"), &afname)) {
		if(!strcasecmp(afname, "IPv4")) {
			addressfamily = AF_INET;
		} else if(!strcasecmp(afname, "IPv6")) {
			addressfamily = AF_INET6;
		} else if(!strcasecmp(afname, "any")) {
			addressfamily = AF_UNSPEC;
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "Invalid address family!");
			free(afname);
			return false;
		}

		free(afname);
	}

	get_config_bool(lookup_config(&config_tree, "Hostnames"), &hostnames);

	/* DNS names in Address statements: poll interval for the watcher. */
	if(!get_config_int(lookup_config(&config_tree, "DnsRefreshInterval"), &dnsrefresh_interval)) {
		dnsrefresh_interval = 600;
	} else if(dnsrefresh_interval < 0) {
		logger(DEBUG_ALWAYS, LOG_WARNING,
		       "DnsRefreshInterval %d is negative, using 0 (disabled) instead: values >= 0 are seconds, 0 turns the watcher off",
		       dnsrefresh_interval);
		dnsrefresh_interval = 0;
	}

	if(!get_config_int(lookup_config(&config_tree, "KeyExpire"), &keylifetime)) {
		keylifetime = 3600;
	}

	if(!get_config_bool(lookup_config(&config_tree, "AutoConnect"), &autoconnect)) {
		autoconnect = true;
	}

	get_config_bool(lookup_config(&config_tree, "DisableBuggyPeers"), &disablebuggypeers);

	if(!get_config_int(lookup_config(&config_tree, "InvitationExpire"), &invitation_lifetime)) {
		invitation_lifetime = 604800;        // 1 week
	}

	read_invitation_key();

	return true;
}

// Get the port that `from_fd` is listening on, and assign it to
// `sa` if `sa` has a dynamically allocated (zero) port.
static bool assign_static_port(sockaddr_t *sa, int from_fd) {
	// We cannot get a port from a bad FD. Bail out.
	if(from_fd <= 0) {
		return false;
	}

	int port = get_bound_port(from_fd);

	if(!port) {
		return false;
	}

	// If the port is non-zero, don't reassign it as it's already static.
	switch(sa->sa.sa_family) {
	case AF_INET:
		if(!sa->in.sin_port) {
			sa->in.sin_port = htons(port);
		}

		return true;

	case AF_INET6:
		if(!sa->in6.sin6_port) {
			sa->in6.sin6_port = htons(port);
		}

		return true;

	default:
		logger(DEBUG_ALWAYS, LOG_ERR, "Unknown address family 0x%x", sa->sa.sa_family);
		return false;
	}
}

typedef int (*bind_fn_t)(const sockaddr_t *);

static int bind_reusing_port(const sockaddr_t *sa, int from_fd, bind_fn_t setup) {
	sockaddr_t reuse_sa;
	memcpy(&reuse_sa, sa, SALEN(sa->sa));

	int fd = -1;

	// Check if the address we've been passed here is using port 0.
	// If it is, try to get an actual port from an already bound socket, and reuse it here.
	if(assign_static_port(&reuse_sa, from_fd)) {
		fd = setup(&reuse_sa);
	}

	// If we're binding to a hardcoded non-zero port, or no socket is listening yet,
	// or binding failed, try the original address.
	if(fd < 0) {
		fd = setup(sa);
	}

	return fd;
}

/*
  Add listening sockets.
*/
static bool add_listen_address(char *address, bool bindto) {
	char *port = myport.tcp;

	if(address) {
		char *space = strchr(address, ' ');

		if(space) {
			*space++ = 0;
			port = space;
		}

		if(!strcmp(address, "*")) {
			*address = 0;
		}
	}

	struct addrinfo *ai, hint = {0};

	hint.ai_family = addressfamily;

	hint.ai_socktype = SOCK_STREAM;

	hint.ai_protocol = IPPROTO_TCP;

	hint.ai_flags = AI_PASSIVE;

#if HAVE_DECL_RES_INIT
	res_init();

#endif
	int err = getaddrinfo(address && *address ? address : NULL, port, &hint, &ai);

	free(address);

	if(err || !ai) {
		logger(DEBUG_ALWAYS, LOG_ERR, "System call `%s' failed: %s", "getaddrinfo", err == EAI_SYSTEM ? strerror(err) : gai_strerror(err));
		return false;
	}

	for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
		// Ignore duplicate addresses
		bool found = false;

		for(int i = 0; i < listen_sockets; i++)
			if(!memcmp(&listen_socket[i].sa, aip->ai_addr, aip->ai_addrlen)) {
				found = true;
				break;
			}

		if(found) {
			continue;
		}

		if(listen_sockets >= MAXSOCKETS) {
			listen_sockets = MAXSOCKETS;
			logger(DEBUG_ALWAYS, LOG_ERR, "Too many listening sockets");
			freeaddrinfo(ai);
			return false;
		}

		const sockaddr_t *sa = (sockaddr_t *) aip->ai_addr;
		int from_fd = listen_socket[0].tcp.fd;

		// If we're binding to a dynamically allocated (zero) port, try to get the actual
		// port of the first TCP socket, and use it for this one. If that succeeds, our
		// tincd instance will use the same port for all addresses it listens on.
		int tcp_fd = bind_reusing_port(sa, from_fd, setup_listen_socket);

		if(tcp_fd < 0) {
			continue;
		}

		// If we just successfully bound the first socket, use it for the UDP procedure below.
		// Otherwise, keep using the socket we've obtained from listen_socket[0].
		if(!from_fd) {
			from_fd = tcp_fd;
		}

		int udp_fd = bind_reusing_port(sa, from_fd, setup_vpn_in_socket);

		if(udp_fd < 0) {
			closesocket(tcp_fd);
			continue;
		}

		listen_socket_t *sock = &listen_socket[listen_sockets];
		io_add(&sock->tcp, handle_new_meta_connection, sock, tcp_fd, IO_READ);
		io_add(&sock->udp, handle_incoming_vpn_data, sock, udp_fd, IO_READ);

		if(debug_level >= DEBUG_CONNECTIONS) {
			int tcp_port = get_bound_port(tcp_fd);
			char *hostname = NULL;
			sockaddr2str(sa, &hostname, NULL);
			logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Listening on %s port %d", hostname, tcp_port);
			free(hostname);
		}

		sock->bindto = bindto;
		sock->local_udp_port = socket_local_port(udp_fd);
		memcpy(&sock->sa, aip->ai_addr, aip->ai_addrlen);
		listen_sockets++;
	}

	freeaddrinfo(ai);
	return true;
}

void device_enable(void) {
	if(devops.enable) {
		devops.enable();
	}

	/* Run tinc-up script to further initialize the tap interface; in YAML
	   mode with no script, the built-in addressing (autoif.c) stands in. */

	environment_t env;
	environment_init(&env);

	if(yamlconf_path && !script_exists("tinc-up")) {
		autoif_up();
	} else {
		execute_script("tinc-up", &env);
		autoif_ensure_routes();
	}

	address_routes_via_vpn_flush();
	environment_exit(&env);
}

void device_disable(void) {
	environment_t env;
	environment_init(&env);
	execute_script("tinc-down", &env);
	environment_exit(&env);

	if(devops.disable) {
		devops.disable();
	}
}

/*
  Configure node_t myself and set up the local sockets (listen only)
*/
static bool setup_myself(void) {
	char *name, *type;
	char *address = NULL;
	bool port_specified = false;

	name = get_name();

	if(!name) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Name for tinc daemon required!");
		return false;
	}

	myname = xstrdup(name);
	myself = new_node(name);
	myself->connection = new_connection();
	myself->connection->name = name;

	/* Port precedence: the server config (tinc.conf / options.Port, where
	   zeroconf, join and `tinc set Port` put it) wins over a Port line in our
	   own host record. Before this the two were merged into one tree and the
	   lower line number won, i.e. arbitrarily (PLAN Known Issues, stream H). */
	if(get_config_string(lookup_config(&config_tree, "Port"), &myport.tcp)) {
		port_specified = true;
	}

	read_host_config(&config_tree, name, true);

	if(!port_specified) {
		if(!get_config_string(lookup_config(&config_tree, "Port"), &myport.tcp)) {
			myport.tcp = xstrdup("655");
		} else {
			port_specified = true;
		}
	}

	myport.udp = xstrdup(myport.tcp);

	myself->connection->options = 0;
	myself->connection->protocol_major = PROT_MAJOR;
	myself->connection->protocol_minor = PROT_MINOR;

	myself->options |= PROT_MINOR << 24;

#ifdef DISABLE_LEGACY
	myself->connection->ecdsa = read_ecdsa_private_key(&config_tree, NULL);
	experimental = myself->connection->ecdsa != NULL;

	if(!experimental) {
		logger(DEBUG_ALWAYS, LOG_ERR, "No private key available, cannot start tinc!");
		return false;
	}

#else

	if(!get_config_bool(lookup_config(&config_tree, "ExperimentalProtocol"), &experimental)) {
		myself->connection->ecdsa = read_ecdsa_private_key(&config_tree, NULL);
		experimental = myself->connection->ecdsa != NULL;

		if(!experimental) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Support for SPTPS disabled.");
		}
	} else {
		if(experimental) {
			myself->connection->ecdsa = read_ecdsa_private_key(&config_tree, NULL);

			if(!myself->connection->ecdsa) {
				return false;
			}
		}
	}

	rsa_t *rsa = read_rsa_private_key(&config_tree, NULL);

	if(rsa) {
		myself->connection->legacy = new_legacy_ctx(rsa);
	} else {
		if(experimental) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Support for legacy protocol disabled.");
		} else {
			logger(DEBUG_ALWAYS, LOG_ERR, "No private keys available, cannot start tinc!");
			return false;
		}
	}

#endif

	/* Ensure myport is numeric */
	if(!is_decimal(myport.tcp)) {
		uint16_t port = service_to_port(myport.tcp);

		if(!port) {
			return false;
		}

		free(myport.tcp);
		myport.tcp = int_to_str(port);

		free(myport.udp);
		myport.udp = xstrdup(myport.tcp);
	}

	/* Read in all the subnets specified in the host configuration file */

	for(config_t *cfg = lookup_config(&config_tree, "Subnet"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		subnet_t *subnet;

		if(!get_config_subnet(cfg, &subnet)) {
			return false;
		}

		subnet_add(myself, subnet);
	}

	/* Check some options */

	if(!setup_myself_reloadable()) {
		return false;
	}

	get_config_bool(lookup_config(&config_tree, "StrictSubnets"), &strictsubnets);
	get_config_bool(lookup_config(&config_tree, "TunnelServer"), &tunnelserver);
	strictsubnets |= tunnelserver;

	if(get_config_int(lookup_config(&config_tree, "MaxConnectionBurst"), &max_connection_burst)) {
		if(max_connection_burst <= 0) {
			logger(DEBUG_ALWAYS, LOG_ERR, "MaxConnectionBurst cannot be negative!");
			return false;
		}
	}

	if(get_config_int(lookup_config(&config_tree, "UDPRcvBuf"), &udp_rcvbuf)) {
		if(udp_rcvbuf < 0) {
			logger(DEBUG_ALWAYS, LOG_ERR, "UDPRcvBuf cannot be negative!");
			return false;
		}

		udp_rcvbuf_warnings = true;
	}

	if(get_config_int(lookup_config(&config_tree, "UDPSndBuf"), &udp_sndbuf)) {
		if(udp_sndbuf < 0) {
			logger(DEBUG_ALWAYS, LOG_ERR, "UDPSndBuf cannot be negative!");
			return false;
		}

		udp_sndbuf_warnings = true;
	}

	get_config_int(lookup_config(&config_tree, "FWMark"), &fwmark);
#ifndef SO_MARK

	if(fwmark) {
		logger(DEBUG_ALWAYS, LOG_ERR, "FWMark not supported on this platform!");
		return false;
	}

#endif

	int replaywin_int;

	if(get_config_int(lookup_config(&config_tree, "ReplayWindow"), &replaywin_int)) {
		if(replaywin_int < 0) {
			logger(DEBUG_ALWAYS, LOG_ERR, "ReplayWindow cannot be negative!");
			return false;
		}

		replaywin = (unsigned)replaywin_int;
		sptps_replaywin = replaywin;
	}

#ifndef DISABLE_LEGACY
	/* Generate packet encryption key */

	char *cipher;

	if(!get_config_string(lookup_config(&config_tree, "Cipher"), &cipher)) {
		cipher = xstrdup("aes-256-cbc");
	}

	if(!strcasecmp(cipher, "none")) {
		myself->incipher = NULL;
	} else {
		myself->incipher = cipher_alloc();

		if(!cipher_open_by_name(myself->incipher, cipher)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Unrecognized cipher type!");
			cipher_free(myself->incipher);
			myself->incipher = NULL;
			free(cipher);
			return false;
		}
	}

	free(cipher);

	timeout_add(&keyexpire_timeout, keyexpire_handler, &keyexpire_timeout, &(struct timeval) {
		keylifetime, jitter()
	});

	/* Check if we want to use message authentication codes... */

	int maclength = 4;
	get_config_int(lookup_config(&config_tree, "MACLength"), &maclength);

	if(maclength < 0) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Bogus MAC length!");
		return false;
	}

	char *digest;

	if(!get_config_string(lookup_config(&config_tree, "Digest"), &digest)) {
		digest = xstrdup("sha256");
	}

	if(!strcasecmp(digest, "none")) {
		myself->indigest = NULL;
	} else {
		myself->indigest = digest_alloc();

		if(!digest_open_by_name(myself->indigest, digest, maclength)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "Unrecognized digest type!");
			digest_free(myself->indigest);
			myself->indigest = NULL;
			free(digest);
			return false;
		}
	}

	free(digest);
#endif

	/* Compression */
	int incompression = 0;

	if(get_config_int(lookup_config(&config_tree, "Compression"), &incompression)) {
		myself->incompression = incompression;

		switch(myself->incompression) {
		case COMPRESS_LZ4:
#ifdef HAVE_LZ4
			break;
#else
			logger(DEBUG_ALWAYS, LOG_ERR, "Bogus compression level!");
			logger(DEBUG_ALWAYS, LOG_ERR, "LZ4 compression is unavailable on this node.");
			return false;
#endif

		case COMPRESS_LZO_HI:
		case COMPRESS_LZO_LO:
#ifdef HAVE_LZO
			break;
#else
			logger(DEBUG_ALWAYS, LOG_ERR, "Bogus compression level!");
			logger(DEBUG_ALWAYS, LOG_ERR, "LZO compression is unavailable on this node.");
			return false;
#endif

		case COMPRESS_ZLIB_9:
		case COMPRESS_ZLIB_8:
		case COMPRESS_ZLIB_7:
		case COMPRESS_ZLIB_6:
		case COMPRESS_ZLIB_5:
		case COMPRESS_ZLIB_4:
		case COMPRESS_ZLIB_3:
		case COMPRESS_ZLIB_2:
		case COMPRESS_ZLIB_1:
#ifdef HAVE_ZLIB
			break;
#else
			logger(DEBUG_ALWAYS, LOG_ERR, "Bogus compression level!");
			logger(DEBUG_ALWAYS, LOG_ERR, "ZLIB compression is unavailable on this node.");
			return false;
#endif

		case COMPRESS_NONE:
			break;

		default:
			logger(DEBUG_ALWAYS, LOG_ERR, "Bogus compression level!");
			logger(DEBUG_ALWAYS, LOG_ERR, "Compression level %i is unrecognized by this node.", myself->incompression);
			return false;
		}
	} else {
		myself->incompression = COMPRESS_NONE;
	}

	/* Done */

	myself->nexthop = myself;
	myself->via = myself;
	myself->status.reachable = true;
	myself->last_state_change = now.tv_sec;
	myself->status.sptps = experimental;
	node_add(myself);

	graph();

	load_all_nodes();

	/* DNS names in Address statements: the watcher needs the node tree, so
	   it starts here, after load_all_nodes(). */
	dnsrefresh_init();

	/* Open device */

	devops = os_devops;

	if(get_config_string(lookup_config(&config_tree, "DeviceType"), &type)) {
		if(!strcasecmp(type, DEVICE_DUMMY)) {
			devops = dummy_devops;
		} else if(!strcasecmp(type, "raw_socket")) {
			devops = raw_socket_devops;
		} else if(!strcasecmp(type, "multicast")) {
			devops = multicast_devops;
		}

#ifdef HAVE_SYS_UN_H
		else if(!strcasecmp(type, "fd")) {
			devops = fd_devops;
		}

#endif
#ifdef ENABLE_UML
		else if(!strcasecmp(type, "uml")) {
			devops = uml_devops;
		}

#endif
#ifdef ENABLE_VDE
		else if(!strcasecmp(type, "vde")) {
			devops = vde_devops;
		}

#endif
		free(type);
	}

	get_config_bool(lookup_config(&config_tree, "DeviceStandby"), &device_standby);

	if(!devops.setup()) {
		return false;
	}

	if(device_fd >= 0) {
		io_add(&device_io, handle_device_data, NULL, device_fd, IO_READ);
	}

	/* Open sockets */

	const char *listen_fds = getenv("LISTEN_FDS");

	if(!do_detach && listen_fds) {
		sockaddr_t sa;
		socklen_t salen;

		listen_sockets = atoi(listen_fds);
#ifdef HAVE_UNSETENV
		unsetenv("LISTEN_FDS");
#endif

		if(listen_sockets > MAXSOCKETS) {
			listen_sockets = MAXSOCKETS;
			logger(DEBUG_ALWAYS, LOG_ERR, "Too many listening sockets");
			return false;
		}

		for(int i = 0; i < listen_sockets; i++) {
			const int tcp_fd = i + 3;
			salen = sizeof(sa);

			if(getsockname(tcp_fd, &sa.sa, &salen) < 0) {
				logger(DEBUG_ALWAYS, LOG_ERR, "Could not get address of listen fd %d: %s", tcp_fd, sockstrerror(sockerrno));
				return false;
			}

#ifdef FD_CLOEXEC
			fcntl(tcp_fd, F_SETFD, FD_CLOEXEC);
#endif

			int udp_fd = setup_vpn_in_socket(&sa);

			if(udp_fd < 0) {
				return false;
			}

			io_add(&listen_socket[i].tcp, (io_cb_t)handle_new_meta_connection, &listen_socket[i], tcp_fd, IO_READ);
			io_add(&listen_socket[i].udp, (io_cb_t)handle_incoming_vpn_data, &listen_socket[i], udp_fd, IO_READ);

			if(debug_level >= DEBUG_CONNECTIONS) {
				char *hostname = sockaddr2hostname(&sa);
				logger(DEBUG_CONNECTIONS, LOG_NOTICE, "Listening on %s", hostname);
				free(hostname);
			}

			listen_socket[i].local_udp_port = socket_local_port(udp_fd);
			memcpy(&listen_socket[i].sa, &sa, salen);
		}
	} else {
		listen_sockets = 0;
		int cfgs = 0;

		for(config_t *cfg = lookup_config(&config_tree, "BindToAddress"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
			cfgs++;
			get_config_string(cfg, &address);

			if(!add_listen_address(address, true)) {
				return false;
			}
		}

		for(config_t *cfg = lookup_config(&config_tree, "ListenAddress"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
			cfgs++;
			get_config_string(cfg, &address);

			if(!add_listen_address(address, false)) {
				return false;
			}
		}

		if(!cfgs)
			if(!add_listen_address(address, NULL)) {
				return false;
			}
	}

	if(!listen_sockets) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Unable to create any listening socket!");
		return false;
	}

	/* If no Port option was specified, set myport to the port used by the first listening socket. */

	if(!port_specified || atoi(myport.tcp) == 0) {
		listen_socket_t *sock = &listen_socket[0];

		uint16_t tcp = get_bound_port(sock->tcp.fd);
		free(myport.tcp);
		myport.tcp = int_to_str(tcp);

		uint16_t udp = get_bound_port(sock->udp.fd);
		free(myport.udp);
		myport.udp = int_to_str(udp);
	}

	xasprintf(&myself->hostname, "MYSELF port %s", myport.tcp);
	myself->connection->hostname = xstrdup(myself->hostname);

	char *upnp = NULL;
	get_config_string(lookup_config(&config_tree, "UPnP"), &upnp);
	bool upnp_tcp = false;
	bool upnp_udp = false;

	if(upnp) {
		if(!strcasecmp(upnp, "yes")) {
			upnp_tcp = upnp_udp = true;
		} else if(!strcasecmp(upnp, "udponly")) {
			upnp_udp = true;
		}

		free(upnp);
	}

	if(upnp_tcp || upnp_udp) {
#ifdef HAVE_MINIUPNPC
		upnp_init(upnp_tcp, upnp_udp);
#else
		logger(DEBUG_ALWAYS, LOG_WARNING, "UPnP was requested, but tinc isn't built with miniupnpc support!");
#endif
	}

	/* Done. */

	if(!transport_init()) {
		return false;
	}

	multipath_read_config();
	multipath_init();

#ifdef HAVE_OPENSSL

	/* Expose our own TLS certificate fingerprint via `tinc info'/dump. */
	if(tls_ready) {
		free(myself->tls_fingerprint);
		myself->tls_fingerprint = xstrdup(tls_own_fp_hex);
	}

#endif

	last_config_check = now.tv_sec;

	return true;
}

/* PingInterval and PingTimeout together are the dead-peer detection window.
   A meta connection is pinged once PingInterval seconds have passed without
   traffic from the peer, and dropped when no PONG arrives within PingTimeout
   (net.c timeout_handler()), so a peer that dies silently is noticed somewhere
   in [PingInterval, PingInterval + PingTimeout] -- uniformly, because the
   death is uncorrelated with the ping cadence. Defaults 60 and 5. They are the
   knob a deployment turns when it needs faster failover; docs/config-schema.md
   carries the field measurement and the costs.

   Called at startup and again from reload_configuration() (net.c), so the
   window can be changed on a running daemon. The next one-second tick already
   uses the new values; an established QUIC carrier keeps the handshake and
   idle timeouts it derived from PingTimeout when it was created
   (transport_quic.c), and PMTU re-probing picks up the new PingInterval on its
   next round (net_packet.c).

   Out-of-range values are substituted, as upstream did, but no longer in
   silence: `PingInterval = 0' reads like "stop pinging" and means "once a
   day", which is a day-long blind spot nobody asked for. */
void setup_ping_timers(bool reloading) {
	int interval, timeout;

	if(get_config_int(lookup_config(&config_tree, "PingInterval"), &interval)) {
		if(interval < 1) {
			logger(DEBUG_ALWAYS, LOG_WARNING,
			       "PingInterval %d is out of range (minimum 1), using %d seconds instead: "
			       "a peer that stops answering stays reachable in the routing table for up to a day.",
			       interval, 86400);
			interval = 86400;
		}
	} else {
		interval = 60;
	}

	bool timeout_configured = get_config_int(lookup_config(&config_tree, "PingTimeout"), &timeout);

	if(!timeout_configured) {
		timeout = 5;
	}

	if(timeout < 1 || timeout > interval) {
		if(timeout_configured) {
			logger(DEBUG_ALWAYS, LOG_WARNING,
			       "PingTimeout %d is out of range (1..PingInterval = %d), using %d seconds instead.",
			       timeout, interval, interval);
		} else {
			logger(DEBUG_ALWAYS, LOG_WARNING,
			       "The default PingTimeout of %d seconds is longer than PingInterval %d, using %d seconds instead.",
			       timeout, interval, interval);
		}

		timeout = interval;
	}

	if(reloading && (interval != pinginterval || timeout != pingtimeout)) {
		logger(DEBUG_ALWAYS, LOG_INFO,
		       "Dead-peer detection window changed on reload: PingInterval %d -> %d, PingTimeout %d -> %d seconds.",
		       pinginterval, interval, pingtimeout, timeout);
	}

	pinginterval = interval;
	pingtimeout = timeout;
}

/*
  initialize network
*/
bool setup_network(void) {
	init_connections();
	init_subnets();

	if(control_already_running()) {
		return false;
	}

	setup_ping_timers(false);

	if(!get_config_int(lookup_config(&config_tree, "MaxOutputBufferSize"), &maxoutbufsize)) {
		maxoutbufsize = 256 * MTU;
	}

	if(!setup_myself()) {
		return false;
	}

	if(!init_control()) {
		return false;
	}

	if(!device_standby) {
		device_enable();
	}

	/* Run subnet-up scripts for our own subnets */

	subnet_update(myself, NULL, true);

	diag_init();

	return true;
}

/*
  close all open network connections
*/
void close_network_connections(void) {
	int control_fds[64];
	int n_control_fds = 0;

	diag_exit();

	for(list_node_t *node = connection_list.head, *next; node; node = next) {
		next = node->next;
		connection_t *c = node->data;

		/* Keep control connections open until the end, so they know when we really terminated */
		if(c->status.control) {
			if(c->socket != -1 && n_control_fds < (int)(sizeof(control_fds) / sizeof(control_fds[0]))) {
				control_fds[n_control_fds++] = c->socket;
			}
			c->socket = -1;
		}

		c->outgoing = NULL;
		terminate_connection(c, false);
	}

	list_empty_list(&outgoing_list);

	if(myself && myself->connection) {
		subnet_update(myself, NULL, false);
		free_connection(myself->connection);
	}

	for(int i = 0; i < listen_sockets; i++) {
		io_del(&listen_socket[i].tcp);
		io_del(&listen_socket[i].udp);
		closesocket(listen_socket[i].tcp.fd);
		closesocket(listen_socket[i].udp.fd);
	}

	multipath_exit();
	transport_exit();

	dnsrefresh_exit();
	fallback_exit();
	tier_gate_exit();

	exit_requests();
	exit_edges();
	exit_subnets();
	exit_nodes();
	exit_connections();

	if(!device_standby) {
		device_disable();
	}

	free(myport.tcp);
	free(myport.udp);

	if(device_fd >= 0) {
		io_del(&device_io);
	}

	if(devops.close) {
		devops.close();
	}

	exit_control();

	for(int i = 0; i < n_control_fds; i++) {
		closesocket(control_fds[i]);
	}

	free(scriptextension);
	free(scriptinterpreter);

	return;
}
