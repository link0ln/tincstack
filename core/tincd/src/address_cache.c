/*
    address_cache.c -- Manage cache of recently seen addresses
    Copyright (C) 2018 Guus Sliepen <guus@tinc-vpn.org>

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
#include "conf.h"
#include "dnsrefresh.h"
#include "multipath.h"
#include "names.h"
#include "netutl.h"
#include "subnet.h"
#include "xalloc.h"

static struct {
	sockaddr_t sa;
	time_t ts;
	bool res;
} vpn_route_cache[16];
static size_t vpn_route_cache_cursor = 0;

void address_routes_via_vpn_flush(void) {
	memset(vpn_route_cache, 0, sizeof(vpn_route_cache));
	vpn_route_cache_cursor = 0;
}

static bool local_ip_matches_configured_iface(const sockaddr_t *local) {
	static const char *const keys[] = {"InterfaceAddress", "WintunAddress"};

	for(size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
		for(config_t *cfg = lookup_config(&config_tree, keys[k]); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
			if(!cfg->value || !*cfg->value) {
				continue;
			}

			char buf[128];
			snprintf(buf, sizeof(buf), "%s", cfg->value);
			char *sep = strpbrk(buf, " \t/");

			if(sep) {
				*sep = '\0';
			}

			if(local->sa.sa_family == AF_INET) {
				struct in_addr v4;

				if(inet_pton(AF_INET, buf, &v4) == 1 && v4.s_addr == local->in.sin_addr.s_addr) {
					return true;
				}
			} else if(local->sa.sa_family == AF_INET6) {
				struct in6_addr v6;

				if(inet_pton(AF_INET6, buf, &v6) == 1 && !memcmp(&v6, &local->in6.sin6_addr, sizeof(v6))) {
					return true;
				}
			}
		}
	}

	return false;
}

static const unsigned int NOT_CACHED = UINT_MAX;

static inline bool sockaddr_is_inet(const sockaddr_t *sa) {
	return sa && (sa->sa.sa_family == AF_INET || sa->sa.sa_family == AF_INET6);
}

static bool is_bound_physical_local_ip(const sockaddr_t *local) {
	if(!local) {
		return false;
	}

	if(local->sa.sa_family == AF_INET) {
		if(local->in.sin_addr.s_addr == INADDR_ANY) {
			return false;
		}

		for(int i = 0; i < listen_sockets; i++) {
			if(listen_socket[i].udp.fd < 0 && listen_socket[i].tcp.fd < 0) {
				continue;
			}

			sockaddr_t lsa = listen_socket[i].sa;
			sockaddrunmap(&lsa);

			if(lsa.sa.sa_family == AF_INET && lsa.in.sin_addr.s_addr != INADDR_ANY &&
			                lsa.in.sin_addr.s_addr == local->in.sin_addr.s_addr) {
				return true;
			}
		}

		for(int i = 0; i < MAX_UPLINKS; i++) {
			if(!multipath_uplinks[i].in_use || !multipath_uplinks[i].have_v4) {
				continue;
			}

			if(multipath_uplinks[i].local_v4.sa.sa_family == AF_INET &&
			                multipath_uplinks[i].local_v4.in.sin_addr.s_addr != INADDR_ANY &&
			                multipath_uplinks[i].local_v4.in.sin_addr.s_addr == local->in.sin_addr.s_addr) {
				return true;
			}
		}
	} else if(local->sa.sa_family == AF_INET6) {
		if(IN6_IS_ADDR_UNSPECIFIED(&local->in6.sin6_addr)) {
			return false;
		}

		for(int i = 0; i < listen_sockets; i++) {
			if(listen_socket[i].udp.fd < 0 && listen_socket[i].tcp.fd < 0) {
				continue;
			}

			if(listen_socket[i].sa.sa.sa_family == AF_INET6 &&
			                !IN6_IS_ADDR_UNSPECIFIED(&listen_socket[i].sa.in6.sin6_addr) &&
			                !memcmp(&listen_socket[i].sa.in6.sin6_addr, &local->in6.sin6_addr, sizeof(struct in6_addr))) {
				return true;
			}
		}

		for(int i = 0; i < MAX_UPLINKS; i++) {
			if(!multipath_uplinks[i].in_use || !multipath_uplinks[i].have_v6) {
				continue;
			}

			if(multipath_uplinks[i].local_v6.sa.sa_family == AF_INET6 &&
			                !IN6_IS_ADDR_UNSPECIFIED(&multipath_uplinks[i].local_v6.in6.sin6_addr) &&
			                !memcmp(&multipath_uplinks[i].local_v6.in6.sin6_addr, &local->in6.sin6_addr, sizeof(struct in6_addr))) {
				return true;
			}
		}
	}

	return false;
}

/* True when dialling or probing `sa' as an underlay peer endpoint would route
   into our own VPN tunnel (tinc-over-tinc recursion):
   1. `sa' is a node's /32 (IPv4) or /128 (IPv6) VPN tunnel Subnet;
   2. `sa' falls inside one of our configured InterfaceRoute prefixes
      (prefixlength > 0, i.e. a subnet we explicitly route into the tunnel
      interface);
   3. a kernel route lookup (UDP connect + getsockname) selects one of
      `myself''s own /32 or /128 VPN tunnel addresses as the outgoing source IP
      (and that IP is not a physical listen/uplink address). */
static bool address_routes_via_vpn_uncached(const sockaddr_t *sa) {
	if(!sa || !myself) {
		return false;
	}

	if(sa->sa.sa_family == AF_INET) {
		const ipv4_t *dst = (const ipv4_t *)&sa->in.sin_addr;
		subnet_t *s = lookup_subnet_ipv4(dst);

		if(s && s->net.ipv4.prefixlength == 32) {
			return true;
		}
	} else if(sa->sa.sa_family == AF_INET6) {
		const ipv6_t *dst = (const ipv6_t *)&sa->in6.sin6_addr;
		subnet_t *s = lookup_subnet_ipv6(dst);

		if(s && s->net.ipv6.prefixlength == 128) {
			return true;
		}
	} else {
		return false;
	}

	sockaddr_t probe_sa = *sa;

	if(probe_sa.sa.sa_family == AF_INET && !probe_sa.in.sin_port) {
		probe_sa.in.sin_port = htons(655);
	} else if(probe_sa.sa.sa_family == AF_INET6 && !probe_sa.in6.sin6_port) {
		probe_sa.in6.sin6_port = htons(655);
	}

	int fd = socket(probe_sa.sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);

	if(fd >= 0) {
#if defined(SO_MARK)
		if(fwmark) {
			setsockopt(fd, SOL_SOCKET, SO_MARK, (void *)&fwmark, sizeof(fwmark));
		}
#endif
		sockaddr_t local = {0};
		socklen_t addrlen = sizeof(local);
		bool via_self = false;
		bool got_local = false;

		if(!connect(fd, &probe_sa.sa, SALEN(probe_sa.sa)) && !getsockname(fd, &local.sa, &addrlen)) {
			sockaddrunmap(&local);
			got_local = true;

			if(!is_bound_physical_local_ip(&local)) {
				for splay_each(subnet_t, s, &myself->subnet_tree) {
					if(local.sa.sa_family == AF_INET && s->type == SUBNET_IPV4 &&
					                s->net.ipv4.prefixlength == 32) {
						if(!maskcmp(&local.in.sin_addr, &s->net.ipv4.address, 32)) {
							via_self = true;
							break;
						}
					} else if(local.sa.sa_family == AF_INET6 && s->type == SUBNET_IPV6 &&
					                s->net.ipv6.prefixlength == 128) {
						if(!maskcmp(&local.in6.sin6_addr, &s->net.ipv6.address, 128)) {
							via_self = true;
							break;
						}
					}
				}

				if(!via_self && local_ip_matches_configured_iface(&local)) {
					via_self = true;
				}
			}
		}

		closesocket(fd);

		if(got_local) {
			return via_self;
		}
	}

	if(sa->sa.sa_family == AF_INET) {
		const ipv4_t *dst = (const ipv4_t *)&sa->in.sin_addr;

		for(config_t *cfg = lookup_config(&config_tree, "InterfaceRoute"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
			if(!cfg->value) {
				continue;
			}

			char *route = xstrdup(cfg->value);
			char *space = strchr(route, ' ');

			if(space) {
				*space = 0;
			}

			subnet_t rsub = {0};

			if(str2net(&rsub, route) && rsub.type == SUBNET_IPV4 && rsub.net.ipv4.prefixlength > 1) {
				if(!maskcmp(dst, &rsub.net.ipv4.address, rsub.net.ipv4.prefixlength)) {
					free(route);
					return true;
				}
			}

			free(route);
		}
	} else if(sa->sa.sa_family == AF_INET6) {
		const ipv6_t *dst = (const ipv6_t *)&sa->in6.sin6_addr;

		for(config_t *cfg = lookup_config(&config_tree, "InterfaceRoute"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
			if(!cfg->value) {
				continue;
			}

			char *route = xstrdup(cfg->value);
			char *space = strchr(route, ' ');

			if(space) {
				*space = 0;
			}

			subnet_t rsub = {0};

			if(str2net(&rsub, route) && rsub.type == SUBNET_IPV6 && rsub.net.ipv6.prefixlength > 1) {
				if(!maskcmp(dst, &rsub.net.ipv6.address, rsub.net.ipv6.prefixlength)) {
					free(route);
					return true;
				}
			}

			free(route);
		}
	}

	return false;
}

bool address_routes_via_vpn(const sockaddr_t *sa) {
	if(!sa || !myself || !sockaddr_is_inet(sa)) {
		return false;
	}

	if(now.tv_sec > 0) {
		for(size_t i = 0; i < 16; i++) {
			if(vpn_route_cache[i].ts == now.tv_sec && sockaddr_is_inet(&vpn_route_cache[i].sa) &&
			                !sockaddrcmp_noport(&vpn_route_cache[i].sa, sa)) {
				return vpn_route_cache[i].res;
			}
		}
	}

	bool res = address_routes_via_vpn_uncached(sa);

	if(now.tv_sec > 0) {
		vpn_route_cache[vpn_route_cache_cursor].sa = *sa;
		vpn_route_cache[vpn_route_cache_cursor].ts = now.tv_sec;
		vpn_route_cache[vpn_route_cache_cursor].res = res;
		vpn_route_cache_cursor = (vpn_route_cache_cursor + 1) & 15;
	}

	return res;
}

// Find edges pointing to this node, and use them to build a list of unique, known addresses.
static struct addrinfo *get_known_addresses(node_t *n) {
	struct addrinfo *ai = NULL;
	struct addrinfo *oai = NULL;

	for splay_each(edge_t, e, &n->edge_tree) {
		if(!e->reverse || !sockaddr_is_inet(&e->reverse->address)) {
			continue;
		}

		if(address_routes_via_vpn(&e->reverse->address)) {
			continue;
		}

		bool found = false;

		for(struct addrinfo *aip = ai; aip; aip = aip->ai_next) {
			if(!sockaddrcmp(&e->reverse->address, (sockaddr_t *)aip->ai_addr)) {
				found = true;
				break;
			}
		}

		if(found) {
			continue;
		}

		oai = ai;
		ai = xzalloc(sizeof(*ai));
		ai->ai_family = e->reverse->address.sa.sa_family;
		ai->ai_socktype = SOCK_STREAM;
		ai->ai_protocol = IPPROTO_TCP;
		ai->ai_addrlen = SALEN(e->reverse->address.sa);
		ai->ai_addr = xmalloc(ai->ai_addrlen);
		memcpy(ai->ai_addr, &e->reverse->address, ai->ai_addrlen);
		ai->ai_next = oai;
	}

	return ai;
}

static void free_known_addresses(struct addrinfo *ai) {
	for(struct addrinfo *aip = ai, *next; aip; aip = next) {
		next = aip->ai_next;
		free(aip->ai_addr);
		free(aip);
	}
}

static unsigned int find_cached(address_cache_t *cache, const sockaddr_t *sa) {
	if(!cache || !sockaddr_is_inet(sa)) {
		return NOT_CACHED;
	}

	for(unsigned int i = 0; i < cache->data.used; i++) {
		if(!sockaddr_is_inet(&cache->data.address[i])) {
			continue;
		}

		if(!sockaddrcmp(&cache->data.address[i], sa)) {
			return i;
		}
	}

	return NOT_CACHED;
}

static void persist_address_cache(address_cache_t *cache) {
	if(!cache || !cache->node) {
		return;
	}

	unsigned int valid = 0;

	for(unsigned int i = 0; i < cache->data.used && i < MAX_CACHED_ADDRESSES; i++) {
		if(sockaddr_is_inet(&cache->data.address[i])) {
			if(valid != i) {
				cache->data.address[valid] = cache->data.address[i];
			}

			valid++;
		}
	}

	if(valid < MAX_CACHED_ADDRESSES) {
		memset(&cache->data.address[valid], 0,
		       (MAX_CACHED_ADDRESSES - valid) * sizeof(cache->data.address[0]));
	}

	cache->data.used = valid;

	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "cache" SLASH "%s", confbase, cache->node->name);
	FILE *fp = fopen(fname, "wb");

	if(fp) {
		fwrite(&cache->data, sizeof(cache->data), 1, fp);
		fclose(fp);
	}
}

void add_recent_address(address_cache_t *cache, const sockaddr_t *sa) {
	if(!cache || !sockaddr_is_inet(sa) || address_routes_via_vpn(sa)) {
		return;
	}

	// Check if it's already cached
	unsigned int pos = find_cached(cache, sa);

	// It's in the first spot, so nothing to do
	if(pos == 0) {
		return;
	}

	logger(DEBUG_CONNECTIONS, LOG_DEBUG, "Caching recent address for %s", cache->node->name);

	// Shift everything, move/add the address to the first slot
	if(pos == NOT_CACHED) {
		if(cache->data.used < MAX_CACHED_ADDRESSES) {
			cache->data.used++;
		}

		pos = cache->data.used - 1;
	}

	memmove(&cache->data.address[1], &cache->data.address[0], pos * sizeof(cache->data.address[0]));

	cache->data.address[0] = *sa;

	persist_address_cache(cache);
}

const sockaddr_t *get_recent_address(address_cache_t *cache) {
	if(!cache) {
		return NULL;
	}

	// Check if there is an address in our cache of recently seen addresses
	while(cache->tried < cache->data.used) {
		const sockaddr_t *sa = &cache->data.address[cache->tried++];

		if(!sockaddr_is_inet(sa) || address_routes_via_vpn(sa)) {
			continue;
		}

		return sa;
	}

	// Next, check any recently seen addresses not in our cache
	while(cache->tried == cache->data.used) {
		if(!cache->ai) {
			cache->aip = cache->ai = get_known_addresses(cache->node);
		}

		if(cache->ai) {
			if(cache->aip) {
				sockaddr_t *sa = (sockaddr_t *)cache->aip->ai_addr;
				cache->aip = cache->aip->ai_next;

				if(!sockaddr_is_inet(sa) || find_cached(cache, sa) != NOT_CACHED || address_routes_via_vpn(sa)) {
					continue;
				}

				return sa;
			} else {
				free_known_addresses(cache->ai);
				cache->ai = NULL;
			}
		}

		cache->tried++;
	}

	// Before re-reading the Address statements (a resolver round trip that
	// fails outright when the resolver is down), offer the DNS watcher's
	// persisted last-good endpoint for each watched name: it was a live DNS
	// answer once, and it is only ever replaced by a newer one. Ranked below
	// the graph's known addresses, above the fresh resolution.
	if(!cache->config_tree) {
		cache->config_tree = create_configuration();
		read_host_config(cache->config_tree, cache->node->name, false);
		cache->cfg = lookup_config(cache->config_tree, "Address");
		cache->lg_cfg = cache->lg_tried ? NULL : cache->cfg;
		cache->lg_tried = true;
	}

	while(cache->lg_cfg) {
		config_t *cfg = cache->lg_cfg;
		cache->lg_cfg = lookup_config_next(cache->config_tree, cfg);
		char *address = NULL;
		get_config_string(cfg, &address);

		if(address && *address) {
			char *space = strchr(address, ' ');

			if(space) {
				*space = 0;
			}

			const sockaddr_t *lg = dnsrefresh_last_good(cache->node->name, address);

			if(lg && sockaddr_is_inet(lg) && find_cached(cache, lg) == NOT_CACHED && !address_routes_via_vpn(lg)) {
				free(address);
				return lg;
			}
		}

		free(address);
	}

	while(cache->cfg && !cache->aip) {
		char *address, *port;

		get_config_string(cache->cfg, &address);

		char *space = strchr(address, ' ');

		if(space) {
			port = xstrdup(space + 1);
			*space = 0;
		} else {
			if(!get_config_string(lookup_config(cache->config_tree, "Port"), &port)) {
				port = xstrdup("655");
			}
		}

		if(cache->ai) {
			free_known_addresses(cache->ai);
			cache->ai = NULL;
			cache->aip = NULL;
		}

		sockaddr_t literal = str2sockaddr(address, port);

		if(sockaddr_is_inet(&literal)) {
			if(addressfamily == AF_UNSPEC || literal.sa.sa_family == addressfamily) {
				struct addrinfo *ai = xzalloc(sizeof(*ai));
				ai->ai_family = literal.sa.sa_family;
				ai->ai_socktype = SOCK_STREAM;
				ai->ai_protocol = IPPROTO_TCP;
				ai->ai_addrlen = SALEN(literal.sa);
				ai->ai_addr = xmalloc(ai->ai_addrlen);
				memcpy(ai->ai_addr, &literal, ai->ai_addrlen);
				cache->aip = cache->ai = ai;
			}
		} else {
			sockaddrfree(&literal);

			if(dnsrefresh_active()) {
				sockaddr_t async_addrs[16];
				size_t n_async = dnsrefresh_lookup_async(cache->node, address, port, async_addrs, 16);
				struct addrinfo *ai = NULL;

				for(size_t i = n_async; i > 0; i--) {
					sockaddr_t *src = &async_addrs[i - 1];

					if(!sockaddr_is_inet(src)) {
						sockaddrfree(src);
						continue;
					}

					if(addressfamily != AF_UNSPEC && src->sa.sa_family != addressfamily) {
						continue;
					}

					struct addrinfo *oai = ai;
					ai = xzalloc(sizeof(*ai));
					ai->ai_family = src->sa.sa_family;
					ai->ai_socktype = SOCK_STREAM;
					ai->ai_protocol = IPPROTO_TCP;
					ai->ai_addrlen = SALEN(src->sa);
					ai->ai_addr = xmalloc(ai->ai_addrlen);
					memcpy(ai->ai_addr, src, ai->ai_addrlen);
					ai->ai_next = oai;
				}

				cache->aip = cache->ai = ai;
			} else {
				cache->aip = cache->ai = str2addrinfo(address, port, SOCK_STREAM);

				if(cache->ai) {
					struct addrinfo *ai = NULL;

					for(; cache->aip; cache->aip = cache->aip->ai_next) {
						if(cache->aip->ai_family != AF_INET && cache->aip->ai_family != AF_INET6) {
							continue;
						}

						if(!cache->aip->ai_addr || cache->aip->ai_addrlen > sizeof(sockaddr_t)) {
							continue;
						}

						struct addrinfo *oai = ai;

						ai = xzalloc(sizeof(*ai));
						ai->ai_family = cache->aip->ai_family;
						ai->ai_socktype = cache->aip->ai_socktype;
						ai->ai_protocol = cache->aip->ai_protocol;
						ai->ai_addrlen = cache->aip->ai_addrlen;
						ai->ai_addr = xmalloc(ai->ai_addrlen);
						memcpy(ai->ai_addr, cache->aip->ai_addr, ai->ai_addrlen);
						ai->ai_next = oai;
					}

					freeaddrinfo(cache->ai);
					cache->aip = cache->ai = ai;
				}
			}
		}

		free(address);
		free(port);

		cache->cfg = lookup_config_next(cache->config_tree, cache->cfg);
	}

	if(cache->ai) {
		while(cache->aip) {
			sockaddr_t *sa = (sockaddr_t *)cache->aip->ai_addr;

			cache->aip = cache->aip->ai_next;

			if(!sockaddr_is_inet(sa) || address_routes_via_vpn(sa)) {
				continue;
			}

			return sa;
		}

		free_known_addresses(cache->ai);
		cache->ai = NULL;
	}

	// We're all out of addresses.
	exit_configuration(cache->config_tree);
	cache->config_tree = NULL;

	return NULL;
}

address_cache_t *open_address_cache(node_t *node) {
	address_cache_t *cache = xmalloc(sizeof(*cache));
	cache->node = node;

	// Try to open an existing address cache
	char fname[PATH_MAX];
	snprintf(fname, sizeof(fname), "%s" SLASH "cache" SLASH "%s", confbase, node->name);
	FILE *fp = fopen(fname, "rb");

	if(!fp || fread(&cache->data, sizeof(cache->data), 1, fp) != 1 || cache->data.version != ADDRESS_CACHE_VERSION) {
		memset(&cache->data, 0, sizeof(cache->data));
	}

	if(fp) {
		fclose(fp);
	}

	// Ensure we have a valid state
	cache->config_tree = NULL;
	cache->cfg = NULL;
	cache->lg_cfg = NULL;
	cache->ai = NULL;
	cache->aip = NULL;
	cache->tried = 0;
	cache->lg_tried = false;
	cache->data.version = ADDRESS_CACHE_VERSION;

	if(cache->data.used > MAX_CACHED_ADDRESSES) {
		cache->data.used = 0;
	}

	/* Sanitize on-disk entries: never retain AF_UNKNOWN or non-INET families
	   whose union payload contains raw heap pointers from a prior process. */
	unsigned int valid = 0;

	for(unsigned int i = 0; i < cache->data.used; i++) {
		if(sockaddr_is_inet(&cache->data.address[i])) {
			if(valid != i) {
				cache->data.address[valid] = cache->data.address[i];
			}

			valid++;
		}
	}

	if(valid < MAX_CACHED_ADDRESSES) {
		memset(&cache->data.address[valid], 0,
		       (MAX_CACHED_ADDRESSES - valid) * sizeof(cache->data.address[0]));
	}

	cache->data.used = valid;

	return cache;
}

void reset_address_cache(address_cache_t *cache) {
	if(cache->config_tree) {
		exit_configuration(cache->config_tree);
		cache->config_tree = NULL;
	}

	if(cache->ai) {
		free_known_addresses(cache->ai);
	}

	cache->config_tree = NULL;
	cache->cfg = NULL;
	cache->lg_cfg = NULL;
	cache->ai = NULL;
	cache->aip = NULL;
	cache->tried = 0;
	cache->lg_tried = false;
}

/* Remove one address from the persisted recent list and rewind the walk, so
   the next dial does not try it again this cycle. A DNS watcher that saw a
   peer's address leave its record calls this for the old address before
   re-dialling: reset alone would re-offer the stale entry first. */
void drop_address(address_cache_t *cache, const sockaddr_t *sa) {
	if(!cache || !sockaddr_is_inet(sa)) {
		return;
	}

	unsigned int pos = find_cached(cache, sa);

	if(pos == NOT_CACHED) {
		return;
	}

	memmove(&cache->data.address[pos], &cache->data.address[pos + 1],
	        (cache->data.used - pos - 1) * sizeof(cache->data.address[0]));
	cache->data.used--;

	if(cache->tried > pos) {
		cache->tried--;
	}

	persist_address_cache(cache);
}

static bool same_ip(const sockaddr_t *a, const sockaddr_t *b) {
	if(a->sa.sa_family != b->sa.sa_family) {
		return false;
	}

	if(a->sa.sa_family == AF_INET) {
		return a->in.sin_addr.s_addr == b->in.sin_addr.s_addr;
	}

	if(a->sa.sa_family == AF_INET6) {
		return !memcmp(&a->in6.sin6_addr, &b->in6.sin6_addr, sizeof(struct in6_addr));
	}

	return false;
}

/* drop_address, but by IP alone: a peer's cached entries carry the ephemeral
   source ports of accepted connections, and a DNS watcher that saw the IP
   leave must purge every one of them, not just the service-port spelling. */
void drop_address_ip(address_cache_t *cache, const sockaddr_t *sa) {
	if(!cache || !sockaddr_is_inet(sa)) {
		return;
	}

	bool changed = false;

	for(unsigned int i = 0; i < cache->data.used;) {
		if(!sockaddr_is_inet(&cache->data.address[i]) || same_ip(&cache->data.address[i], sa)) {
			memmove(&cache->data.address[i], &cache->data.address[i + 1],
			        (cache->data.used - i - 1) * sizeof(cache->data.address[0]));
			cache->data.used--;

			if(cache->tried > i) {
				cache->tried--;
			}

			changed = true;
		} else {
			i++;
		}
	}

	if(!changed) {
		return;
	}

	persist_address_cache(cache);
}

void close_address_cache(address_cache_t *cache) {
	if(cache->config_tree) {
		exit_configuration(cache->config_tree);
		cache->config_tree = NULL;
	}

	if(cache->ai) {
		free_known_addresses(cache->ai);
	}

	free(cache);
}
