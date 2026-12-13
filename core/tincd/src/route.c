/*
    route.c -- routing
    Copyright (C) 2000-2005 Ivo Timmermans,
                  2000-2018 Guus Sliepen <guus@tinc-vpn.org>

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

#include "connection.h"
#include "control_common.h"
#include "crypto.h"
#include "diag.h"
#include "edge.h"
#include "ethernet.h"
#include "ipv4.h"
#include "ipv6.h"
#include "logger.h"
#include "meta.h"
#include "multipath.h"
#include "net.h"
#include "protocol.h"
#include "route.h"
#include "subnet.h"
#include "utils.h"

#define TINC_TRANSPORT_DAEMON
#include "transport.h"
#include "obfs.h"

rmode_t routing_mode = RMODE_ROUTER;
fmode_t forwarding_mode = FMODE_INTERNAL;
bmode_t broadcast_mode = BMODE_MST;
bool decrement_ttl = false;
bool directonly = false;
bool priorityinheritance = false;
int macexpire = 600;
bool overwrite_mac = false;
mac_t mymac = {{0xFE, 0xFD, 0, 0, 0, 0}};
bool pcap = false;

/* Sizes of various headers */

static const size_t ether_size = sizeof(struct ether_header);
static const size_t arp_size = sizeof(struct ether_arp);
static const size_t ip_size = sizeof(struct ip);
static const size_t icmp_size = sizeof(struct icmp) - sizeof(struct ip);
static const size_t ip6_size = sizeof(struct ip6_hdr);
static const size_t icmp6_size = sizeof(struct icmp6_hdr);
static const size_t ns_size = sizeof(struct nd_neighbor_solicit);
static const size_t opt_size = sizeof(struct nd_opt_hdr);

static timeout_t age_subnets_timeout;

/* RFC 1071 */

static uint16_t inet_checksum(void *vdata, size_t len, uint16_t prevsum) {
	uint8_t *data = vdata;
	uint16_t word;
	uint32_t checksum = prevsum ^ 0xFFFF;

	while(len >= 2) {
		memcpy(&word, data, sizeof(word));
		checksum += word;
		data += 2;
		len -= 2;
	}

	if(len) {
		checksum += *data;
	}

	while(checksum >> 16) {
		checksum = (checksum & 0xFFFF) + (checksum >> 16);
	}

	return (uint16_t) ~checksum;
}

static bool ratelimit(int frequency) {
	static time_t lasttime = 0;
	static int count = 0;

	if(lasttime == now.tv_sec) {
		if(count >= frequency) {
			return true;
		}
	} else {
		lasttime = now.tv_sec;
		count = 0;
	}

	count++;
	return false;
}

static bool checklength(node_t *source, vpn_packet_t *packet, length_t length) {
	if(packet->len < length) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Got too short packet from %s (%s)", source->name, source->hostname);
		return false;
	} else {
		return true;
	}
}

static void swap_mac_addresses(vpn_packet_t *packet) {
	mac_t tmp;
	memcpy(&tmp, &DATA(packet)[0], sizeof(tmp));
	memcpy(&DATA(packet)[0], &DATA(packet)[6], sizeof(tmp));
	memcpy(&DATA(packet)[6], &tmp, sizeof(tmp));
}

/* RFC 792 */

static void route_ipv4_unreachable(node_t *source, vpn_packet_t *packet, length_t ether_size, uint8_t type, uint8_t code) {
	struct ip ip = {0};
	struct icmp icmp = {0};

	struct in_addr ip_src;
	struct in_addr ip_dst;
	uint32_t oldlen;

	bool is_diag = diag_is_probe_ipv4(packet);
	bool is_pmtud = (type == ICMP_DEST_UNREACH && code == ICMP_FRAG_NEEDED);

	if(!is_diag && !is_pmtud && source != myself && ratelimit(3)) {
		return;
	}

	/* Swap Ethernet source and destination addresses */

	swap_mac_addresses(packet);

	/* Copy headers from packet into properly aligned structs on the stack */

	memcpy(&ip, DATA(packet) + ether_size, ip_size);

	/* Remember original source and destination */

	ip_src = ip.ip_src;
	ip_dst = ip.ip_dst;

	/* Try to reply with an IP address assigned to the local machine */

	if(type == ICMP_TIME_EXCEEDED && code == ICMP_EXC_TTL) {
		ipv4_t my_vpn_ip;

		if(diag_my_ipv4(&my_vpn_ip)) {
			memcpy(&ip_dst, &my_vpn_ip, sizeof(ip_dst));
		} else {
			int sockfd = socket(AF_INET, SOCK_DGRAM, 0);

			if(sockfd != -1) {
				struct sockaddr_in addr;
				memset(&addr, 0, sizeof(addr));
				addr.sin_family = AF_INET;
				addr.sin_addr = ip.ip_src;

				if(!connect(sockfd, (const struct sockaddr *) &addr, sizeof(addr))) {
					memset(&addr, 0, sizeof(addr));
					addr.sin_family = AF_INET;
					socklen_t addrlen = sizeof(addr);

					if(!getsockname(sockfd, (struct sockaddr *) &addr, &addrlen) && (size_t)addrlen <= sizeof(addr)) {
						ip_dst = addr.sin_addr;
					}
				}

				closesocket(sockfd);
			}
		}
	}

	oldlen = packet->len - ether_size;

	if(type == ICMP_DEST_UNREACH && code == ICMP_FRAG_NEEDED) {
		icmp.icmp_nextmtu = htons(packet->len - ether_size);
	}

	if(oldlen >= IP_MSS - ip_size - icmp_size) {
		oldlen = IP_MSS - ip_size - icmp_size;
	}

	/* Copy first part of original contents to ICMP message */

	memmove(DATA(packet) + ether_size + ip_size + icmp_size, DATA(packet) + ether_size, oldlen);

	/* Fill in IPv4 header */

	ip.ip_v = 4;
	ip.ip_hl = ip_size / 4;
	ip.ip_tos = 0;
	ip.ip_len = htons(ip_size + icmp_size + oldlen);
	ip.ip_id = 0;
	ip.ip_off = 0;
	ip.ip_ttl = 255;
	ip.ip_p = IPPROTO_ICMP;
	ip.ip_sum = 0;
	ip.ip_src = ip_dst;
	ip.ip_dst = ip_src;

	ip.ip_sum = inet_checksum(&ip, ip_size, 0xFFFF);

	/* Fill in ICMP header */

	icmp.icmp_type = type;
	icmp.icmp_code = code;
	icmp.icmp_cksum = 0;

	icmp.icmp_cksum = inet_checksum(&icmp, icmp_size, 0xFFFF);
	icmp.icmp_cksum = inet_checksum(DATA(packet) + ether_size + ip_size + icmp_size, oldlen, icmp.icmp_cksum);

	/* Copy structs on stack back to packet */

	memcpy(DATA(packet) + ether_size, &ip, ip_size);
	memcpy(DATA(packet) + ether_size + ip_size, &icmp, icmp_size);

	packet->len = ether_size + ip_size + icmp_size + oldlen;

	if(source == myself && diag_intercept_ipv4(myself, packet)) {
		return;
	}

	send_packet(source, packet);
}

/* RFC 2463 */

static void route_ipv6_unreachable(node_t *source, vpn_packet_t *packet, length_t ether_size, uint8_t type, uint8_t code) {
	struct ip6_hdr ip6;
	struct icmp6_hdr icmp6 = {0};
	uint16_t checksum;

	struct {
		struct in6_addr ip6_src;        /* source address */
		struct in6_addr ip6_dst;        /* destination address */
		uint32_t length;
		uint32_t next;
	} pseudo;

	if(type != ICMP6_PACKET_TOO_BIG && source != myself && ratelimit(3)) {
		return;
	}

	/* Swap Ethernet source and destination addresses */

	swap_mac_addresses(packet);

	/* Copy headers from packet to structs on the stack */

	memcpy(&ip6, DATA(packet) + ether_size, ip6_size);

	/* Remember original source and destination */

	pseudo.ip6_src = ip6.ip6_dst;
	pseudo.ip6_dst = ip6.ip6_src;

	/* Try to reply with an IP address assigned to the local machine */

	if(type == ICMP6_TIME_EXCEEDED && code == ICMP6_TIME_EXCEED_TRANSIT) {
		int sockfd = socket(AF_INET6, SOCK_DGRAM, 0);

		if(sockfd != -1) {
			struct sockaddr_in6 addr;
			memset(&addr, 0, sizeof(addr));
			addr.sin6_family = AF_INET6;
			addr.sin6_addr = ip6.ip6_src;

			if(!connect(sockfd, (const struct sockaddr *) &addr, sizeof(addr))) {
				memset(&addr, 0, sizeof(addr));
				addr.sin6_family = AF_INET6;
				socklen_t addrlen = sizeof(addr);

				if(!getsockname(sockfd, (struct sockaddr *) &addr, &addrlen) && (size_t)addrlen <= sizeof(addr)) {
					pseudo.ip6_src = addr.sin6_addr;
				}
			}

			closesocket(sockfd);
		}
	}

	pseudo.length = packet->len - ether_size;

	if(type == ICMP6_PACKET_TOO_BIG) {
		icmp6.icmp6_mtu = htonl(pseudo.length);
	}

	if(pseudo.length >= IP_MSS - ip6_size - icmp6_size) {
		pseudo.length = IP_MSS - ip6_size - icmp6_size;
	}

	/* Copy first part of original contents to ICMP message */

	memmove(DATA(packet) + ether_size + ip6_size + icmp6_size, DATA(packet) + ether_size, pseudo.length);

	/* Fill in IPv6 header */

	ip6.ip6_flow = htonl(0x60000000UL);
	ip6.ip6_plen = htons(icmp6_size + pseudo.length);
	ip6.ip6_nxt = IPPROTO_ICMPV6;
	ip6.ip6_hlim = 255;
	ip6.ip6_src = pseudo.ip6_src;
	ip6.ip6_dst = pseudo.ip6_dst;

	/* Fill in ICMP header */

	icmp6.icmp6_type = type;
	icmp6.icmp6_code = code;
	icmp6.icmp6_cksum = 0;

	/* Create pseudo header */

	pseudo.length = htonl(icmp6_size + pseudo.length);
	pseudo.next = htonl(IPPROTO_ICMPV6);

	/* Generate checksum */

	checksum = inet_checksum(&pseudo, sizeof(pseudo), 0xFFFF);
	checksum = inet_checksum(&icmp6, icmp6_size, checksum);
	checksum = inet_checksum(DATA(packet) + ether_size + ip6_size + icmp6_size, ntohl(pseudo.length) - icmp6_size, checksum);

	icmp6.icmp6_cksum = checksum;

	/* Copy structs on stack back to packet */

	memcpy(DATA(packet) + ether_size, &ip6, ip6_size);
	memcpy(DATA(packet) + ether_size + ip6_size, &icmp6, icmp6_size);

	packet->len = ether_size + ip6_size + ntohl(pseudo.length);

	send_packet(source, packet);
}

static bool do_decrement_ttl(node_t *source, vpn_packet_t *packet) {
	if(!checklength(source, packet, ether_size)) {
		return false;
	}

	uint16_t type = DATA(packet)[12] << 8 | DATA(packet)[13];
	length_t ethlen = ether_size;

	if(type == ETH_P_8021Q) {
		if(!checklength(source, packet, ether_size + 4)) {
			return false;
		}

		type = DATA(packet)[16] << 8 | DATA(packet)[17];
		ethlen += 4;
	}

	switch(type) {
	case ETH_P_IP: {
		if(!checklength(source, packet, ethlen + ip_size)) {
			return false;
		}

		size_t ihl = (size_t)(DATA(packet)[ethlen] & 0x0f) * 4;

		if(ihl < ip_size || !checklength(source, packet, ethlen + (length_t)ihl)) {
			return false;
		}

		if(DATA(packet)[ethlen + 8] <= 1) {
			if(DATA(packet)[ethlen + 9] != IPPROTO_ICMP || (size_t)packet->len < (size_t)ethlen + ihl + 1 || DATA(packet)[ethlen + ihl] != ICMP_TIME_EXCEEDED) {
				route_ipv4_unreachable(source, packet, ethlen, ICMP_TIME_EXCEEDED, ICMP_EXC_TTL);
			}

			return false;
		}

		uint16_t old = DATA(packet)[ethlen + 8] << 8 | DATA(packet)[ethlen + 9];
		DATA(packet)[ethlen + 8]--;
		uint16_t new = DATA(packet)[ethlen + 8] << 8 | DATA(packet)[ethlen + 9];

		uint32_t checksum = DATA(packet)[ethlen + 10] << 8 | DATA(packet)[ethlen + 11];
		checksum += old + (~new & 0xFFFF);

		while(checksum >> 16) {
			checksum = (checksum & 0xFFFF) + (checksum >> 16);
		}

		DATA(packet)[ethlen + 10] = checksum >> 8;
		DATA(packet)[ethlen + 11] = checksum & 0xff;

		return true;
	}

	case ETH_P_IPV6:
		if(!checklength(source, packet, ethlen + ip6_size)) {
			return false;
		}

		if(DATA(packet)[ethlen + 7] <= 1) {
			if(DATA(packet)[ethlen + 6] != IPPROTO_ICMPV6 || (size_t)packet->len < (size_t)ethlen + ip6_size + 1 || DATA(packet)[ethlen + ip6_size] != ICMP6_TIME_EXCEEDED) {
				route_ipv6_unreachable(source, packet, ethlen, ICMP6_TIME_EXCEEDED, ICMP6_TIME_EXCEED_TRANSIT);
			}

			return false;
		}

		DATA(packet)[ethlen + 7]--;

		return true;

	default:
		return true;
	}
}

static uint16_t clamp_hop_carrier_mtu(const node_t *hop, uint16_t mtu) {
	if(!hop || hop == myself) {
		return mtu;
	}

	if(hop->mtu < mtu) {
		mtu = hop->mtu;
	}

	if(hop->status.udp_confirmed && hop->minmtu == hop->maxmtu && hop->minmtu > 0 && hop->minmtu < mtu) {
		mtu = hop->minmtu;
	} else if(hop->maxmtu >= MINMTU && hop->maxmtu < MTU && hop->maxmtu < mtu) {
		mtu = hop->maxmtu;
	}

	if(multipath_node_has_datagram_carrier(hop) && mtu > 1119) {
		mtu = 1119;
	}

	size_t obfs_ovh = obfs_link_wire_overhead((node_t *)hop);

	if(obfs_ovh > 0) {
		size_t sptps_ovh = SPTPS_DATAGRAM_OVERHEAD + (((hop->options >> 24) >= 4) ? 2 * sizeof(node_id_t) : 0);

		if(1500 > 28 + sptps_ovh + obfs_ovh + MINMTU) {
			uint16_t obfs_cap = (uint16_t)(1500 - 28 - sptps_ovh - obfs_ovh);

			if(mtu > obfs_cap) {
				mtu = obfs_cap;
			}
		}
	}

	return mtu;
}

static uint16_t effective_node_mtu(const node_t *n) {
	if(!n) {
		return MTU;
	}

	uint16_t mtu = n->mtu;

	if(n == myself) {
		return mtu;
	}

	const node_t *via = (n->via == myself) ? n->nexthop : n->via;

	if(via && via != myself) {
		mtu = clamp_hop_carrier_mtu(via, mtu);
	}

	if(n->nexthop && n->nexthop != myself && (!via || !via->status.udp_confirmed || via->minmtu == 0)) {
		mtu = clamp_hop_carrier_mtu(n->nexthop, mtu);
	}

	return mtu;
}

static bool node_leg_mtu_converged(const node_t *n) {
	if(!n || n == myself) {
		return true;
	}

	const node_t *via = (n->via == myself) ? n->nexthop : n->via;

	if(!via || via == myself || !via->status.udp_confirmed || via->mtuprobes >= 0) {
		return false;
	}

	if(!n->status.udp_confirmed && n->mtu == MTU) {
		return false;
	}

	return true;
}

static size_t wire_eth_overhead(const node_t *n) {
	if(routing_mode == RMODE_ROUTER) {
		bool uses_sptps = (!n || n == myself) ? experimental : n->status.sptps;

		if(uses_sptps) {
			return 0;
		}
	}

	return ether_size;
}

static inline uint16_t rfc1624_update16(uint16_t old_csum, uint16_t old_w, uint16_t new_w) {
	uint32_t sum = ((uint32_t)(~old_csum) & 0xffffU) + ((uint32_t)(~old_w) & 0xffffU) + (uint32_t)new_w;
	sum = (sum & 0xffffU) + (sum >> 16);
	sum = (sum & 0xffffU) + (sum >> 16);
	return (uint16_t)(~sum & 0xffffU);
}

static void clamp_mss(const node_t *source, const node_t *dest, const node_t *via, vpn_packet_t *packet) {
	if(!source || !dest || packet->len < ether_size + 20) {
		return;
	}

	bool has_clamp_opt = (((via ? via->options : 0) | source->options | dest->options) & OPTION_CLAMP_MSS) != 0;

	size_t src_pad = ether_size - wire_eth_overhead(source);
	size_t dst_pad = ether_size - wire_eth_overhead(dest);
	uint16_t mtu = (uint16_t)(effective_node_mtu(source) + src_pad);
	uint16_t dest_mtu = (uint16_t)(effective_node_mtu(dest) + dst_pad);

	if(dest_mtu < mtu) {
		mtu = dest_mtu;
	}

	/* On TCP-only links (e.g. https) or while UDP PMTU discovery has not yet
	   converged on either leg, n->mtu starts at 1518 (MSS 1464 >= 1460), which
	   leaves 1500B TCP segments unclamped. Cap provisional/TCP-only MSS
	   calculation at 1400 (MSS 1346) so inner TCP segments always fit any
	   tunnel carrier without forcing multi-hop relays onto the meta stream. */
	if(has_clamp_opt) {
		uint16_t prov_src = (uint16_t)(1400 + src_pad);
		uint16_t prov_dst = (uint16_t)(1400 + dst_pad);
		uint16_t prov_cap = prov_src < prov_dst ? prov_src : prov_dst;

		if(mtu > prov_cap && (!node_leg_mtu_converged(source) || !node_leg_mtu_converged(dest))) {
			mtu = prov_cap;
		}
	}

	/* Find L3/TCP header */
	size_t start = ether_size;
	size_t avail_len = packet->len;
	uint16_t type = (uint16_t)DATA(packet)[12] << 8 | DATA(packet)[13];

	if(type == ETH_P_8021Q) {
		if(avail_len < 18 + 20) {
			return;
		}

		start += 4;
		type = (uint16_t)DATA(packet)[16] << 8 | DATA(packet)[17];
	}

	/* Even when ClampMSS is not explicitly configured, IPv6 links with an
	   effective inner MTU < 1280 (e.g. QUIC/Obfs ~1119) cannot signal < 1280
	   via ICMPv6 Packet Too Big (RFC 8200 minimum IPv6 MTU is 1280), so we must
	   clamp IPv6 TCP SYN MSS to prevent 1280B segments from blackholing. */
	if(!has_clamp_opt && !(type == ETH_P_IPV6 && (size_t)mtu < start + 1280)) {
		return;
	}

	if(type == ETH_P_IP) {
		if(avail_len < start + 20) {
			return;
		}

		/* IP in IP (RFC 2003) outer header */
		if(DATA(packet)[start + 9] == 4) {
			size_t outer_ihl = (size_t)(DATA(packet)[start] & 0x0f) * 4;

			if((DATA(packet)[start] >> 4) != 4 || outer_ihl < 20 || avail_len < start + outer_ihl + 20) {
				return;
			}

			uint16_t outer_off = ((uint16_t)DATA(packet)[start + 6] << 8) | DATA(packet)[start + 7];

			if((outer_off & 0x1fff) != 0) {
				return;
			}

			uint16_t outer_tot = ((uint16_t)DATA(packet)[start + 2] << 8) | DATA(packet)[start + 3];

			if(outer_tot < outer_ihl + 20 || start + outer_tot > avail_len) {
				return;
			}

			avail_len = start + outer_tot;
			start += outer_ihl;
		}

		if(avail_len < start + 20 || DATA(packet)[start + 9] != 6) {
			return;
		}

		size_t ihl = (size_t)(DATA(packet)[start] & 0x0f) * 4;

		if((DATA(packet)[start] >> 4) != 4 || ihl < 20 || avail_len < start + ihl + 20) {
			return;
		}

		uint16_t ip_off = ((uint16_t)DATA(packet)[start + 6] << 8) | DATA(packet)[start + 7];

		if((ip_off & 0x1fff) != 0) {
			return;
		}

		uint16_t ip_tot_len = ((uint16_t)DATA(packet)[start + 2] << 8) | DATA(packet)[start + 3];

		if(ip_tot_len < ihl + 20 || start + ip_tot_len > avail_len) {
			return;
		}

		avail_len = start + ip_tot_len;
		start += ihl;
	} else if(type == ETH_P_IPV6) {
		if(avail_len < start + 40 + 20 || (DATA(packet)[start] >> 4) != 6) {
			return;
		}

		uint16_t v6_plen = ((uint16_t)DATA(packet)[start + 4] << 8) | DATA(packet)[start + 5];

		if(v6_plen != 0) {
			if(v6_plen < 20 || start + 40 + (size_t)v6_plen > avail_len) {
				return;
			}

			avail_len = start + 40 + (size_t)v6_plen;
		}

		uint8_t nh = DATA(packet)[start + 6];
		start += 40;

		for(int ext = 0; ext < 8 && (nh == 0 || nh == 43 || nh == 44 || nh == 60); ext++) {
			if(avail_len < start + 8) {
				return;
			}

			if(nh == 44) {
				uint16_t frag_off_flags = ((uint16_t)DATA(packet)[start + 2] << 8) | DATA(packet)[start + 3];

				if((frag_off_flags & 0xfff8) != 0) {
					return;
				}

				nh = DATA(packet)[start];
				start += 8;
			} else {
				size_t extlen = ((size_t)DATA(packet)[start + 1] + 1) * 8;

				if(avail_len < start + extlen + 20) {
					return;
				}

				nh = DATA(packet)[start];
				start += extlen;
			}
		}

		if(nh != 6) {
			return;
		}
	} else {
		return;
	}

	size_t tcp_off = start;

	if(avail_len < tcp_off + 20) {
		return;
	}

	/* Only clamp MSS on TCP SYN segments (never touch non-SYN data/ACK/RST). */
	uint8_t tcp_flags = DATA(packet)[tcp_off + 13];

	if(!(tcp_flags & 0x02) || (tcp_flags & 0x04)) {
		return;
	}

	/* Use data offset field to calculate length of options field */
	int doff = DATA(packet)[tcp_off + 12] >> 4;

	if(doff <= 5) {
		return;
	}

	int len = (doff - 5) * 4;

	if(avail_len < tcp_off + 20 + (size_t)len) {
		return;
	}

	/* Search for MSS option header */
	for(int i = 0; i < len;) {
		if(DATA(packet)[tcp_off + 20 + i] == 0) {
			break;
		}

		if(DATA(packet)[tcp_off + 20 + i] == 1) {
			i++;
			continue;
		}

		if(i > len - 2 || i > len - DATA(packet)[tcp_off + 21 + i]) {
			break;
		}

		if(DATA(packet)[tcp_off + 20 + i] != 2) {
			if(DATA(packet)[tcp_off + 21 + i] < 2) {
				break;
			}

			i += DATA(packet)[tcp_off + 21 + i];
			continue;
		}

		if(DATA(packet)[tcp_off + 21 + i] != 4) {
			break;
		}

		if((size_t)mtu <= tcp_off + 20) {
			break;
		}

		/* Found it */
		size_t mss_val_off = tcp_off + 22 + (size_t)i;
		uint16_t oldmss = ((uint16_t)DATA(packet)[mss_val_off] << 8) | DATA(packet)[mss_val_off + 1];
		uint16_t newmss = (uint16_t)((size_t)mtu - tcp_off - 20);
		uint16_t csum = ((uint16_t)DATA(packet)[tcp_off + 16] << 8) | DATA(packet)[tcp_off + 17];

		if(oldmss <= newmss) {
			break;
		}

		logger(DEBUG_TRAFFIC, LOG_INFO, "Clamping MSS of packet from %s to %s to %d", source->name, dest->name, newmss);

		/* Update checksum per RFC 1624 on the 16-bit even-aligned word grid
		   relative to tcp_off. When NOPs place the 2-byte MSS value at an odd
		   offset relative to tcp_off, update both straddling 16-bit words. */
		if(((mss_val_off - tcp_off) & 1U) == 0) {
			csum = rfc1624_update16(csum, oldmss, newmss);
		} else {
			uint8_t prev_byte = DATA(packet)[mss_val_off - 1];
			uint8_t next_byte = (mss_val_off + 2 < avail_len) ? DATA(packet)[mss_val_off + 2] : 0;
			uint16_t old_w1 = ((uint16_t)prev_byte << 8) | (uint8_t)(oldmss >> 8);
			uint16_t new_w1 = ((uint16_t)prev_byte << 8) | (uint8_t)(newmss >> 8);
			uint16_t old_w2 = ((uint16_t)(oldmss & 0xffU) << 8) | next_byte;
			uint16_t new_w2 = ((uint16_t)(newmss & 0xffU) << 8) | next_byte;
			csum = rfc1624_update16(csum, old_w1, new_w1);
			csum = rfc1624_update16(csum, old_w2, new_w2);
		}

		DATA(packet)[mss_val_off] = (uint8_t)(newmss >> 8);
		DATA(packet)[mss_val_off + 1] = (uint8_t)(newmss & 0xffU);
		DATA(packet)[tcp_off + 16] = (uint8_t)(csum >> 8);
		DATA(packet)[tcp_off + 17] = (uint8_t)(csum & 0xffU);
		break;
	}
}

static void age_subnets(void *data) {
	(void)data;
	bool left = false;

	for splay_each(subnet_t, s, &myself->subnet_tree) {
		if(s->expires && s->expires < now.tv_sec) {
			if(debug_level >= DEBUG_TRAFFIC) {
				char netstr[MAXNETSTR];

				if(net2str(netstr, sizeof(netstr), s)) {
					logger(DEBUG_TRAFFIC, LOG_INFO, "Subnet %s expired", netstr);
				}
			}

			for list_each(connection_t, c, &connection_list)
				if(c->edge) {
					send_del_subnet(c, s);
				}

			subnet_del(myself, s);
		} else {
			if(s->expires) {
				left = true;
			}
		}
	}

	if(left)
		timeout_set(&age_subnets_timeout, &(struct timeval) {
		10, jitter()
	});
}

static void learn_mac(mac_t *address) {
	subnet_t *subnet = lookup_subnet_mac(myself, address);

	/* If we don't know this MAC address yet, store it */

	if(!subnet) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Learned new MAC address %x:%x:%x:%x:%x:%x",
		       address->x[0], address->x[1], address->x[2], address->x[3],
		       address->x[4], address->x[5]);

		subnet = new_subnet();
		subnet->type = SUBNET_MAC;
		subnet->expires = now.tv_sec + macexpire;
		subnet->net.mac.address = *address;
		subnet->weight = 10;
		subnet_add(myself, subnet);
		subnet_update(myself, subnet, true);

		/* And tell all other tinc daemons it's our MAC */

		for list_each(connection_t, c, &connection_list)
			if(c->edge) {
				send_add_subnet(c, subnet);
			}

		if(!age_subnets_timeout.cb) {
			timeout_add(&age_subnets_timeout, age_subnets, NULL, &(struct timeval) {
				10, jitter()
			});
		}
	} else {
		if(subnet->expires) {
			subnet->expires = now.tv_sec + macexpire;
		}
	}
}

static void route_broadcast(node_t *source, vpn_packet_t *packet) {
	if(decrement_ttl && source != myself)
		if(!do_decrement_ttl(source, packet)) {
			return;
		}

	broadcast_packet(source, packet);
}

/* RFC 791 */

static void fragment_ipv4_packet(node_t *dest, vpn_packet_t *packet, length_t ether_size, uint16_t path_mtu) {
	struct ip ip;
	vpn_packet_t fragment;
	size_t todo, ihl, sub_ihl;
	uint8_t *offset;
	uint8_t sub_opts[40];
	uint16_t raw_off, origf, ip_tot_len;
	uint32_t byte_off;

	if(packet->len < ether_size + ip_size) {
		return;
	}

	memcpy(&ip, DATA(packet) + ether_size, ip_size);
	fragment.priority = packet->priority;
	fragment.offset = DEFAULT_PACKET_OFFSET;

	ihl = (size_t)ip.ip_hl * 4;

	if(ihl < ip_size || ihl > 60 || packet->len < ether_size + ihl) {
		return;
	}

	ip_tot_len = ntohs(ip.ip_len);

	if(ip_tot_len < ihl || ether_size + ip_tot_len > packet->len) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Length of packet (%d) doesn't match length in IPv4 header (%lu)", packet->len, (unsigned long)(ether_size + ip_tot_len));
		return;
	}

	todo = ip_tot_len - ihl;

	raw_off = ntohs(ip.ip_off);
	origf = (raw_off & ~IP_OFFMASK) & ~IP_DF;
	byte_off = (uint32_t)(raw_off & IP_OFFMASK) * 8U;

	if(byte_off + todo > 65535U || ((origf & IP_MF) && (todo & 7U) != 0)) {
		return;
	}

	/* Per RFC 791, non-first sub-fragments only include IPv4 options that have
	   the copy flag (0x80) set, padded to a 4-byte boundary with EOL (0). */
	sub_ihl = ip_size;
	memset(sub_opts, 0, sizeof(sub_opts));

	if(ihl > ip_size) {
		const uint8_t *opts = DATA(packet) + ether_size + ip_size;
		size_t opt_total = ihl - ip_size;
		size_t sub_pos = 0;

		for(size_t i = 0; i < opt_total;) {
			uint8_t opt_type = opts[i];

			if(opt_type == 0) {
				break;
			}

			if(opt_type == 1) {
				i++;
				continue;
			}

			if(i + 1 >= opt_total) {
				return;
			}

			uint8_t opt_len = opts[i + 1];

			if(opt_len < 2 || i + opt_len > opt_total) {
				return;
			}

			if(opt_type & 0x80) {
				memcpy(sub_opts + sub_pos, opts + i, opt_len);
				sub_pos += opt_len;
			}

			i += opt_len;
		}

		while(sub_pos & 3U) {
			sub_opts[sub_pos++] = 0;
		}

		sub_ihl = ip_size + sub_pos;
	}

	logger(DEBUG_TRAFFIC, LOG_INFO, "Fragmenting packet of %d bytes to %s (%s)", packet->len, dest->name, dest->hostname);

	offset = DATA(packet) + ether_size + ihl;
	size_t eff_mtu = MAX((size_t)path_mtu, 590U);

	if(eff_mtu <= ether_size + ihl) {
		return;
	}

	if(ip.ip_id == 0 && (raw_off & (IP_MF | IP_OFFMASK)) == 0) {
		static uint16_t frag_id_seq = 1;
		uint16_t next_id = ++frag_id_seq;

		if(!next_id) {
			next_id = ++frag_id_seq;
		}

		ip.ip_id = htons(next_id);
	}

	bool first_frag = true;

	while(todo) {
		size_t cur_ihl = first_frag ? ihl : sub_ihl;

		if(eff_mtu <= ether_size + cur_ihl) {
			return;
		}

		size_t maxlen = (eff_mtu - ether_size - cur_ihl) & ~(size_t)0x7U;

		if(!maxlen) {
			return;
		}

		size_t len = todo > maxlen ? maxlen : todo;
		memcpy(DATA(&fragment) + ether_size + cur_ihl, offset, len);
		todo -= len;
		offset += len;

		uint16_t frag_units = (uint16_t)(byte_off / 8U);
		ip.ip_hl = (unsigned int)(cur_ihl / 4U);
		ip.ip_len = htons((uint16_t)(cur_ihl + len));
		ip.ip_off = htons((uint16_t)(frag_units | origf | (todo ? IP_MF : 0)));
		ip.ip_sum = 0;
		memcpy(DATA(&fragment), DATA(packet), ether_size);

		if(cur_ihl > ip_size) {
			if(first_frag) {
				memcpy(DATA(&fragment) + ether_size + ip_size, DATA(packet) + ether_size + ip_size, cur_ihl - ip_size);
			} else {
				memcpy(DATA(&fragment) + ether_size + ip_size, sub_opts, cur_ihl - ip_size);
			}
		}

		memcpy(DATA(&fragment) + ether_size, &ip, ip_size);
		uint16_t csum = inet_checksum(DATA(&fragment) + ether_size, cur_ihl, 0xFFFF);
		memcpy(DATA(&fragment) + ether_size + offsetof(struct ip, ip_sum), &csum, sizeof(csum));
		fragment.len = (length_t)(ether_size + cur_ihl + len);

		send_packet(dest, &fragment);

		byte_off += (uint32_t)len;
		first_frag = false;
	}
}

static bool sockaddr_matches_v4_port(const sockaddr_t *sa, const uint8_t dst_ip[4], uint16_t dst_port) {
	if(!sa || !dst_port) {
		return false;
	}

	if(sa->sa.sa_family == AF_INET) {
		return ntohs(sa->in.sin_port) == dst_port &&
		       memcmp(&sa->in.sin_addr, dst_ip, 4) == 0;
	}

	if(sa->sa.sa_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&sa->in6.sin6_addr)) {
		return ntohs(sa->in6.sin6_port) == dst_port &&
		       memcmp(&sa->in6.sin6_addr.s6_addr[12], dst_ip, 4) == 0;
	}

	return false;
}

static bool sockaddr_matches_v6_port(const sockaddr_t *sa, const uint8_t dst_ip[16], uint16_t dst_port) {
	if(!sa || !dst_port || sa->sa.sa_family != AF_INET6) {
		return false;
	}

	return ntohs(sa->in6.sin6_port) == dst_port &&
	       memcmp(&sa->in6.sin6_addr, dst_ip, 16) == 0;
}

static bool node_matches_outer_udp_v4(node_t *n, const uint8_t dst_ip[4], uint16_t dst_port) {
	if(sockaddr_matches_v4_port(&n->address, dst_ip, dst_port)) {
		return true;
	}

	for(int i = 0; i < MAX_NODE_PATHS; i++) {
		if(n->paths[i].active && sockaddr_matches_v4_port(&n->paths[i].addr, dst_ip, dst_port)) {
			return true;
		}
	}

	for splay_each(edge_t, e, &n->edge_tree) {
		if(sockaddr_matches_v4_port(&e->address, dst_ip, dst_port) ||
		                sockaddr_matches_v4_port(&e->local_address, dst_ip, dst_port)) {
			return true;
		}
	}

	return false;
}

static bool node_matches_outer_udp_v6(node_t *n, const uint8_t dst_ip[16], uint16_t dst_port) {
	if(sockaddr_matches_v6_port(&n->address, dst_ip, dst_port)) {
		return true;
	}

	for(int i = 0; i < MAX_NODE_PATHS; i++) {
		if(n->paths[i].active && sockaddr_matches_v6_port(&n->paths[i].addr, dst_ip, dst_port)) {
			return true;
		}
	}

	for splay_each(edge_t, e, &n->edge_tree) {
		if(sockaddr_matches_v6_port(&e->address, dst_ip, dst_port) ||
		                sockaddr_matches_v6_port(&e->local_address, dst_ip, dst_port)) {
			return true;
		}
	}

	return false;
}

static void suppress_looped_udp_peer(node_t *n, bool is_v6, const uint8_t *dst_ip, uint16_t dst_port) {
	n->status.udp_confirmed = false;
	n->status.udp_addr_confirmed = false;
	n->udp_ping_rtt = -1;
	n->udp_loop_suppress_until = now.tv_sec + 60;

	for(int i = 0; i < MAX_NODE_PATHS; i++) {
		if(!n->paths[i].active) {
			continue;
		}

		bool match = is_v6
		             ? sockaddr_matches_v6_port(&n->paths[i].addr, dst_ip, dst_port)
		             : sockaddr_matches_v4_port(&n->paths[i].addr, dst_ip, dst_port);

		if(match) {
			n->paths[i].active = false;
			n->paths[i].confirmed = false;
		}
	}

	if(n->last_loop_warn + 30 <= now.tv_sec) {
		n->last_loop_warn = now.tv_sec;
		logger(DEBUG_ALWAYS, LOG_WARNING,
		       "Dropped self-encapsulated outer UDP packet looping back via VPN toward %s (port %u); suppressing direct UDP for 60s",
		       n->name ? n->name : "unknown", (unsigned)dst_port);
	}
}

bool route_drop_self_looped_outer_packet(node_t *source, const vpn_packet_t *packet) {
	if(source != myself || !packet || packet->len < ether_size) {
		return false;
	}

	const uint8_t *data = DATA(packet);
	uint16_t ethertype = (uint16_t)(((uint16_t)data[12] << 8) | data[13]);

	if(ethertype == ETH_P_IP) {
		if(packet->len < ether_size + ip_size) {
			return false;
		}

		const uint8_t *iph = data + ether_size;

		if((iph[0] >> 4) != 4) {
			return false;
		}

		size_t ihl = (size_t)(iph[0] & 0x0f) * 4;
		uint16_t frag_off = (uint16_t)(((uint16_t)(iph[6] & 0x1f) << 8) | iph[7]);

		if(ihl < ip_size || frag_off != 0 || packet->len < ether_size + ihl + 4) {
			return false;
		}

		uint8_t proto = iph[9];
		const uint8_t *dst_ip = iph + 16;
		const uint8_t *l4 = iph + ihl;
		uint16_t src_port = (uint16_t)(((uint16_t)l4[0] << 8) | l4[1]);
		uint16_t dst_port = (uint16_t)(((uint16_t)l4[2] << 8) | l4[3]);

		if(!src_port || !dst_port) {
			return false;
		}

		if(proto == IPPROTO_UDP && net_is_local_outer_udp_port(src_port)) {
			for splay_each(node_t, n, &node_tree) {
				if(n == myself) {
					continue;
				}

				if(node_matches_outer_udp_v4(n, dst_ip, dst_port)) {
					suppress_looped_udp_peer(n, false, dst_ip, dst_port);
					return true;
				}
			}

			return false;
		}

		if(proto == IPPROTO_TCP) {
			static time_t last_tcp_loop_warn = 0;

			for list_each(connection_t, c, &connection_list) {
				if((c->socket < 0 && !c->local_tcp_port) || !sockaddr_matches_v4_port(&c->address, dst_ip, dst_port)) {
					continue;
				}

				uint16_t lport = c->local_tcp_port ? c->local_tcp_port : socket_local_port(c->socket);

				if(lport && !c->local_tcp_port) {
					c->local_tcp_port = lport;
				}

				if(lport == src_port) {
					if(last_tcp_loop_warn + 30 <= now.tv_sec) {
						last_tcp_loop_warn = now.tv_sec;
						logger(DEBUG_ALWAYS, LOG_WARNING,
						       "Dropped self-encapsulated outer TCP packet looping back via VPN toward %s (port %u)",
						       c->name ? c->name : "unknown", (unsigned)dst_port);
					}

					return true;
				}
			}
		}

		return false;
	}

	if(ethertype == ETH_P_IPV6) {
		if(packet->len < ether_size + ip6_size + 4) {
			return false;
		}

		const uint8_t *ip6 = data + ether_size;

		if((ip6[0] >> 4) != 6) {
			return false;
		}

		uint8_t proto = ip6[6];
		const uint8_t *dst_ip = ip6 + 24;
		const uint8_t *l4 = ip6 + ip6_size;
		uint16_t src_port = (uint16_t)(((uint16_t)l4[0] << 8) | l4[1]);
		uint16_t dst_port = (uint16_t)(((uint16_t)l4[2] << 8) | l4[3]);

		if(!src_port || !dst_port) {
			return false;
		}

		if(proto == IPPROTO_UDP && net_is_local_outer_udp_port(src_port)) {
			for splay_each(node_t, n, &node_tree) {
				if(n == myself) {
					continue;
				}

				if(node_matches_outer_udp_v6(n, dst_ip, dst_port)) {
					suppress_looped_udp_peer(n, true, dst_ip, dst_port);
					return true;
				}
			}

			return false;
		}

		if(proto == IPPROTO_TCP) {
			static time_t last_tcp6_loop_warn = 0;

			for list_each(connection_t, c, &connection_list) {
				if((c->socket < 0 && !c->local_tcp_port) || !sockaddr_matches_v6_port(&c->address, dst_ip, dst_port)) {
					continue;
				}

				uint16_t lport = c->local_tcp_port ? c->local_tcp_port : socket_local_port(c->socket);

				if(lport && !c->local_tcp_port) {
					c->local_tcp_port = lport;
				}

				if(lport == src_port) {
					if(last_tcp6_loop_warn + 30 <= now.tv_sec) {
						last_tcp6_loop_warn = now.tv_sec;
						logger(DEBUG_ALWAYS, LOG_WARNING,
						       "Dropped self-encapsulated outer TCP/IPv6 packet looping back via VPN toward %s (port %u)",
						       c->name ? c->name : "unknown", (unsigned)dst_port);
					}

					return true;
				}
			}
		}
	}

	return false;
}

static void route_ipv4(node_t *source, vpn_packet_t *packet) {
	if(!checklength(source, packet, ether_size + ip_size)) {
		return;
	}

	if(source == myself && route_drop_self_looped_outer_packet(source, packet)) {
		return;
	}

	subnet_t *subnet;
	node_t *via;
	ipv4_t dest;

	memcpy(&dest, &DATA(packet)[30], sizeof(dest));
	subnet = lookup_subnet_ipv4(&dest);

	if(!subnet) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet from %s (%s): unknown IPv4 destination address %d.%d.%d.%d",
		       source->name, source->hostname,
		       dest.x[0],
		       dest.x[1],
		       dest.x[2],
		       dest.x[3]);

		route_ipv4_unreachable(source, packet, ether_size, ICMP_DEST_UNREACH, ICMP_NET_UNKNOWN);
		return;
	}

	if(!subnet->owner) {
		route_broadcast(source, packet);
		return;
	}

	if(subnet->owner == source) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Packet looping back to %s (%s)!", source->name, source->hostname);
		return;
	}

	if(!subnet->owner->status.reachable) {
		route_ipv4_unreachable(source, packet, ether_size, ICMP_DEST_UNREACH, ICMP_NET_UNREACH);
		return;
	}

	if(forwarding_mode == FMODE_OFF && source != myself && subnet->owner != myself) {
		route_ipv4_unreachable(source, packet, ether_size, ICMP_DEST_UNREACH, ICMP_NET_ANO);
		return;
	}

	if((decrement_ttl || diag_is_probe_ipv4(packet)) && source != myself && subnet->owner != myself)
		if(!do_decrement_ttl(source, packet)) {
			return;
		}

	if(priorityinheritance) {
		packet->priority = DATA(packet)[15];
	}

	via = (subnet->owner->via == myself) ? subnet->owner->nexthop : subnet->owner->via;

	if(via == source) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "Routing loop for packet from %s (%s)!", source->name, source->hostname);
		return;
	}

	if(directonly && subnet->owner != via) {
		route_ipv4_unreachable(source, packet, ether_size, ICMP_DEST_UNREACH, ICMP_NET_ANO);
		return;
	}

	uint16_t path_mtu = effective_node_mtu(subnet->owner);
	size_t wire_eth = wire_eth_overhead(subnet->owner);
	uint16_t ip_mtu = ((size_t)path_mtu > wire_eth + 576) ? (uint16_t)((size_t)path_mtu - wire_eth) : 576;
	uint16_t frame_mtu = (uint16_t)(ip_mtu + ether_size);

	if(via && packet->len > frame_mtu && via != myself) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Packet for %s (%s) length %d larger than MTU %d", subnet->owner->name, subnet->owner->hostname, (int)(packet->len - ether_size), ip_mtu);

		/* RFC 9000 §14.1 requires QUIC Initial UDP datagrams to be at least
		   1200 bytes (1228 B IPv4, 1242 B with Ethernet header) with DF=1.
		   When a tunnel hop uses a carrier whose ceiling is below 1280 B
		   inner IPv4 MTU (e.g. quic at 1119 B frame / 1105 B IPv4), returning
		   ICMP_FRAG_NEEDED (mtu = 1105) deadlocks QUIC/HTTP3 (YouTube, Cronet).
		   Transparently fragment user UDP packets across the tunnel when
		   ip_mtu < 1280 so the exit/peer kernel reassembles them cleanly. */
		bool is_udp = (DATA(packet)[23] == IPPROTO_UDP) && !diag_is_probe_ipv4(packet);

		if((DATA(packet)[20] & 0x40) && (!is_udp || ip_mtu >= 1280)) {
			packet->len = frame_mtu;
			route_ipv4_unreachable(source, packet, ether_size, ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED);
		} else {
			fragment_ipv4_packet(subnet->owner, packet, ether_size, frame_mtu);
		}

		return;
	}

	clamp_mss(source, subnet->owner, via, packet);

	if(subnet->owner == myself && diag_intercept_ipv4(source, packet)) {
		return;
	}

	send_packet(subnet->owner, packet);
}

static void route_neighborsol(node_t *source, vpn_packet_t *packet);

static void route_ipv6(node_t *source, vpn_packet_t *packet) {
	if(!checklength(source, packet, ether_size + ip6_size)) {
		return;
	}

	if(source == myself && route_drop_self_looped_outer_packet(source, packet)) {
		return;
	}

	if(DATA(packet)[20] == IPPROTO_ICMPV6 && checklength(source, packet, ether_size + ip6_size + icmp6_size) && DATA(packet)[54] == ND_NEIGHBOR_SOLICIT) {
		route_neighborsol(source, packet);
		return;
	}

	subnet_t *subnet;
	node_t *via;
	ipv6_t dest;

	memcpy(&dest, &DATA(packet)[38], sizeof(dest));
	subnet = lookup_subnet_ipv6(&dest);

	if(!subnet) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet from %s (%s): unknown IPv6 destination address %hx:%hx:%hx:%hx:%hx:%hx:%hx:%hx",
		       source->name, source->hostname,
		       ntohs(dest.x[0]),
		       ntohs(dest.x[1]),
		       ntohs(dest.x[2]),
		       ntohs(dest.x[3]),
		       ntohs(dest.x[4]),
		       ntohs(dest.x[5]),
		       ntohs(dest.x[6]),
		       ntohs(dest.x[7]));

		route_ipv6_unreachable(source, packet, ether_size, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADDR);
		return;
	}

	if(!subnet->owner) {
		route_broadcast(source, packet);
		return;
	}

	if(subnet->owner == source) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Packet looping back to %s (%s)!", source->name, source->hostname);
		return;
	}

	if(!subnet->owner->status.reachable) {
		route_ipv6_unreachable(source, packet, ether_size, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE);
		return;
	}

	if(forwarding_mode == FMODE_OFF && source != myself && subnet->owner != myself) {
		route_ipv6_unreachable(source, packet, ether_size, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN);
		return;
	}

	if(decrement_ttl && source != myself && subnet->owner != myself)
		if(!do_decrement_ttl(source, packet)) {
			return;
		}

	if(priorityinheritance) {
		packet->priority = ((DATA(packet)[14] & 0x0f) << 4) | (DATA(packet)[15] >> 4);
	}

	via = (subnet->owner->via == myself) ? subnet->owner->nexthop : subnet->owner->via;

	if(via == source) {
		logger(DEBUG_TRAFFIC, LOG_ERR, "Routing loop for packet from %s (%s)!", source->name, source->hostname);
		return;
	}

	if(directonly && subnet->owner != via) {
		route_ipv6_unreachable(source, packet, ether_size, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN);
		return;
	}

	uint16_t path_mtu = effective_node_mtu(subnet->owner);
	size_t wire_eth = wire_eth_overhead(subnet->owner);
	uint16_t ip6_mtu = ((size_t)path_mtu > wire_eth + 1280) ? (uint16_t)((size_t)path_mtu - wire_eth) : 1280;
	uint16_t frame_mtu = (uint16_t)(ip6_mtu + ether_size);

	if(via && packet->len > frame_mtu && via != myself) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Packet for %s (%s) length %d larger than MTU %d", subnet->owner->name, subnet->owner->hostname, (int)(packet->len - ether_size), ip6_mtu);
		packet->len = frame_mtu;
		route_ipv6_unreachable(source, packet, ether_size, ICMP6_PACKET_TOO_BIG, 0);
		return;
	}

	clamp_mss(source, subnet->owner, via, packet);

	send_packet(subnet->owner, packet);
}

/* RFC 2461 */

static void route_neighborsol(node_t *source, vpn_packet_t *packet) {
	struct ip6_hdr ip6;
	struct nd_neighbor_solicit ns;
	struct nd_opt_hdr opt;
	subnet_t *subnet;
	uint16_t checksum;
	bool has_opt = false;

	struct {
		struct in6_addr ip6_src;
		struct in6_addr ip6_dst;
		uint32_t length;
		uint32_t next;
	} pseudo;

	if(!checklength(source, packet, ether_size + ip6_size + ns_size)) {
		return;
	}

	if(source != myself) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Got neighbor solicitation request from %s (%s) while in router mode!", source->name, source->hostname);
		return;
	}

	/* Copy headers from packet to structs on the stack */

	memcpy(&ip6, DATA(packet) + ether_size, ip6_size);
	uint16_t plen = ntohs(ip6.ip6_plen);

	if(ip6.ip6_nxt != IPPROTO_ICMPV6 || plen < ns_size || (size_t)packet->len < ether_size + ip6_size + (size_t)plen) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: invalid IPv6 payload length (%u) for neighbor solicitation", plen);
		return;
	}

	memcpy(&ns, DATA(packet) + ether_size + ip6_size, ns_size);

	/* First, snatch the source address from the neighbor solicitation packet */

	if(overwrite_mac) {
		memcpy(mymac.x, DATA(packet) + ETH_ALEN, ETH_ALEN);
	}

	/* Check if this is a valid neighbor solicitation request (RFC 4861 §7.1.1) */

	if(ns.nd_ns_hdr.icmp6_type != ND_NEIGHBOR_SOLICIT || ns.nd_ns_hdr.icmp6_code != 0 ||
	                IN6_IS_ADDR_MULTICAST(&ns.nd_ns_target)) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: received unknown type neighbor solicitation request");
		return;
	}

	for(size_t opt_pos = ns_size; opt_pos < plen;) {
		if(opt_pos + opt_size > plen) {
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: truncated option in neighbor solicitation request");
			return;
		}

		struct nd_opt_hdr cur_opt;
		memcpy(&cur_opt, DATA(packet) + ether_size + ip6_size + opt_pos, opt_size);

		if(cur_opt.nd_opt_len == 0) {
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: zero-length option in neighbor solicitation request");
			return;
		}

		size_t cur_len = (size_t)cur_opt.nd_opt_len * 8U;

		if(opt_pos + cur_len > plen) {
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: option exceeds payload in neighbor solicitation request");
			return;
		}

		if(cur_opt.nd_opt_type == ND_OPT_SOURCE_LINKADDR) {
			if(IN6_IS_ADDR_UNSPECIFIED(&ip6.ip6_src) || cur_len < opt_size + ETH_ALEN) {
				logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: invalid source link-layer option in neighbor solicitation request");
				return;
			}

			has_opt = true;
		}

		opt_pos += cur_len;
	}

	/* Create pseudo header and verify checksum over the full ICMPv6 payload */

	pseudo.ip6_src = ip6.ip6_src;
	pseudo.ip6_dst = ip6.ip6_dst;
	pseudo.length = htonl(plen);
	pseudo.next = htonl(IPPROTO_ICMPV6);

	checksum = inet_checksum(&pseudo, sizeof(pseudo), 0xFFFF);
	checksum = inet_checksum(DATA(packet) + ether_size + ip6_size, plen, checksum);

	if(checksum) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: checksum error for neighbor solicitation request");
		return;
	}

	/* Check if the IPv6 address exists on the VPN */

	ipv6_t target_v6;
	memcpy(&target_v6, &ns.nd_ns_target, sizeof(target_v6));
	subnet = lookup_subnet_ipv6(&target_v6);

	if(!subnet) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: neighbor solicitation request for unknown address %hx:%hx:%hx:%hx:%hx:%hx:%hx:%hx",
		       ntohs(target_v6.x[0]),
		       ntohs(target_v6.x[1]),
		       ntohs(target_v6.x[2]),
		       ntohs(target_v6.x[3]),
		       ntohs(target_v6.x[4]),
		       ntohs(target_v6.x[5]),
		       ntohs(target_v6.x[6]),
		       ntohs(target_v6.x[7]));

		return;
	}

	/* Check if it is for our own subnet */

	if(subnet->owner == myself) {
		return;        /* silently ignore */
	}

	if(IN6_IS_ADDR_UNSPECIFIED(&ip6.ip6_src)) {
		return;
	}

	if(decrement_ttl)
		if(!do_decrement_ttl(source, packet)) {
			return;
		}

	/* Create neighbor advertisement reply */

	uint16_t na_len = (uint16_t)(has_opt ? (ns_size + opt_size + ETH_ALEN) : ns_size);

	if(DEFAULT_PACKET_OFFSET + ether_size + ip6_size + na_len > MAXSIZE) {
		return;
	}

	memcpy(DATA(packet), DATA(packet) + ETH_ALEN, ETH_ALEN); /* copy destination address */
	DATA(packet)[ETH_ALEN * 2 - 1] ^= 0xFF;                  /* mangle source address so it looks like it's not from us */

	ip6.ip6_dst = ip6.ip6_src;                               /* swap destination and source protocol address */
	ip6.ip6_src = ns.nd_ns_target;
	ip6.ip6_plen = htons(na_len);
	ip6.ip6_hlim = 255;

	if(has_opt) {
		memcpy(DATA(packet) + ether_size + ip6_size + ns_size + opt_size, DATA(packet) + ETH_ALEN, ETH_ALEN);        /* add fake source hard addr */
	}

	ns.nd_ns_cksum = 0;
	ns.nd_ns_type = ND_NEIGHBOR_ADVERT;
	ns.nd_ns_reserved = htonl(0x40000000UL);                 /* Set solicited flag */
	opt.nd_opt_type = ND_OPT_TARGET_LINKADDR;
	opt.nd_opt_len = 1;

	/* Create pseudo header */

	pseudo.ip6_src = ip6.ip6_src;
	pseudo.ip6_dst = ip6.ip6_dst;
	pseudo.length = htonl(na_len);
	pseudo.next = htonl(IPPROTO_ICMPV6);

	/* Generate checksum */

	checksum = inet_checksum(&pseudo, sizeof(pseudo), 0xFFFF);
	checksum = inet_checksum(&ns, ns_size, checksum);

	if(has_opt) {
		checksum = inet_checksum(&opt, opt_size, checksum);
		checksum = inet_checksum(DATA(packet) + ether_size + ip6_size + ns_size + opt_size, ETH_ALEN, checksum);
	}

	ns.nd_ns_hdr.icmp6_cksum = checksum;

	/* Copy structs on stack back to packet */

	memcpy(DATA(packet) + ether_size, &ip6, ip6_size);
	memcpy(DATA(packet) + ether_size + ip6_size, &ns, ns_size);

	if(has_opt) {
		memcpy(DATA(packet) + ether_size + ip6_size + ns_size, &opt, opt_size);
	}

	packet->len = (length_t)(ether_size + ip6_size + na_len);
	send_packet(source, packet);
}

/* RFC 826 */

static void route_arp(node_t *source, vpn_packet_t *packet) {
	struct ether_arp arp;
	subnet_t *subnet;
	struct in_addr addr;

	if(!checklength(source, packet, ether_size + arp_size)) {
		return;
	}

	if(source != myself) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Got ARP request from %s (%s) while in router mode!", source->name, source->hostname);
		return;
	}

	/* First, snatch the source address from the ARP packet */

	if(overwrite_mac) {
		memcpy(mymac.x, DATA(packet) + ETH_ALEN, ETH_ALEN);
	}

	/* Copy headers from packet to structs on the stack */

	memcpy(&arp, DATA(packet) + ether_size, arp_size);

	/* Check if this is a valid ARP request */

	if(ntohs(arp.arp_hrd) != ARPHRD_ETHER || ntohs(arp.arp_pro) != ETH_P_IP ||
	                arp.arp_hln != ETH_ALEN || arp.arp_pln != sizeof(addr) || ntohs(arp.arp_op) != ARPOP_REQUEST) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: received unknown type ARP request");
		return;
	}

	/* Check if the IPv4 address exists on the VPN */

	subnet = lookup_subnet_ipv4((ipv4_t *) &arp.arp_tpa);

	if(!subnet) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet: ARP request for unknown address %d.%d.%d.%d",
		       arp.arp_tpa[0], arp.arp_tpa[1], arp.arp_tpa[2],
		       arp.arp_tpa[3]);
		return;
	}

	/* Check if it is for our own subnet */

	if(subnet->owner == myself) {
		return;        /* silently ignore */
	}

	if(decrement_ttl)
		if(!do_decrement_ttl(source, packet)) {
			return;
		}

	memcpy(&addr, arp.arp_tpa, sizeof(addr));                 /* save protocol addr */
	memcpy(arp.arp_tpa, arp.arp_spa, sizeof(addr));           /* swap destination and source protocol address */
	memcpy(arp.arp_spa, &addr, sizeof(addr));                 /* ... */

	memcpy(arp.arp_tha, arp.arp_sha, ETH_ALEN);              /* set target hard/proto addr */
	memcpy(arp.arp_sha, DATA(packet) + ETH_ALEN, ETH_ALEN);  /* set source hard/proto addr */
	arp.arp_sha[ETH_ALEN - 1] ^= 0xFF;                       /* for consistency with route_packet() */
	arp.arp_op = htons(ARPOP_REPLY);

	/* Copy structs on stack back to packet */

	memcpy(DATA(packet) + ether_size, &arp, arp_size);

	send_packet(source, packet);
}

static void route_mac(node_t *source, vpn_packet_t *packet) {
	subnet_t *subnet;
	mac_t dest;

	/* Learn source address */

	if(source == myself) {
		mac_t src;
		memcpy(&src, &DATA(packet)[6], sizeof(src));
		learn_mac(&src);
	}

	/* Lookup destination address */

	memcpy(&dest, &DATA(packet)[0], sizeof(dest));
	subnet = lookup_subnet_mac(NULL, &dest);

	if(!subnet || !subnet->owner) {
		route_broadcast(source, packet);
		return;
	}

	if(subnet->owner == source) {
		logger(DEBUG_TRAFFIC, LOG_WARNING, "Packet looping back to %s (%s)!", source->name, source->hostname);
		return;
	}

	if(forwarding_mode == FMODE_OFF && source != myself && subnet->owner != myself) {
		return;
	}

	if(decrement_ttl && source != myself && subnet->owner != myself)
		if(!do_decrement_ttl(source, packet)) {
			return;
		}

	uint16_t type = DATA(packet)[12] << 8 | DATA(packet)[13];

	if(priorityinheritance) {
		if(type == ETH_P_IP && packet->len >= ether_size + ip_size) {
			packet->priority = DATA(packet)[15];
		} else if(type == ETH_P_IPV6 && packet->len >= ether_size + ip6_size) {
			packet->priority = ((DATA(packet)[14] & 0x0f) << 4) | (DATA(packet)[15] >> 4);
		}
	}

	// Handle packets larger than PMTU

	node_t *via = (subnet->owner->via == myself) ? subnet->owner->nexthop : subnet->owner->via;

	if(directonly && subnet->owner != via) {
		return;
	}

	uint16_t path_mtu = effective_node_mtu(subnet->owner);

	if(via && packet->len > path_mtu && via != myself) {
		logger(DEBUG_TRAFFIC, LOG_INFO, "Packet for %s (%s) length %d larger than MTU %d", subnet->owner->name, subnet->owner->hostname, packet->len, path_mtu);
		length_t ethlen = 14;

		if(type == ETH_P_8021Q) {
			type = DATA(packet)[16] << 8 | DATA(packet)[17];
			ethlen += 4;
		}

		if(type == ETH_P_IP && packet->len > 576 + ethlen) {
			if(DATA(packet)[6 + ethlen] & 0x40) {
				packet->len = path_mtu;
				route_ipv4_unreachable(source, packet, ethlen, ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED);
			} else {
				fragment_ipv4_packet(subnet->owner, packet, ethlen, path_mtu);
			}

			return;
		} else if(type == ETH_P_IPV6) {
			uint16_t min_ip6_frame = (uint16_t)(1280 + ethlen);
			uint16_t eff_frame_mtu = path_mtu > min_ip6_frame ? path_mtu : min_ip6_frame;

			if(packet->len > eff_frame_mtu) {
				packet->len = eff_frame_mtu;
				route_ipv6_unreachable(source, packet, ethlen, ICMP6_PACKET_TOO_BIG, 0);
				return;
			}
		}
	}

	clamp_mss(source, subnet->owner, via, packet);

	send_packet(subnet->owner, packet);
}

static void send_pcap(vpn_packet_t *packet) {
	pcap = false;

	for list_each(connection_t, c, &connection_list) {
		if(!c->status.pcap) {
			continue;
		}

		pcap = true;
		int len = packet->len;

		if(c->outmaclength && c->outmaclength < len) {
			len = c->outmaclength;
		}

		if(len <= 0) {
			continue;
		}

		size_t cap = (size_t)(maxoutbufsize > 0 ? maxoutbufsize : 16 * 1024 * 1024);

		if(c->outbuf.len + c->transport_outbuf_len + (size_t)len + 64 > cap) {
			continue;
		}

		if(send_request(c, "%d %d %d", CONTROL, REQ_PCAP, len)) {
			send_meta(c, DATA(packet), len);
		}
	}
}

void route(node_t *source, vpn_packet_t *packet) {
	if(pcap) {
		send_pcap(packet);
	}

	if(forwarding_mode == FMODE_KERNEL && source != myself) {
		send_packet(myself, packet);
		return;
	}

	if(!checklength(source, packet, ether_size)) {
		return;
	}

	uint16_t type = DATA(packet)[12] << 8 | DATA(packet)[13];

	switch(routing_mode) {
	case RMODE_ROUTER:
		switch(type) {
		case ETH_P_ARP:
			route_arp(source, packet);
			break;

		case ETH_P_IP:
			route_ipv4(source, packet);
			break;

		case ETH_P_IPV6:
			route_ipv6(source, packet);
			break;

		default:
			logger(DEBUG_TRAFFIC, LOG_WARNING, "Cannot route packet from %s (%s): unknown type %hx", source->name, source->hostname, type);
			break;
		}

		break;

	case RMODE_SWITCH:
		route_mac(source, packet);
		break;

	case RMODE_HUB:
		route_broadcast(source, packet);
		break;
	}
}
