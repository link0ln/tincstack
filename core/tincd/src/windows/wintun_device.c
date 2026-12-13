/*
    wintun_device.c -- Interaction with the WireGuard Wintun driver

    A layer-3 (IP) device backend for tinc on Windows using Wintun
    (https://www.wintun.net/). Unlike the TAP-Win32 backend (L2 ethernet),
    Wintun is IP-only and modern: the adapter is created on connect and
    removed on disconnect, and the IP address / routes are set programmatically
    via iphlpapi instead of by hand.

    Selected at runtime with `DeviceType = wintun` in tinc.conf. Requires
    wintun.dll next to tincd.exe (or on PATH) and Administrator privileges to
    create the adapter.

    tinc internally works on pseudo-ethernet frames in router mode: bytes
    0..11 are a zeroed MAC pair, 12..13 are the ethertype, and the IP packet
    starts at offset 14. Wintun gives/takes bare IP packets, so on read we
    synthesize the ethernet header (ethertype from the IP version nibble) and
    on write we strip it.

    Copyright (C) 2026 — contributed to the link0ln/tinc fork.
    GPL-2.0-or-later (same as the rest of tinc).
*/

#include "../system.h"

#include <windows.h>
#include <winternl.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include "../address_cache.h"
#include "../autoif.h"
#include "../conf.h"
#include "../device.h"
#include "../ed25519/sha512.h"
#include "../logger.h"
#include "../names.h"
#include "../net.h"
#include "../route.h"
#include "../utils.h"
#include "../xalloc.h"
#include "../zeroconf.h"
#include "../transport_quic.h"
#include "wintun_device.h"

/* ---- Wintun API (loaded dynamically from wintun.dll) ----------------------
   Signatures match wintun.h from the official Wintun distribution. We declare
   them here so the fork builds without vendoring the header; the DLL is loaded
   at runtime. */

typedef void *WINTUN_ADAPTER_HANDLE;
typedef void *WINTUN_SESSION_HANDLE;

typedef WINTUN_ADAPTER_HANDLE(WINAPI *WINTUN_CREATE_ADAPTER_FUNC)(
        const WCHAR *Name, const WCHAR *TunnelType, const GUID *RequestedGUID);
typedef WINTUN_ADAPTER_HANDLE(WINAPI *WINTUN_OPEN_ADAPTER_FUNC)(const WCHAR *Name);
typedef void (WINAPI *WINTUN_CLOSE_ADAPTER_FUNC)(WINTUN_ADAPTER_HANDLE Adapter);
typedef void (WINAPI *WINTUN_GET_ADAPTER_LUID_FUNC)(WINTUN_ADAPTER_HANDLE Adapter, NET_LUID *Luid);
typedef WINTUN_SESSION_HANDLE(WINAPI *WINTUN_START_SESSION_FUNC)(WINTUN_ADAPTER_HANDLE Adapter, DWORD Capacity);
typedef void (WINAPI *WINTUN_END_SESSION_FUNC)(WINTUN_SESSION_HANDLE Session);
typedef HANDLE(WINAPI *WINTUN_GET_READ_WAIT_EVENT_FUNC)(WINTUN_SESSION_HANDLE Session);
typedef BYTE *(WINAPI *WINTUN_RECEIVE_PACKET_FUNC)(WINTUN_SESSION_HANDLE Session, DWORD *PacketSize);
typedef void (WINAPI *WINTUN_RELEASE_RECEIVE_PACKET_FUNC)(WINTUN_SESSION_HANDLE Session, const BYTE *Packet);
typedef BYTE *(WINAPI *WINTUN_ALLOCATE_SEND_PACKET_FUNC)(WINTUN_SESSION_HANDLE Session, DWORD PacketSize);
typedef void (WINAPI *WINTUN_SEND_PACKET_FUNC)(WINTUN_SESSION_HANDLE Session, const BYTE *Packet);

static WINTUN_CREATE_ADAPTER_FUNC WintunCreateAdapter;
static WINTUN_OPEN_ADAPTER_FUNC WintunOpenAdapter;
static WINTUN_CLOSE_ADAPTER_FUNC WintunCloseAdapter;
static WINTUN_GET_ADAPTER_LUID_FUNC WintunGetAdapterLUID;
static WINTUN_START_SESSION_FUNC WintunStartSession;
static WINTUN_END_SESSION_FUNC WintunEndSession;
static WINTUN_GET_READ_WAIT_EVENT_FUNC WintunGetReadWaitEvent;
static WINTUN_RECEIVE_PACKET_FUNC WintunReceivePacket;
static WINTUN_RELEASE_RECEIVE_PACKET_FUNC WintunReleaseReceivePacket;
static WINTUN_ALLOCATE_SEND_PACKET_FUNC WintunAllocateSendPacket;
static WINTUN_SEND_PACKET_FUNC WintunSendPacket;

#define WINTUN_RING_CAPACITY (0x400000)  /* 4 MiB ring, per Wintun examples */
#define WINTUN_MAX_BATCH 256             /* max packets drained per event-loop turn */
#define ETH_HDR 14                       /* synthesized ethernet header size */

static HMODULE wintun_dll = NULL;
static WINTUN_ADAPTER_HANDLE adapter = NULL;
static WINTUN_SESSION_HANDLE session = NULL;
static HANDLE read_wait = NULL;
static io_t device_read_io;

/* `device` and `iface` are the shared globals defined in device.c (declared
   extern in device.h); we reuse them so both backends can be linked together. */
static const char *device_info = "Wintun device";

/* quiet: probing whether Wintun is usable at all (the dispatcher's backend
   choice), where a missing DLL is a normal outcome, not an error. */
static bool load_wintun(bool quiet) {
	if(wintun_dll) {
		return true;
	}

	wintun_dll = LoadLibraryExW(L"wintun.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);

	if(!wintun_dll) {
		wintun_dll = LoadLibraryW(L"wintun.dll");
	}

	if(!wintun_dll) {
		logger(DEBUG_ALWAYS, quiet ? LOG_DEBUG : LOG_ERR, "Could not load wintun.dll: %s", winerror(GetLastError()));
		return false;
	}

#define LOAD(sym) do { \
		FARPROC proc_ = GetProcAddress(wintun_dll, #sym); \
		if(!proc_) { logger(DEBUG_ALWAYS, quiet ? LOG_DEBUG : LOG_ERR, "wintun.dll missing %s", #sym); return false; } \
		memcpy(&sym, &proc_, sizeof(sym)); \
	} while(0)

	LOAD(WintunCreateAdapter);
	LOAD(WintunOpenAdapter);
	LOAD(WintunCloseAdapter);
	LOAD(WintunGetAdapterLUID);
	LOAD(WintunStartSession);
	LOAD(WintunEndSession);
	LOAD(WintunGetReadWaitEvent);
	LOAD(WintunReceivePacket);
	LOAD(WintunReleaseReceivePacket);
	LOAD(WintunAllocateSendPacket);
	LOAD(WintunSendPacket);
#undef LOAD

	return true;
}

/* Whether this installation can use Wintun at all: wintun.dll loads and
   exports every entry point we call. The dispatcher asks before either
   backend touches an adapter, so the choice never leaves half-built state. */
bool wintun_available(void) {
	return load_wintun(true);
}

/* Build the adapter name. We prefer the network name over Interface: Interface
   is a TAP-era concept and reusing it for the Wintun adapter can collide with
   an existing TAP adapter of the same name (Windows then renames the TAP and
   leaves a stale registry entry). The network name is unique per network and
   won't clash with TAP interface names. WintunInterface can override it. */
static void adapter_name_w(WCHAR *out, size_t cch, char *utf8_out, size_t utf8_cap) {
	char *override = NULL;
	const char *name;

	if(get_config_string(lookup_config(&config_tree, "WintunInterface"), &override) && override) {
		name = override;
	} else if(netname) {
		name = netname;
	} else if(iface) {
		name = iface;
	} else {
		name = "tinc";
	}

	if(utf8_out && utf8_cap > 0) {
		snprintf(utf8_out, utf8_cap, "%s", name);
	}

	MultiByteToWideChar(CP_UTF8, 0, name, -1, out, (int)cch);
	free(override);
}

/* Derive a deterministic per-network GUID from the adapter name so Windows and
   wintun.dll always refer to the same adapter identity instead of allocating a
   fresh random GUID on every restart. */
static void adapter_guid(const char *name, GUID *guid) {
	static const char prefix[] = "tincstack-wintun-guid:";
	unsigned char digest[64];
	sha512_context ctx;
	sha512_init(&ctx);
	sha512_update(&ctx, prefix, sizeof(prefix) - 1);
	sha512_update(&ctx, name ? name : "tinc", strlen(name ? name : "tinc"));
	sha512_final(&ctx, digest);
	memcpy(guid, digest, sizeof(*guid));
	guid->Data3 = (UINT16)((guid->Data3 & 0x0fff) | 0x5000);
	guid->Data4[0] = (BYTE)((guid->Data4[0] & 0x3f) | 0x80);
}

/* Programmatically assign the adapter's IP from the `WintunAddress` option
   (e.g. "10.210.0.1/24"), via iphlpapi using the adapter LUID — no netsh and
   no manual step. A node that joined a YAML network already knows its address
   (its /32 Subnet) and the prefix (AddressPool), so when the option is absent
   we use that instead of asking for a tinc-up script: onboarding by
   invitation has to produce a working adapter without a second step. */
static void configure_ip(void) {
	char *spec = NULL;
	bool from_pool = false;

	if(!get_config_string(lookup_config(&config_tree, "WintunAddress"), &spec) || !spec) {
		spec = autoif_own_address();
		from_pool = spec != NULL;
	}

	if(!spec) {
		logger(DEBUG_ALWAYS, LOG_INFO,
		       "No WintunAddress and no Subnet/AddressPool to derive one from; "
		       "configure the adapter IP via a tinc-up script.");
		return;
	}

	if(from_pool) {
		logger(DEBUG_ALWAYS, LOG_INFO,
		       "No WintunAddress set; using this node's own address %s", spec);
	}

	int prefix = -1;
	char *slash = strchr(spec, '/');

	if(slash) {
		*slash = 0;
		prefix = atoi(slash + 1);
	}

	NET_LUID luid;
	WintunGetAdapterLUID(adapter, &luid);

	MIB_UNICASTIPADDRESS_ROW row;
	InitializeUnicastIpAddressEntry(&row);
	row.InterfaceLuid = luid;
	row.DadState = IpDadStatePreferred;

	struct in_addr v4;
	struct in6_addr v6;

	if(inet_pton(AF_INET, spec, &v4) == 1) {
		if(prefix < 0 || prefix > 32) {
			uint32_t pool_net;
			int pool_prefix = 24;
			if(address_pool && zeroconf_pool_parse(address_pool, &pool_net, &pool_prefix)) {
				prefix = pool_prefix;
			} else {
				logger(DEBUG_ALWAYS, LOG_WARNING, "WintunAddress `%s' has no /prefix and no AddressPool is set; assuming /24", spec);
				prefix = 24;
			}
		}
		row.Address.si_family = AF_INET;
		row.Address.Ipv4.sin_family = AF_INET;
		row.Address.Ipv4.sin_addr = v4;
		row.OnLinkPrefixLength = (UINT8)prefix;
	} else if(inet_pton(AF_INET6, spec, &v6) == 1) {
		row.Address.si_family = AF_INET6;
		row.Address.Ipv6.sin6_family = AF_INET6;
		row.Address.Ipv6.sin6_addr = v6;
		row.OnLinkPrefixLength = (UINT8)(prefix >= 0 && prefix <= 128 ? prefix : 64);
	} else {
		logger(DEBUG_ALWAYS, LOG_ERR, "Invalid WintunAddress '%s'", spec);
		free(spec);
		return;
	}

	DWORD r = CreateUnicastIpAddressEntry(&row);

	if(r != NO_ERROR && r != ERROR_OBJECT_ALREADY_EXISTS) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not set adapter IP %s/%d: error %lu",
		       spec, row.OnLinkPrefixLength, (unsigned long)r);
	} else {
		logger(DEBUG_ALWAYS, LOG_INFO, "Adapter IP set to %s/%d", spec, row.OnLinkPrefixLength);
	}

	free(spec);
}

#define WINTUN_INTERFACE_METRIC 50
#define WINTUN_ROUTE_DEFAULT_METRIC 512

/* Clamp the Wintun adapter's IPv4 MTU (Wintun defaults to 65535, which causes
   Windows to advertise a giant TCP MSS and send oversized UDP datagrams) and
   give the tunnel adapter a deterministic interface metric above typical
   physical NICs so overlapping local LAN routes stay on Ethernet/Wi-Fi. */
static void configure_mtu(void) {
	int mtu = 1400;
	if(get_config_int(lookup_config(&config_tree, "WintunMTU"), &mtu) ||
	   get_config_int(lookup_config(&config_tree, "InterfaceMTU"), &mtu)) {
		if(mtu < 576 || mtu > MTU - ETH_HDR) {
			mtu = 1400;
		}
	}

	NET_LUID luid;
	WintunGetAdapterLUID(adapter, &luid);

	MIB_IPINTERFACE_ROW iprow;
	InitializeIpInterfaceEntry(&iprow);
	iprow.Family = AF_INET;
	iprow.InterfaceLuid = luid;

	DWORD r = GetIpInterfaceEntry(&iprow);
	if(r == NO_ERROR) {
		iprow.SitePrefixLength = 0;
		iprow.NlMtu = (ULONG)mtu;
		iprow.UseAutomaticMetric = FALSE;
		iprow.Metric = WINTUN_INTERFACE_METRIC;
		r = SetIpInterfaceEntry(&iprow);
		if(r == NO_ERROR) {
			logger(DEBUG_ALWAYS, LOG_INFO, "Adapter IPv4 MTU set to %d, metric %d", mtu, WINTUN_INTERFACE_METRIC);
		} else {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Could not set adapter IPv4 MTU/metric: error %lu", (unsigned long)r);
		}
	}

	InitializeIpInterfaceEntry(&iprow);
	iprow.Family = AF_INET6;
	iprow.InterfaceLuid = luid;

	r = GetIpInterfaceEntry(&iprow);
	if(r == NO_ERROR) {
		ULONG mtu6 = (ULONG)(mtu >= 1280 ? mtu : 1280);
		iprow.SitePrefixLength = 0;
		iprow.NlMtu = mtu6;
		iprow.UseAutomaticMetric = FALSE;
		iprow.Metric = WINTUN_INTERFACE_METRIC;
		r = SetIpInterfaceEntry(&iprow);
		if(r == NO_ERROR) {
			logger(DEBUG_ALWAYS, LOG_INFO, "Adapter IPv6 MTU set to %lu, metric %d", (unsigned long)mtu6, WINTUN_INTERFACE_METRIC);
		}
	}
}

static bool wintun_route_hijacks_wider_physical_lan_v4(const NET_LUID *tun_luid, uint32_t route_net_host, int route_prefix) {
	if(!tun_luid || route_prefix <= 0 || route_prefix > 32) {
		return false;
	}

	uint32_t route_mask = (route_prefix == 32) ? 0xFFFFFFFFu : (~0u << (32 - route_prefix));
	uint32_t route_net = route_net_host & route_mask;

	PMIB_UNICASTIPADDRESS_TABLE addr_table = NULL;
	if(GetUnicastIpAddressTable(AF_INET, &addr_table) != NO_ERROR || !addr_table) {
		return false;
	}

	PMIB_IPFORWARD_TABLE2 fwd_table = NULL;
	if(GetIpForwardTable2(AF_INET, &fwd_table) != NO_ERROR) {
		fwd_table = NULL;
	}

	bool hijacks = false;

	for(ULONG i = 0; i < addr_table->NumEntries && !hijacks; i++) {
		const MIB_UNICASTIPADDRESS_ROW *a = &addr_table->Table[i];

		if(a->InterfaceLuid.Value == tun_luid->Value || a->Address.si_family != AF_INET) {
			continue;
		}

		if(a->OnLinkPrefixLength == 0 || a->OnLinkPrefixLength > 32) {
			continue;
		}

		uint32_t ip = ntohl(a->Address.Ipv4.sin_addr.s_addr);

		/* Skip loopback (127.0.0.0/8) and link-local (169.254.0.0/16). */
		if((ip >> 24) == 127 || (ip >> 16) == ((169u << 8) | 254u)) {
			continue;
		}

		/* Only a strictly narrower InterfaceRoute can outrank a wider physical
		   LAN by longest-prefix match despite our higher default route metric. */
		if((int)a->OnLinkPrefixLength >= route_prefix) {
			continue;
		}

		if((ip & route_mask) == route_net) {
			hijacks = true;
			break;
		}

		if(fwd_table) {
			for(ULONG j = 0; j < fwd_table->NumEntries; j++) {
				const MIB_IPFORWARD_ROW2 *f = &fwd_table->Table[j];

				if(f->InterfaceLuid.Value != a->InterfaceLuid.Value ||
				                f->DestinationPrefix.Prefix.si_family != AF_INET ||
				                f->DestinationPrefix.PrefixLength != 0 ||
				                f->NextHop.si_family != AF_INET) {
					continue;
				}

				uint32_t gw = ntohl(f->NextHop.Ipv4.sin_addr.s_addr);

				if(gw != 0 && (gw & route_mask) == route_net) {
					hijacks = true;
					break;
				}
			}
		}
	}

	if(fwd_table) {
		FreeMibTable(fwd_table);
	}

	FreeMibTable(addr_table);
	return hijacks;
}

/* Install the `InterfaceRoute` entries on the adapter. Same option, same
   syntax and the same meaning as the Linux built-in tinc-up (autoif.c):
   "<prefix>", "<prefix> via <nexthop>", or "<prefix> <nexthop>", optionally
   followed by "metric <N>". Default metric is WINTUN_ROUTE_DEFAULT_METRIC so
   same-prefix physical LAN routes always win when the host is on that LAN. */
static void add_route(const NET_LUID *luid, const char *spec) {
	char buf[256];
	snprintf(buf, sizeof(buf), "%s", spec);

	char *tokens[16];
	int ntok = 0;
	char *p = buf;

	while(*p && ntok < 16) {
		while(*p == ' ' || *p == '\t') {
			p++;
		}

		if(!*p) {
			break;
		}

		tokens[ntok++] = p;

		while(*p && *p != ' ' && *p != '\t') {
			p++;
		}

		if(*p) {
			*p++ = 0;
		}
	}

	if(ntok == 0) {
		return;
	}

	char *prefix_tok = tokens[0];
	const char *nexthop = NULL;
	ULONG route_metric = WINTUN_ROUTE_DEFAULT_METRIC;
	bool has_explicit_metric = false;

	for(int i = 1; i < ntok; i++) {
		if(!strcasecmp(tokens[i], "via") && i + 1 < ntok) {
			nexthop = tokens[++i];
		} else if(!strcasecmp(tokens[i], "metric") && i + 1 < ntok) {
			char *end = NULL;
			unsigned long m = strtoul(tokens[++i], &end, 10);

			if(end && *end == '\0' && m <= 9999) {
				route_metric = (ULONG)m;
				has_explicit_metric = true;
			} else {
				logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': bad metric", spec);
				return;
			}
		} else if(i == 1 && !nexthop && (strchr(tokens[i], '.') || strchr(tokens[i], ':'))) {
			nexthop = tokens[i];
		}
	}

	char *slash = strchr(prefix_tok, '/');

	if(!slash) {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': no prefix length", spec);
		return;
	}

	*slash = 0;
	int prefix = atoi(slash + 1);

	MIB_IPFORWARD_ROW2 row;
	InitializeIpForwardEntry(&row);
	row.InterfaceLuid = *luid;

	struct in_addr v4;
	struct in6_addr v6;

	if(inet_pton(AF_INET, prefix_tok, &v4) == 1) {
		if(prefix < 0 || prefix > 32) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': bad prefix length", spec);
			return;
		}

		if(!has_explicit_metric && wintun_route_hijacks_wider_physical_lan_v4(luid, ntohl(v4.s_addr), prefix)) {
			logger(DEBUG_ALWAYS, LOG_WARNING,
			       "Skipping InterfaceRoute `%s': narrower prefix would hijack active physical LAN IP or gateway",
			       spec);
			return;
		}

		row.DestinationPrefix.Prefix.si_family = AF_INET;
		row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
		row.DestinationPrefix.Prefix.Ipv4.sin_addr = v4;
		row.DestinationPrefix.PrefixLength = (UINT8) prefix;
		row.NextHop.si_family = AF_INET;
		row.NextHop.Ipv4.sin_family = AF_INET;

		if(nexthop && *nexthop && inet_pton(AF_INET, nexthop, &row.NextHop.Ipv4.sin_addr) != 1) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': bad nexthop", spec);
			return;
		}
	} else if(inet_pton(AF_INET6, prefix_tok, &v6) == 1) {
		if(prefix < 0 || prefix > 128) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': bad prefix length", spec);
			return;
		}

		row.DestinationPrefix.Prefix.si_family = AF_INET6;
		row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
		row.DestinationPrefix.Prefix.Ipv6.sin6_addr = v6;
		row.DestinationPrefix.PrefixLength = (UINT8) prefix;
		row.NextHop.si_family = AF_INET6;
		row.NextHop.Ipv6.sin6_family = AF_INET6;

		if(nexthop && *nexthop && inet_pton(AF_INET6, nexthop, &row.NextHop.Ipv6.sin6_addr) != 1) {
			logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': bad nexthop", spec);
			return;
		}
	} else {
		logger(DEBUG_ALWAYS, LOG_WARNING, "Ignoring InterfaceRoute `%s': not an address", spec);
		return;
	}

	/* Documented gotcha, the same one set_interface_mtu() hits: for anything
	   that is not a site prefix this must be 0, or the call is rejected. */
	row.SitePrefixLength = 0;
	row.Metric = route_metric;

	DWORD r = CreateIpForwardEntry2(&row);

	if(r == NO_ERROR || r == ERROR_OBJECT_ALREADY_EXISTS) {
		logger(DEBUG_ALWAYS, LOG_INFO, "Route %s is on the tunnel adapter (metric %lu)", spec, (unsigned long)row.Metric);
	} else {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not add route %s: error %lu", spec, (unsigned long) r);
	}
}

static void configure_routes(void) {
	NET_LUID luid;
	WintunGetAdapterLUID(adapter, &luid);

	for(config_t *cfg = lookup_config(&config_tree, "InterfaceRoute"); cfg; cfg = lookup_config_next(&config_tree, cfg)) {
		add_route(&luid, cfg->value);
	}

	address_routes_via_vpn_flush();
}

static bool setup_device(void) {
	get_config_string(lookup_config(&config_tree, "Device"), &device);
	get_config_string(lookup_config(&config_tree, "Interface"), &iface);

	if(!iface) {
		iface = xstrdup(netname ? netname : "tinc");
	}

	if(!load_wintun(false)) {
		return false;
	}

	WCHAR wname[256];
	char eff_name[256];
	adapter_name_w(wname, sizeof(wname) / sizeof(wname[0]), eff_name, sizeof(eff_name));

	/* Clean up any orphaned Wintun adapter(s) with the same name left over
	   from an unclean shutdown or crash. Passing NULL GUID to WintunCreateAdapter
	   creates a duplicate adapter (<net> 2) with identical IP/subnet settings
	   instead of failing when an adapter with the same name already exists. */
	for(int i = 0; i < 8; i++) {
		WINTUN_ADAPTER_HANDLE stale = WintunOpenAdapter(wname);

		if(!stale) {
			break;
		}

		logger(DEBUG_ALWAYS, LOG_INFO, "Removing stale Wintun adapter '%s' from previous run", eff_name);
		WintunCloseAdapter(stale);
	}

	GUID guid;
	adapter_guid(eff_name, &guid);
	adapter = WintunCreateAdapter(wname, L"tinc", &guid);

	if(!adapter) {
		WINTUN_ADAPTER_HANDLE stale = WintunOpenAdapter(wname);

		if(stale) {
			WintunCloseAdapter(stale);
		}

		adapter = WintunCreateAdapter(wname, L"tinc", &guid);
	}

	if(!adapter) {
		adapter = WintunOpenAdapter(wname);
	}

	if(!adapter) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not create Wintun adapter '%s': %s",
		       iface, winerror(GetLastError()));
		return false;
	}

	if(routing_mode != RMODE_ROUTER) {
		logger(DEBUG_ALWAYS, LOG_WARNING,
		       "Wintun is layer-3 only; forcing router mode behaviour. "
		       "Set Mode = router for this network.");
		routing_mode = RMODE_ROUTER;
	}

	overwrite_mac = 1;  /* L3: there is no real MAC, tinc fakes the header */
	device_info = "Wintun device";
	logger(DEBUG_ALWAYS, LOG_INFO, "%s adapter '%s' created", device_info, iface);
	return true;
}

static void read_from_wintun(void) {
	quic_batch_begin();

	for(int count = 0; count < WINTUN_MAX_BATCH; count++) {
		DWORD size = 0;
		BYTE *ippkt = WintunReceivePacket(session, &size);

		if(!ippkt) {
			/* ERROR_NO_MORE_ITEMS means the ring is drained; anything else is real. */
			DWORD e = GetLastError();

			if(e != ERROR_NO_MORE_ITEMS)
				logger(DEBUG_ALWAYS, LOG_ERR, "Error reading from %s: %s",
				       device_info, winerror(e));

			quic_batch_end();
			return;
		}

		if(size >= 1 && size + ETH_HDR <= MTU && DEFAULT_PACKET_OFFSET + size + ETH_HDR <= MAXSIZE) {
			vpn_packet_t packet;
			packet.offset = DEFAULT_PACKET_OFFSET;
			/* synthesize ethernet header: zero MACs, ethertype from IP version */
			memset(DATA(&packet), 0, 12);
			uint8_t version = ippkt[0] >> 4;

			if(version == 6) {
				DATA(&packet)[12] = 0x86;
				DATA(&packet)[13] = 0xDD;
			} else {
				DATA(&packet)[12] = 0x08;
				DATA(&packet)[13] = 0x00;
			}

			memcpy(DATA(&packet) + ETH_HDR, ippkt, size);
			packet.len = (length_t)(size + ETH_HDR);
			packet.priority = 0;
			route(myself, &packet);
		}

		WintunReleaseReceivePacket(session, ippkt);
	}

	quic_batch_end();

	/* Yield to the event loop so sockets and timers (pings, control commands)
	   are serviced under heavy tunnel load, then immediately continue draining. */
	if(read_wait) {
		SetEvent(read_wait);
	}
}

static void device_handle_read(void *data, int flags) {
	(void)data;
	(void)flags;
	read_from_wintun();
}

static void enable_device(void) {
	logger(DEBUG_ALWAYS, LOG_INFO, "Enabling %s", device_info);

	session = WintunStartSession(adapter, WINTUN_RING_CAPACITY);

	if(!session) {
		logger(DEBUG_ALWAYS, LOG_ERR, "Could not start Wintun session: %s", winerror(GetLastError()));
		return;
	}

	/* assign the adapter IP automatically (if WintunAddress is configured) */
	configure_ip();
	configure_mtu();
	configure_routes();

	read_wait = WintunGetReadWaitEvent(session);
	io_add_event(&device_read_io, device_handle_read, NULL, read_wait);
	/* drain anything already queued */
	read_from_wintun();
}

static void disable_device(void) {
	logger(DEBUG_ALWAYS, LOG_INFO, "Disabling %s", device_info);

	if(read_wait) {
		io_del(&device_read_io);
		read_wait = NULL;
	}

	if(session) {
		WintunEndSession(session);
		session = NULL;
	}
}

static void close_device(void) {
	if(session) {
		WintunEndSession(session);
		session = NULL;
	}

	if(adapter) {
		/* This removes the adapter from the system — created on connect,
		   gone on disconnect, exactly as intended. */
		WintunCloseAdapter(adapter);
		adapter = NULL;
	}

	if(wintun_dll) {
		FreeLibrary(wintun_dll);
		wintun_dll = NULL;
	}

	free(device);
	device = NULL;
	free(iface);
	iface = NULL;
	device_info = NULL;
}

static bool read_packet(vpn_packet_t *packet) {
	/* All reads are event-driven via device_handle_read. */
	(void)packet;
	return false;
}

static bool write_packet(vpn_packet_t *packet) {
	if(!session) {
		return false;
	}

	if(packet->len <= ETH_HDR) {
		return true;  /* nothing but the synthesized header */
	}

	logger(DEBUG_TRAFFIC, LOG_DEBUG, "Writing packet of %d bytes to %s",
	       packet->len, device_info);

	DWORD ip_len = packet->len - ETH_HDR;
	BYTE *out = WintunAllocateSendPacket(session, ip_len);

	if(!out) {
		DWORD e = GetLastError();

		if(e == ERROR_BUFFER_OVERFLOW) {
			/* ring full — drop, like other backends do under pressure */
			return true;
		}

		logger(DEBUG_ALWAYS, LOG_ERR, "Error allocating Wintun send packet: %s", winerror(e));
		return false;
	}

	memcpy(out, DATA(packet) + ETH_HDR, ip_len);
	WintunSendPacket(session, out);
	return true;
}

const devops_t wintun_devops = {
	.setup = setup_device,
	.close = close_device,
	.read = read_packet,
	.write = write_packet,
	.enable = enable_device,
	.disable = disable_device,
};
