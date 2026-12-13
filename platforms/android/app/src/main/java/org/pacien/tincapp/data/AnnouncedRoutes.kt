/*
 * Tinc Mesh VPN: Android client and user interface
 * Copyright (C) 2026 tincstack contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package org.pacien.tincapp.data

import java.net.InetAddress

/**
 * The subnets the other nodes announce, as routes into the tunnel. Every one
 * is taken, no toggle: a node that announces `192.168.1.0/24` is the way to
 * that LAN, a node that announces `0.0.0.0/0` is the network's exit and then
 * carries all of this device's traffic. Pure, unit-tested; [TincVpnService]
 * feeds it `tinc dump subnets` / `tinc dump reachable nodes` and rebuilds the
 * interface when the result changes.
 *
 * Left out: this node's own subnets, broadcast/multicast and MAC subnets,
 * subnets of nodes that are not reachable (so an exit that goes away takes
 * its default route with it and traffic goes out directly again, as on
 * Windows), IPv6 unless the interface has an IPv6 address, and whatever the
 * configured routes (`InterfaceRoute`, else `AddressPool`) or a wider
 * announced subnet already cover.
 */
object AnnouncedRoutes {
  /**
   * The resolvers used when the tunnel carries the IPv4 default route and the
   * network names none (`DNSServer`). Without them Android keeps asking the
   * underlying network's resolver, outside the tunnel, and a filtered answer
   * sends the connection to the wrong place however it is routed. Both are
   * reached through the exit like everything else.
   */
  val FULL_TUNNEL_DNS = listOf("1.1.1.1", "8.8.8.8")
  val IPV6_SINKHOLE_ADDRESS = CidrAddress("fd00:7469:6e63::2", 126)
  val IPV6_SINKHOLE_ROUTE = CidrAddress("2000::", 3)
  val LAN_BYPASS_V4 = listOf(
    CidrAddress("0.0.0.0", 8),
    CidrAddress("10.0.0.0", 8),
    CidrAddress("100.64.0.0", 10),
    CidrAddress("127.0.0.0", 8),
    CidrAddress("169.254.0.0", 16),
    CidrAddress("172.16.0.0", 12),
    CidrAddress("192.168.0.0", 16),
    CidrAddress("224.0.0.0", 3),
  )

  private val PUBLIC_PROBES_V4 = listOf(
    CidrAddress("1.1.1.1", 32),
    CidrAddress("8.8.8.8", 32),
    CidrAddress("203.0.113.1", 32),
  )

  fun isFullTunnelV4(routes: List<CidrAddress>): Boolean =
    routes.any { it.prefix == 0 && !isV6(it) } ||
      (routes.any { it.prefix == 1 && it.address == "0.0.0.0" } &&
        routes.any { it.prefix == 1 && it.address == "128.0.0.0" }) ||
      PUBLIC_PROBES_V4.all { probe -> routes.any { r -> !isV6(r) && r.prefix <= 16 && covers(r, probe) } }

  data class Announcement(val subnet: CidrAddress, val owner: String)

  private val IPV4 = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
  private val HEX_GROUP = Regex("""^[0-9a-fA-F]{1,4}$""")

  private fun isV6(c: CidrAddress) = c.address.contains(':')

  /**
   * Address bytes of a numeric literal, null for anything else. Parsed here
   * rather than by InetAddress.getByName, which on Android resolves whatever
   * it cannot parse (a MAC subnet, "300.1.1.1") through DNS.
   */
  private fun bytes(address: String): ByteArray? =
    if (address.contains(':')) v6Bytes(address) else v4Bytes(address)

  private fun v4Bytes(s: String): ByteArray? {
    if (!IPV4.matches(s)) return null
    val octets = s.split('.').map(String::toInt)
    if (octets.any { it > 255 }) return null
    return ByteArray(4) { octets[it].toByte() }
  }

  private fun v6Bytes(s: String): ByteArray? {
    val normalized = if (s.contains('.')) {
      val lastColon = s.lastIndexOf(':')
      if (lastColon < 0) return null
      val v4 = v4Bytes(s.substring(lastColon + 1)) ?: return null
      val g1 = ((v4[0].toInt() and 0xff) shl 8) or (v4[1].toInt() and 0xff)
      val g2 = ((v4[2].toInt() and 0xff) shl 8) or (v4[3].toInt() and 0xff)
      s.substring(0, lastColon + 1) + String.format(java.util.Locale.ROOT, "%x:%x", g1, g2)
    } else {
      s
    }
    val halves = normalized.split("::")
    if (halves.size > 2) return null
    fun groups(part: String): List<Int>? {
      if (part.isEmpty()) return emptyList()
      val g = part.split(':')
      if (g.any { !HEX_GROUP.matches(it) }) return null
      return g.map { it.toInt(16) }
    }
    val head = groups(halves[0]) ?: return null
    val tail = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
    val missing = 8 - head.size - tail.size
    if ((halves.size == 1 && missing != 0) || (halves.size == 2 && missing < 1)) return null
    val all = head + List(missing) { 0 } + tail
    return ByteArray(16) { i -> (all[i / 2] shr (if (i % 2 == 0) 8 else 0)).toByte() }
  }

  private fun isIpv4MappedBytes(b: ByteArray): Boolean =
    b.size == 16 &&
      (0..9).all { b[it] == 0.toByte() } &&
      b[10] == 0xff.toByte() &&
      b[11] == 0xff.toByte()

  /** [c] with its host bits cleared (VpnService.Builder.addRoute refuses anything else), null if it is not an IP subnet. */
  fun normalise(c: CidrAddress): CidrAddress? {
    val b = bytes(c.address) ?: return null
    if (c.prefix < 0 || c.prefix > b.size * 8) return null
    if (isIpv4MappedBytes(b)) {
      if (c.prefix < 96) return null
      val v4 = b.copyOfRange(12, 16)
      val v4Prefix = c.prefix - 96
      for (i in v4.indices) {
        val keep = (v4Prefix - i * 8).coerceIn(0, 8)
        v4[i] = (v4[i].toInt() and (0xff shl (8 - keep)) and 0xff).toByte()
      }
      return CidrAddress(InetAddress.getByAddress(v4).hostAddress!!, v4Prefix)
    }
    for (i in b.indices) {
      val keep = (c.prefix - i * 8).coerceIn(0, 8)
      b[i] = (b[i].toInt() and (0xff shl (8 - keep)) and 0xff).toByte()
    }
    return CidrAddress(InetAddress.getByAddress(b).hostAddress!!, c.prefix)
  }

  /** [outer] contains all of [inner] (same family). */
  fun covers(outer: CidrAddress, inner: CidrAddress): Boolean {
    val o = normalise(outer) ?: return false
    val iNorm = normalise(inner) ?: return false
    if (isV6(o) != isV6(iNorm) || o.prefix > iNorm.prefix) return false
    val i = normalise(CidrAddress(iNorm.address, o.prefix)) ?: return false
    return o == i
  }

  /**
   * `tinc dump subnets` lines, "SUBNET owner NODE" (core/tincd/src/tincctl.c):
   * the "#weight" suffix is dropped, a subnet without a prefix is a host
   * route, and the "(broadcast)" entries and MAC subnets are skipped.
   */
  fun parse(lines: List<String>): List<Announcement> = lines.mapNotNull { line ->
    val f = line.trim().split(Regex("\\s+"))
    if (f.size < 3 || f[1] != "owner" || f[2].startsWith("(")) return@mapNotNull null
    val net = f[0].substringBefore('#')
    val address = net.substringBefore('/')
    val bytes = bytes(address) ?: return@mapNotNull null
    val prefix = if (net.contains('/')) net.substringAfter('/').toIntOrNull() ?: return@mapNotNull null else bytes.size * 8
    Announcement(CidrAddress(address, prefix), f[2])
  }

  fun isDefaultRoute(c: CidrAddress): Boolean {
    val norm = normalise(c) ?: return false
    return norm.prefix == 0 ||
      (!isV6(norm) && norm.prefix == 1 && (norm.address == "0.0.0.0" || norm.address == "128.0.0.0")) ||
      (isV6(norm) && norm.prefix == 1)
  }

  fun exitPeers(announced: List<Announcement>, self: String): List<String> =
    announced.asSequence()
      .filter { it.owner != self }
      .filter { a -> normalise(a.subnet)?.prefix == 0 }
      .map { it.owner }
      .distinct()
      .sorted()
      .toList()

  private fun v4ToLong(bytes: ByteArray): Long =
    ((bytes[0].toLong() and 0xffL) shl 24) or
      ((bytes[1].toLong() and 0xffL) shl 16) or
      ((bytes[2].toLong() and 0xffL) shl 8) or
      (bytes[3].toLong() and 0xffL)

  private fun longToV4(v: Long): String =
    "${(v ushr 24) and 0xff}.${(v ushr 16) and 0xff}.${(v ushr 8) and 0xff}.${v and 0xff}"

  private fun v4Range(c: CidrAddress): Pair<Long, Long>? {
    val norm = normalise(c) ?: return null
    if (isV6(norm) || norm.prefix !in 0..32) return null
    val b = v4Bytes(norm.address) ?: return null
    val start = v4ToLong(b)
    val size = 1L shl (32 - norm.prefix)
    return start to (start + size - 1L)
  }

  private fun subtractRange(
    start: Long,
    prefix: Int,
    exRanges: List<Pair<Long, Long>>,
    out: MutableList<CidrAddress>,
  ) {
    val size = 1L shl (32 - prefix)
    val end = start + size - 1L
    for ((exStart, exEnd) in exRanges) {
      if (exStart <= start && end <= exEnd) return
    }
    var overlaps = false
    for ((exStart, exEnd) in exRanges) {
      if (exStart <= end && exEnd >= start) {
        overlaps = true
        break
      }
    }
    if (!overlaps) {
      out.add(CidrAddress(longToV4(start), prefix))
      return
    }
    if (prefix >= 32) return
    val half = size ushr 1
    subtractRange(start, prefix + 1, exRanges, out)
    subtractRange(start + half, prefix + 1, exRanges, out)
  }

  /** Subtract IPv4 [exclusions] from [base], returning minimal aligned CIDR blocks. */
  fun excludeCidrs(base: CidrAddress, exclusions: List<CidrAddress>): List<CidrAddress> {
    val norm = normalise(base) ?: return emptyList()
    if (isV6(norm)) return listOf(norm)
    val (start, _) = v4Range(norm) ?: return emptyList()
    val exRanges = exclusions.mapNotNull(::v4Range)
    if (exRanges.isEmpty()) return listOf(norm)
    val out = mutableListOf<CidrAddress>()
    subtractRange(start, norm.prefix, exRanges, out)
    return out
  }

  /** The routes to add to [base]'s, in a stable order (IPv4 first, widest first). */
  fun select(
    announced: List<Announcement>,
    self: String,
    reachable: Set<String>,
    base: VpnInterfaceConfiguration,
    localSubnets: List<CidrAddress> = emptyList(),
  ): List<CidrAddress> {
    val v6 = base.addresses.any(::isV6)
    val localV4 = localSubnets.mapNotNull(::normalise).filter { !isV6(it) }
    val rawCandidates = announced.asSequence()
      .filter { it.owner != self && it.owner in reachable }
      .mapNotNull { normalise(it.subnet) }
      .filter { v6 || !isV6(it) }
      .filter { !isMulticastOrBroadcast(it) }
      .filter { base.routeDefaultTraffic || !isDefaultRoute(it) }
      .flatMap { c ->
        if (!base.bypassLan || isV6(c)) {
          sequenceOf(c)
        } else if (isDefaultRoute(c)) {
          excludeCidrs(c, LAN_BYPASS_V4 + localV4).asSequence()
        } else if (localV4.isNotEmpty()) {
          excludeCidrs(c, localV4).asSequence()
        } else {
          sequenceOf(c)
        }
      }
      .filter { c -> base.routes.none { covers(it, c) } }
      .distinct()
      .toList()
    return rawCandidates
      .filter { c -> rawCandidates.none { o -> o != c && covers(o, c) } }
      .sortedWith(compareBy<CidrAddress>({ isV6(it) }, { it.prefix }, { key(it) }))
  }

  private fun key(c: CidrAddress): String =
    bytes(c.address)?.joinToString("") { String.format("%02x", it.toInt() and 0xff) } ?: c.address

  private fun isMulticastOrBroadcast(c: CidrAddress): Boolean {
    val b = bytes(c.address) ?: return true
    if (b.size == 4) return (b[0].toInt() and 0xf0) == 0xe0 || (c.prefix == 32 && b.all { it == 0xff.toByte() })
    return b[0] == 0xff.toByte()
  }

  /**
   * [base] plus the announced routes, and [FULL_TUNNEL_DNS] when they bring the default route and
   * [base] names no resolver. When [base.bypassLan] is enabled and [localSubnets] are supplied,
   * active physical LAN subnets are subtracted from static `InterfaceRoute` entries and remembered
   * announced routes too (preserving the node's own VPN pool route), preventing tunnel self-loops
   * when roaming back onto a LAN that a peer announces.
   */
  fun apply(
    base: VpnInterfaceConfiguration,
    announced: List<CidrAddress>,
    localSubnets: List<CidrAddress> = emptyList(),
  ): VpnInterfaceConfiguration {
    val localV4 = if (base.bypassLan) localSubnets.mapNotNull(::normalise).filter { !isV6(it) } else emptyList()
    val ownV4 = base.addresses.filter { !isV6(it) }.mapNotNull { normalise(CidrAddress(it.address, 32)) }

    fun filterLocalOverlap(list: List<CidrAddress>): List<CidrAddress> {
      if (localV4.isEmpty()) return list
      return list.flatMap { r ->
        val norm = normalise(r) ?: return@flatMap listOf(r)
        when {
          isV6(norm) -> listOf(r)
          isDefaultRoute(norm) -> excludeCidrs(norm, LAN_BYPASS_V4 + localV4)
          ownV4.any { covers(norm, it) } -> listOf(r)
          else -> excludeCidrs(norm, localV4)
        }
      }
    }

    val baseRoutes = filterLocalOverlap(base.routes)
    val extraRoutes = filterLocalOverlap(announced)
    val routes = baseRoutes + extraRoutes.filter { a -> baseRoutes.none { it == a } }
    val fullTunnel = isFullTunnelV4(routes)
    return base.copy(
      routes = routes,
      dnsServers = if (fullTunnel && base.dnsServers.isEmpty()) FULL_TUNNEL_DNS else base.dnsServers)
  }

  /** For the per-network store: "a/p,a/p". */
  fun serialise(routes: List<CidrAddress>): String = routes.joinToString(",") { it.toSlashSeparated() }

  fun deserialise(s: String?): List<CidrAddress> =
    s.orEmpty().split(',').map(String::trim).filter(String::isNotEmpty)
      .mapNotNull { runCatching { CidrAddress.fromSlashSeparated(it) }.getOrNull() }
      .mapNotNull(::normalise)
}
