package com.zaneschepke.wireguardautotunnel.util.network

import com.wgtunnel.parser.Config
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.core.orchestration.DirectPaths
import java.math.BigInteger
import java.net.InetAddress

// Numeric literals only. Never resolve a directory-provided name on the visited network.
internal class Prefix(val text: String, privateOnly: Boolean = true) {
    private val host = text.substringBefore('/')
    private val bits = text.substringAfter('/', "").toIntOrNull() ?: error("Invalid route prefix")
    private val bytes: ByteArray
    private val number: BigInteger
    init {
        require(if (':' in host) host.matches(Regex("[0-9a-fA-F:]+")) else
            host.split('.').let { parts -> parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 && it.toInt().toString() == it } })
        val ip = InetAddress.getByName(host)
        bytes = ip.address
        number = BigInteger(1, bytes)
        require((bytes.size == 16) == (':' in host) && bits in 1..bytes.size * 8 && text == "$host/$bits")
        val shift = bytes.size * 8 - bits
        require(number.shiftRight(shift).shiftLeft(shift) == number)
        if (privateOnly) require(if (bytes.size == 16) (bytes[0].toInt() and 254) == 252 && bits >= 7
            else ip.isSiteLocalAddress && bits >= when (bytes[0].toInt()) { 10 -> 8; -84 -> 12; else -> 16 })
    }
    fun contains(other: Prefix): Boolean = bytes.size == other.bytes.size && bits <= other.bits &&
        number == other.number.shiftRight(bytes.size * 8 - bits).shiftLeft(bytes.size * 8 - bits)
    fun overlaps(other: Prefix) = contains(other) || other.contains(this)
}

enum class Mode(val label: String) {
    HOME("Home"), AWAY("Away"), FULL("Full Warp"), HOTEL("Hotel"), PRIVACY("Privacy"),
    GAMING("Gaming"), BATTERY("Battery Saver"), EMERGENCY("Emergency");

    val full get() = this == FULL || this == PRIVACY || this == EMERGENCY
}

data class SmartPlan(val mode: Mode, val routes: List<String>, val dns: String, val mesh: List<String>, val nebula: Nebula.Profile? = null,
    private val pair: Gateway? = null, private val failover: Boolean = false,
    val sites: List<MeshDirectory.Site> = emptyList()) {
    val gateway = pair.takeIf { failover }

    fun wireGuard(c: Config) = c.copy(
        `interface` = c.`interface`.copy(dns = dns),
        peers = pair?.peers(c.peers, null)?.map { peer ->
            if (sites.isNotEmpty() && peer.allowedIPs.orEmpty().split(',').map(String::trim).containsAll(pair.lan))
                peer.copy(allowedIPs = peer.allowedIPs + ", " + sites.joinToString { it.cidr }) else peer
        } ?: listOf(c.peers.single().copy(allowedIPs = routes.joinToString())),
    )

    fun allowsDirect(ip: String) = mode == Mode.GAMING && runCatching {
        mesh.any { Prefix(it).contains(Prefix("$ip/32")) }
    }.getOrDefault(false)
}

fun TunnelConfig.smartPlan(requested: Mode, dir: MeshDirectory.Directory, trusted: Boolean = false,
    visited: List<String> = emptyList(), failover: Boolean = false): SmartPlan {
    val config = getConfig()
    val paired = failover || !isNebula && config.peers.size > 1 && requested == Mode.AWAY
    require(!paired || requested == Mode.AWAY && dir.selfLan && !dir.routing?.lan.isNullOrEmpty()) {
        "Gateway failover requires Away and a full LAN grant."
    }
    val mode = if (requested == Mode.HOME && !trusted) Mode.AWAY else requested
    val hub = requireNotNull(DirectPaths.hubOf(this)) { "Restore the enrolled hub DNS." }
    require(':' !in hub) { "Restore the enrolled IPv4 hub." }
    val gateway = Prefix("$hub/32")
    require(dir.selfName == MeshEnroll.header(quickConfig, "Name") && dir.selfIp in Beam.interfaceAddresses(config.`interface`.address)) {
        "Directory identity changed. Reconnect this enrollment."
    }
    require(MeshEnroll.header(quickConfig, "Expires") == null || (MeshEnroll.expiresInDays(quickConfig) ?: -1) >= 0) {
        "Renew the expired enrollment."
    }
    require(config.`interface`.allExcludedApps.isEmpty() && config.`interface`.allIncludedApps.isEmpty() && entryTunnelId == null) {
        "Remove per-app exclusions and entry tunnels first."
    }
    val neb = if (isNebula) Nebula.parse(nebulaProfile) else null
    require(neb == null || neb.isClient && neb.ip.substringBefore('/') == dir.selfIp) { "Use the enrolled Nebula client role." }
    val native = listOfNotNull(neb?.network, neb?.network6)
    val allowed = if (neb != null) native + neb.routes.map { it.cidr } else if (paired)
        config.peers.flatMap { it.allowedIPs.orEmpty().split(',').map(String::trim) }
    else requireNotNull(config.peers.singleOrNull()) { "Use a single enrolled hub." }.allowedIPs.orEmpty().split(',').map(String::trim)
    val exit = Nebula.DEFAULT_ROUTE in allowed
    val explicit = allowed.filterNot { it == Nebula.DEFAULT_ROUTE || it == "::/0" || it == "0:0:0:0:0:0:0:0/0" }
    val scopes = explicit.map { Prefix(it) }
    val hints = dir.routing
    val mesh = (native + (hints?.mesh ?: explicit.filter { Prefix(it).contains(gateway) })).distinct()
    val lan = hints?.lan ?: (explicit - mesh.toSet())
    val split = (mesh + lan).distinct()
    require(split.size <= 512) { "Too many directory routes. Review the enrollment." }
    val overlay = mesh.map { Prefix(it) }
    val local = lan.map { Prefix(it) }
    val prefixes = overlay + local
    require(local.none { subnet -> overlay.any { it.overlaps(subnet) } }) {
        "LAN and overlay overlap. Ask the operator to separate these routes."
    }
    require(lan.all { dir.selfLan || it.endsWith("/32") }) {
        "LAN access not granted. Refresh the directory."
    }
    require(prefixes.all { route -> scopes.any { it.contains(route) } || neb == null && exit && dir.selfExit &&
        (':' !in route.text || allowed.any { ':' in it && it.endsWith("/0") }) }) { "Route outside enrollment. Renew first." }
    if (mode == Mode.EMERGENCY) {
        val alternate = neb?.exitIp
        require(alternate != null && alternate != neb.routes.singleOrNull { it.cidr == Nebula.DEFAULT_ROUTE }?.via &&
            Prefix(neb.network).contains(Prefix("$alternate/32")) && alternate != dir.selfIp) {
            "Select a different approved exit in Nebula settings. WireGuard has no designated alternate."
        }
    }
    if (mode.full) {
        require(exit && dir.selfExit) { "Request an exit grant and renew this tunnel." }
        val dns = if (mode == Mode.PRIVACY) {
            requireNotNull(hints?.dns?.takeIf { ip -> dir.selfLan && ':' !in ip && ip != dir.selfIp && local.any { it.contains(Prefix("$ip/32")) } }) {
                "Ask the operator to configure filtered home DNS inside the granted LAN."
            }
        } else hub
        val run = neb?.forRun(true)?.copy(dns = dns)
        return SmartPlan(mode, native + run?.routes.orEmpty().map { it.cidr }.filterNot { it == Nebula.DEFAULT_ROUTE } +
            listOf(Nebula.DEFAULT_ROUTE, "::/0"), dns, mesh, run)
    }
    require(overlay.any { it.contains(gateway) }) { "Missing overlay routes. Update the hub or renew the split profile." }
    if (mode == Mode.HOTEL) {
        require(visited.isNotEmpty()) { "Connect to a network to check for conflicts." }
        val conflict = visited.map { Prefix(it, false) }.firstOrNull { subnet -> prefixes.any { it.overlaps(subnet) } }?.text
        require(conflict == null) { "Overlap with $conflict. Hotel refused; change networks or use Full Warp." }
    }
    val routes = if (mode == Mode.HOME) mesh else split
    val homeLan = if (mode == Mode.HOME && dir.selfLan) hints?.lan.orEmpty().distinct() else emptyList()
    val run = neb?.copy(homeLan = homeLan, routes = routes.filterNot { cidr -> native.any { Prefix(it).contains(Prefix(cidr)) } }.map { cidr ->
        neb.routes.first { it.cidr != Nebula.DEFAULT_ROUTE && Prefix(it.cidr).contains(Prefix(cidr)) }.copy(cidr = cidr)
    })
    val pair = if (paired) Gateway.checked(hub, dir.selfIp, lan, mesh, config, run) else null
    return SmartPlan(mode, routes, hub, mesh, run, pair, failover)
}

internal fun MeshDirectory.Directory.siteWarnings(t: TunnelConfig, visited: List<String>): Map<String, String?> {
    require(visited.isNotEmpty()) { "Connect to a network to check for conflicts." }
    val enrolled = t.getConfig().peers.flatMap { it.allowedIPs.orEmpty().split(',').map(String::trim) }
    val reserved = (routing?.mesh.orEmpty() + routing?.lan.orEmpty() + enrolled + visited + "$selfIp/32")
        .distinct().filterNot { it.endsWith("/0") }.map { Prefix(it, false) }
    // ponytail: pairwise intersection is bounded at 512 sites; use a prefix tree for larger directories.
    val subnets = sites.map { Prefix(it.cidr) }
    return sites.indices.associate { i ->
        val site = sites[i]
        val subnet = subnets[i]
        val conflict = reserved.firstOrNull { subnet.overlaps(it) } ?: subnets.firstOrNull { it !== subnet && subnet.overlaps(it) }
        site.name to when {
            site.router == selfName -> "This router owns ${site.name}."
            conflict != null -> "${site.name} overlaps ${conflict.text}."
            else -> null
        }
    }
}

/** Only the selected policy and its short-lived routing grant, never device lists, URLs or credentials. */
@kotlinx.serialization.Serializable
data class Selection(
    val mode: Mode, val identity: String, val at: Long, val name: String, val ip: String,
    val lan: Boolean, val exit: Boolean, val routing: MeshDirectory.Routing?, val failover: Boolean = false,
    val nodePins: List<String> = emptyList(),
) {
    fun plan(t: TunnelConfig, trusted: Boolean, visited: List<String>, now: Long = System.currentTimeMillis(),
        sites: List<MeshDirectory.Site> = emptyList(), approval: MeshDirectory.Directory? = null): SmartPlan {
        require(at > 0 && now - at in 0..600_000 && identity == identityOf(t)) {
            "Routing grant expired or enrollment changed. Revert in Mesh and reconnect to refresh."
        }
        val hints = if (mode == Mode.AWAY && !failover && sites.isEmpty() && nodePins.isNotEmpty())
            routing?.copy(mesh = routing.mesh + nodePins) else routing
        val base = t.smartPlan(mode, MeshDirectory.Directory(ip, false, emptyList(), selfName = name, selfLan = lan,
            selfExit = exit, routing = hints), trusted, visited, failover)
        if (sites.isEmpty()) return base
        require(mode == Mode.AWAY && !failover && !t.isNebula) { "Use WireGuard Away with failover off for sites." }
        require(approval != null && lan && approval.grants.isEmpty() && !routing?.mesh.isNullOrEmpty() &&
            from(t, mode, approval, at) == this) { "Refresh the full LAN grant first." }
        require(sites.distinct().size == sites.size && sites.size + base.routes.size <= 512)
        val warnings = approval.siteWarnings(t, visited)
        for (site in sites) {
            require(approval.sites.singleOrNull { it.name == site.name }?.approval == site) { "Site approval changed. Refresh and review." }
            require(warnings[site.name] == null) { warnings.getValue(site.name).orEmpty() }
        }
        return base.copy(routes = base.routes + sites.map { it.cidr }, sites = sites)
    }

    companion object {
        internal fun identityOf(t: TunnelConfig): String {
            val profile = if (t.isNebula) Nebula.parse(t.nebulaProfile) else null
            val c = t.getConfig()
            val authority = profile?.caPem ?: c.peers.joinToString(",") { it.publicKey }
            return MeshBridge.id("${t.id}|$authority|${DirectPaths.hubOf(t)}|${c.`interface`.privateKey}")
        }

        fun from(t: TunnelConfig, mode: Mode, d: MeshDirectory.Directory, now: Long = System.currentTimeMillis()): Selection {
            // gofire lists only hub-carried routes in routing.mesh. Preserve an existing node /32
            // only when the directory confirms that exact node and key. Never use it for failover.
            val pins = if (!t.isNebula && mode == Mode.AWAY && d.ordinary() && !d.routing?.mesh.isNullOrEmpty()) {
                val c = t.getConfig()
                val nodes = d.devices.drop(1).groupBy { it.meshIp + "/32" }
                c.peers.mapNotNull { peer ->
                    val pin = peer.allowedIPs?.trim() ?: return@mapNotNull null
                    val node = nodes[pin]?.singleOrNull()
                    pin.takeIf { node?.kind == "node" && node.publicKey == peer.publicKey &&
                        MeshEnroll.peerName(c.headerComments, peer.publicKey) == node.name }
                }
            } else emptyList()
            return Selection(mode, identityOf(t), now, d.selfName, d.selfIp, d.selfLan, d.selfExit, d.routing, nodePins = pins)
        }
    }
}
