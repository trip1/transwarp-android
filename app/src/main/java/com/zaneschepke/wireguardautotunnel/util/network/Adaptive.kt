package com.zaneschepke.wireguardautotunnel.util.network

import com.zaneschepke.wireguardautotunnel.core.orchestration.DirectPaths
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.coroutines.sync.Mutex

internal data class Reading(val mean: Double, val variation: Double, val failures: Double, val download: Double? = null) {
    companion object {
        fun http(b: Astrometrics.Burst): Reading? {
            if (b.icmp || b.attempts.size != 5 || b.replies.any { it < 0 || !it.isFinite() }) return null
            return Reading(b.mean ?: return null, b.jitter ?: return null, b.failurePercent?.toDouble() ?: return null)
        }
    }
}

internal enum class Workload {
    Balanced, Interactive, Bulk;

    fun metric(r: Reading?): Double? {
        if (r == null || r.mean < 0 || !r.mean.isFinite() || r.variation < 0 || !r.variation.isFinite() ||
            r.failures !in 0.0..100.0) return null
        if (this == Bulk) return r.download?.takeIf { r.failures <= 5 && it.isFinite() && it > 0 }
        return (r.mean + (if (this == Interactive) 4 else 2) * r.variation + 5 * r.failures).takeIf { it.isFinite() }
    }

    fun switch(current: Reading?, other: Reading?): Boolean {
        val a = metric(current) ?: return false
        val b = metric(other) ?: return false
        return if (this == Bulk) b >= a * 1.2 && b - a >= 5 else b <= a * 0.8 && a - b >= 5
    }
}

// An underlay epoch owns these observations. No endpoints, certificates or private keys in the cache.
internal class Adaptive {
    private data class Sample(val pin: String, val at: Long, val expires: Long, val hub: String, val reading: Reading?)
    private val samples = java.util.concurrent.ConcurrentHashMap<Int, Sample>()
    private var winner: Pair<Set<String>, String>? = null

    fun clear() {
        samples.clear()
        winner = null
    }

    fun invalidate(id: Int) { samples.remove(id) }

    private fun pin(t: TunnelConfig, g: Selection) = MeshBridge.id(
        "${g.copy(at = 0)}|${MeshBridge.id(t.quickConfig)}|${MeshBridge.id(t.nebulaProfile)}")

    fun record(t: TunnelConfig, grant: Selection, d: MeshDirectory.Directory, reading: Reading?, at: Long): Boolean {
        invalidate(t.id)
        if (!d.ordinary() || grant.mode != Mode.AWAY || grant.failover ||
            Selection.from(t, Mode.AWAY, d, grant.at) != grant) return false
        // Both directories put the serving node first and publish its WireGuard key.
        val hub = d.devices.firstOrNull() ?: return false
        if (hub.kind != "node" || !hub.online || hub.publicKey.isBlank() || hub.name.isBlank() ||
            hub.meshIp != DirectPaths.hubOf(t)) return false
        val octets = hub.meshIp.split('.')
        if (octets.size != 4) return false
        val wg = "${octets[0]}.${octets[1]}"
        val neb = "${octets[0]}.${(octets[1].toIntOrNull() ?: return false) + 1}"
        if (t.isNebula) {
            val lighthouse = Nebula.parse(t.nebulaProfile).lighthouses.firstOrNull() ?: return false
            if (!d.selfPeers || lighthouse.name != hub.name || lighthouse.ip != "$neb.${octets[2]}.${octets[3]}" ||
                d.routing?.mesh != listOf("$wg.0.0/16")) return false
        } else {
            val mesh = listOf("${hub.meshIp}/32") + if (d.selfPeers) listOf("$wg.200.0/21", "$neb.0.0/16") else emptyList()
            if (d.routing?.mesh != mesh) return false
            val c = t.getConfig()
            val primary = c.peers.singleOrNull { it.publicKey == hub.publicKey } ?: return false
            if (MeshEnroll.peerName(c.headerComments, primary.publicKey) != hub.name ||
                "${hub.meshIp}/32" !in primary.allowedIPs.orEmpty().split(',').map(String::trim) ||
                grant.nodePins.size != c.peers.size - 1) return false
        }
        samples[t.id] = Sample(pin(t, grant), at, d.expires, MeshBridge.id(hub.publicKey), reading)
        return true
    }

    private fun checked(t: TunnelConfig, g: Selection, now: Long): SmartPlan {
        require(t.id > 0 && !t.isGlobalConfig && !t.isExitNode && !t.isCloaked && !t.isDDNSTunnel &&
            !t.isMobileDataTunnel && !t.isEthernetTunnel && !t.isIpv6Preferred && !t.ipv6RestoreEnabled &&
            t.tunnelNetworks.isEmpty() && t.tunnelBSSIDs.isEmpty() && t.autoTunnelApps.isEmpty())
        require(g.mode == Mode.AWAY && !g.failover && g.lan && !g.exit && !g.routing?.mesh.isNullOrEmpty() &&
            !g.routing?.lan.isNullOrEmpty())
        val sample = requireNotNull(samples[t.id])
        require(now - sample.at in 0..900_000 && sample.pin == pin(t, g) && System.currentTimeMillis() < sample.expires)
        val plan = g.plan(t, false, emptyList())
        require(plan.gateway == null && plan.sites.isEmpty())
        val c = t.getConfig()
        if (t.isNebula) {
            val p = Nebula.parse(t.nebulaProfile)
            val rule = p.firewallInbound.single()
            require(rule.keys == setOf("host", "port", "proto") && rule.values.all { it == JsonPrimitive("any") })
            require(c.peers.isEmpty() && p.role == Nebula.ROLE_CLIENT &&
                p.exitVia.isEmpty() && !p.hasExit && p.exits.isEmpty() && p.caPem.isNotBlank() && p.certPem.isNotBlank())
            val primary = p.lighthouses.first()
            require(p.routes.all { it.via == primary.ip } && plan.nebula!!.routes.all { it.via == primary.ip })
        } else {
            require(c.`interface`.dns == plan.dns && c.peers.none { peer ->
                peer.allowedIPs.orEmpty().split(',').any { it.trim().endsWith("/0") }
            })
        }
        return plan
    }

    // Match the enrolled hub host across the two UDP ports, never just a private DNS address.
    private fun hubHost(t: TunnelConfig, plan: SmartPlan): String {
        val endpoint = plan.nebula?.lighthouses?.first()?.endpoints?.first() ?: t.getConfig().peers.single {
            "${plan.dns}/32" in it.allowedIPs.orEmpty().split(',').map(String::trim)
        }.endpoint!!
        val uri = java.net.URI("udp://$endpoint")
        val host = requireNotNull(uri.host)
        require(uri.port in 1..65535 && endpoint == "$host:${uri.port}")
        return host.lowercase()
    }

    suspend fun start(lock: Mutex, first: TunnelConfig, second: TunnelConfig, work: Workload,
        idle: suspend () -> Boolean, load: suspend (TunnelConfig) -> Selection?, elapsed: () -> Long,
        connect: suspend (TunnelConfig, SmartPlan) -> Boolean): String {
        val busy = "Busy or not in ordinary VPN mode. Disconnect first and check Auto Tunnel and DNS."
        if (!lock.tryLock()) return busy
        try {
            if (!idle()) return busy
            require(first.isNebula != second.isNebula && first.id != second.id)
            val a = requireNotNull(load(first))
            val b = requireNotNull(load(second))
            if (!idle()) return busy
            val now = elapsed()
            val one = checked(first, a, now)
            val two = checked(second, b, now)
            require(hubHost(first, one) == hubHost(second, two) &&
                a.routing!!.lan.toSet() == b.routing!!.lan.toSet() && a.routing.dns == b.routing.dns &&
                first.isMetered == second.isMetered)
            require(one.dns == two.dns && samples.getValue(first.id).hub == samples.getValue(second.id).hub)
            val pins = setOf(a.identity, b.identity)
            val prior = winner?.takeIf { it.first == pins }?.second == b.identity
            val x = samples.getValue(first.id).reading
            val y = samples.getValue(second.id).reading
            val change = if (prior) work.switch(y, x) else work.switch(x, y)
            val chooseSecond = prior != change
            val chosen = if (chooseSecond) second else first
            val reason = when {
                work.metric(x) == null || work.metric(y) == null -> "insufficient reliable $work measurements; kept choice"
                change -> "$work improvement met both thresholds"
                else -> "$work improvement below threshold; kept choice"
            }
            if (!connect(chosen, if (chooseSecond) two else one)) return "${chosen.name} refused · $reason. No retry."
            winner = pins to if (chooseSecond) b.identity else a.identity
            return "Started ${chosen.name} · $reason"
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (_: Exception) { return "Cannot verify both Away profiles. Refresh grants and run adaptive checks on this network, or start manually." }
        finally { lock.unlock() }
    }
}
