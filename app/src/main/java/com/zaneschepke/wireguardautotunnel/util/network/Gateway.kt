package com.zaneschepke.wireguardautotunnel.util.network

import com.wgtunnel.parser.Config
import com.wgtunnel.parser.PeerSection
import java.io.IOException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Only the primary can nominate an already enrolled overlay host. Never accept routes or keys from a probe. */
data class Gateway private constructor(
    val primary: String, val client: String, val lan: List<String>, val candidates: Set<String>,
    private val mesh: List<String>, private val pins: Map<String, String>,
) {
    companion object {
        fun checked(dns: String, client: String, lan: List<String>, mesh: List<String>, config: Config, neb: Nebula.Profile?): Gateway {
            // Older Nebula profiles route the DNS address over the other overlay. Probe the LAN next hop.
            val hub = if (neb == null) dns else neb.routes.filter { it.cidr in lan }.map { it.via }.distinct().single()
            val local = lan.map { Prefix(it) }
            val self = Prefix("$client/32")
            require(hub != client && local.none { a -> a.contains(self) || local.any { b -> a !== b && a.overlaps(b) } })
            val pins = mutableMapOf<String, String>()
            val candidates = if (neb != null) {
                require(':' !in hub && Prefix(neb.network).contains(Prefix("$hub/32")))
                val hosts = neb.lighthouses.map { it.ip }
                require(hub in hosts && hosts.distinct().size == hosts.size)
                hosts.filter { it != hub && it != client && ':' !in it && Prefix(neb.network).contains(Prefix("$it/32")) }
            } else {
                val peers = config.peers
                val selfKey = Config.generatePublicKeyFromPrivateKey(config.`interface`.privateKey)
                require(peers.size >= 2 && peers.all { !it.endpoint.isNullOrBlank() && it.publicKey.isNotBlank() && it.publicKey != selfKey } &&
                    peers.distinctBy { it.publicKey }.size == peers.size) { "Enroll a separate pinned standby peer first." }
                val primary = peers.single { peer -> peer.allowedIPs.orEmpty().split(',').map(String::trim).containsAll(lan) }
                val base = primary.allowedIPs.orEmpty().split(',').map(String::trim)
                require(base.map { Prefix(it) }.any { it.contains(Prefix("$hub/32")) })
                for (peer in peers - primary) pins[peer.publicKey] = peer.allowedIPs.orEmpty().trim()
                require(pins.values.distinct().size == pins.size)
                pins.values.map { pin ->
                    val host = pin.removeSuffix("/32")
                    require(pin == "$host/32" && ':' !in host && host != hub && host != client &&
                        mesh.any { Prefix(it).contains(Prefix(pin)) } && pin !in base)
                    host
                }
            }
            require(candidates.isNotEmpty()) { "No enrolled standby gateway available." }
            return Gateway(hub, client, lan, candidates.toSet(), mesh - pins.values.toSet(), pins)
        }
    }

    fun peers(base: List<PeerSection>, standby: String?): List<PeerSection> {
        require(standby == null || standby in candidates)
        require(base.size == pins.size + 1)
        require(base.map { it.publicKey }.containsAll(pins.keys))
        return base.map { peer ->
            val pin = pins[peer.publicKey]
            val routes = if (pin == null) mesh else listOf(pin)
            val ownsLan = pin == standby?.let { "$it/32" }
            peer.copy(allowedIPs = (if (ownsLan) routes + lan else routes).joinToString())
        }
    }

    fun profile(base: Nebula.Profile, standby: String?): Nebula.Profile {
        require(standby == null || standby in candidates)
        return base.copy(routes = base.routes.map { if (it.cidr in lan) it.copy(via = standby ?: primary) else it })
    }
}

@Serializable
private data class Report(val role: String, val primary: String, val standby: String, val client: String,
    @SerialName("lan_routes") val lan: List<String>, val policy: String, val ready: Boolean)

class GatewayWatch(private val plan: Gateway) {
    private var armed: Report? = null
    private var failures = 0
    private var successes = 0
    private var last = 0L
    private var lastPair = 0L
    var standby: String? = null
        private set
    val status get() = when {
        standby != null -> "LAN via standby $standby · primary recovery $successes/3"
        armed != null -> "LAN via primary · standby ready · failures $failures/3"
        else -> "LAN via primary · standby unavailable"
    }

    fun reset() {
        armed = null
        standby = null
        successes = 0
        failures = 0
    }

    // Only transport loss counts as a missed response. HTTP errors, invalid replies and loss of VPN trust disarm.
    fun poll(now: Long, read: (String) -> String) {
        // Missed checks (e.g. deep sleep) or five minutes without a healthy pair invalidate the nomination.
        if (now - last !in 0..25_000 || now - lastPair !in 0 until 300_000L) reset()
        last = now
        try {
            val p = try { Json.decodeFromString<Report>(read(plan.primary)) } catch (_: IOException) { null }
            val pair = p?.copy(ready = true, lan = p.lan.sorted()) ?: armed ?: return reset()
            require(pair.role == "primary" && pair.primary == plan.primary && pair.client == plan.client &&
                pair.standby in plan.candidates && pair.policy.matches(Regex("[0-9a-f]{64}")) &&
                pair.lan == plan.lan.sorted() && (armed == null || pair == armed))
            val s = Json.decodeFromString<Report>(read(pair.standby))
            require(s.copy(lan = s.lan.sorted()) == pair.copy(role = "standby"))
            if (p?.ready == true) {
                lastPair = now
                armed = pair
                failures = 0
                if (++successes >= 3) standby = null
            } else if (armed != null) {
                successes = 0
                if (++failures >= 3) standby = pair.standby
            }
        } catch (e: java.util.concurrent.CancellationException) { throw e }
        catch (_: Exception) { reset() }
    }
}
