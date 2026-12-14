package com.zaneschepke.wireguardautotunnel.util.network

import kotlin.math.abs
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

object Astrometrics {
    private val globalV6 = Prefix("2000::/3", false)
    private val nonWan = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/3", "2001:db8::/32", "3fff::/20",
    ).map { Prefix(it, false) }

    private fun literal(ip: String) = runCatching { Prefix(ip + if (':' in ip) "/128" else "/32", false) }.getOrNull()

    fun path(fresh: Boolean, endpoint: String?, nebula: Boolean, route: String?, homeLan: List<String> = emptyList()): String {
        if (!fresh || endpoint.isNullOrBlank()) return "unknown"
        if (nebula && endpoint.startsWith("relay "))
            return if (literal(endpoint.removePrefix("relay ")) == null) "unknown" else "relay · UDP"
        val address = runCatching { java.net.URI("udp://$endpoint") }.getOrNull() ?: return "unknown"
        val host = address.host ?: return "unknown"
        return when {
            address.port !in 1..65535 -> "unknown"
            host == "127.0.0.1" && !nebula && route == "HTTPS" -> "relay · WebSocket"
            host.startsWith("127.") || host in listOf("[::1]", "localhost", "0.0.0.0", "[::]") -> "unknown"
            nebula -> {
                if (endpoint != "$host:${address.port}") return "unknown"
                val ip = literal(host.removeSurrounding("[", "]")) ?: return "unknown"
                when {
                    homeLan.any { Prefix(it).contains(ip) } -> "direct LAN · UDP"
                    ':' in host && !globalV6.contains(ip) || nonWan.any { it.contains(ip) } -> "unknown"
                    else -> "direct WAN · UDP"
                }
            }
            else -> "direct · UDP"
        }
    }

    class Recovery {
        private var running = false
        private var network: Any? = null
        private var down: Long? = null
        private var changed: Long? = null
        private var previous = emptyMap<String, Long>()

        val awaitingRx get() = changed != null

        fun observe(now: Long, up: Boolean, net: Any?, rx: Map<String, Long>): String? {
            if (running && !up) down = now
            if (running && up && net != network) {
                if (network != null) changed = now
                previous = emptyMap()
            }
            running = up
            network = net
            if (!up) {
                changed = null
                previous = emptyMap()
                return null
            }
            down?.let {
                down = null
                return "Tunnel down → running: ${now - it} ms"
            }
            val start = changed ?: return null
            if (net == null) return null
            if (rx.any { (id, bytes) -> previous[id]?.let { it >= 0 && bytes > it } == true }) {
                changed = null
                previous = emptyMap()
                return "Network change → RX: ${now - start} ms"
            }
            previous = rx
            return null
        }
    }

    data class Burst(val icmp: Boolean, val attempts: List<Double?>) {
        val replies = attempts.filterNotNull()
        val failures = attempts.size - replies.size
        val spread = if (replies.size < 2) null else replies.max() - replies.min()
        val failurePercent = if (attempts.isEmpty()) null else 100 * failures / attempts.size
        val loss = failurePercent.takeIf { icmp }
        val mean = replies.average().takeIf { it.isFinite() }
        val jitter = replies.zipWithNext { a, b -> abs(a - b) }.average().takeIf { it.isFinite() }
        val score = when {
            failures == 5 -> 0
            mean == null || jitter == null -> null
            else -> (100 - failurePercent!! - (mean / 10).toInt() - (jitter / 5).toInt()).coerceAtLeast(0)
        }
    }

    data class Counters(val time: Long, val rx: Long, val tx: Long) {
        fun rates(previous: Counters?, now: Long): Pair<Long, Long>? {
            if (previous == null || previous.time <= 0 || time <= previous.time || now - time !in 0L..20_000L ||
                previous.rx < 0 || previous.tx < 0 || rx < previous.rx || tx < previous.tx) return null
            val seconds = (time - previous.time) / 1000.0
            return ((rx - previous.rx) / seconds).toLong() to ((tx - previous.tx) / seconds).toLong()
        }
    }

    data class Report(val burst: Burst, val status: Int?, val dns: String?, val dnsMs: Long?, val wan: String?,
        val lan: Boolean?, val exit: Boolean?, val padded: Boolean?, val services: List<String>?, val directory: MeshDirectory.Directory? = null)

    suspend fun run(ping: (suspend () -> Double?)?, get: suspend (String) -> String): Report {
        val path = "/v1/mesh/diagnostics"
        var status: Int? = null
        suspend fun <T> attempt(block: suspend () -> T): T? = try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: MeshDirectory.HttpError) {
            if (status == null || e.code == 403 || e.code == 429) status = e.code
            null
        } catch (_: Exception) { null }
        suspend fun probe(query: String) = attempt {
            val body = get(path + query)
            val fields = Json.parseToJsonElement(body).jsonObject
            require(listOf("dns", "wan").all { key ->
                (fields[key] as? JsonPrimitive)?.content in listOf("up", "down", "unknown")
            })
            if (status == null) status = 200
            fields
        }
        val check = probe("?check=1")
        fun field(key: String) = check?.get(key) as? JsonPrimitive
        fun state(key: String) = field(key)?.content?.takeIf { it == "up" || it == "down" }
        fun flag(key: String) = field(key)?.takeUnless { it.isString }?.booleanOrNull
        val attempts = mutableListOf<Double?>()
        repeat(5) {
            if (ping != null) attempts += ping()?.takeIf { it.isFinite() && it >= 0 }
            else if (status == null || status == 200) {
                val start = System.nanoTime()
                val reply = probe("")
                attempts += if (reply != null) (System.nanoTime() - start) / 1e6 else null
            }
        }
        val padded = if (status == 200) probe("?pad=1")?.get("padding") == JsonPrimitive("x".repeat(1152)) else null
        var directory: MeshDirectory.Directory? = null
        val services = if (status == 403 || status == 429) null else try {
            val dir = MeshDirectory.parse(get("/v1/mesh/directory"))
            directory = dir
            val stats = MeshBridge.parse(get("/v1/mesh/bridge"), dir)
            dir.services.map { stats.services[it.name]?.state ?: "unknown" }
        } catch (e: CancellationException) { throw e } catch (_: Exception) { null }
        return Report(Burst(ping != null, attempts.takeIf { it.size == 5 }.orEmpty()), status, state("dns"),
            field("dns_ms")?.takeUnless { it.isString }?.longOrNull?.takeIf { it >= 0 }, state("wan"),
            flag("lan"), flag("exit"), padded, services, directory)
    }
}
