package com.zaneschepke.wireguardautotunnel.util.network

import com.wgtunnel.parser.PeerSection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

internal fun JsonObject.serviceGrants() = (this["service_grants"] as? JsonArray)?.map { it.jsonPrimitive.content }.orEmpty()

/** gofire mesh directory (`GET http://<hub mesh ip>:7453/v1/mesh/directory`, caller = WireGuard source IP). */
object MeshDirectory {
    const val PORT = 7453
    const val RETRY_MS = 5 * 60_000L

    data class Device(
        val name: String,
        val meshIp: String,
        val kind: String,
        val online: Boolean,
        val publicKey: String,
        val endpoint: String,
        /** Every overlay address (Phase 37); older hubs: mesh_ip (+ ip6). */
        val addresses: List<String> = listOf(meshIp),
    ) {
        /** Beam/ping target: any address, v4 first (every tunnel kind routes the v4 mesh ranges via the hub). */
        val reachable: String get() = addresses.firstOrNull { ':' !in it } ?: addresses.firstOrNull() ?: meshIp
    }

    data class Service(val name: String, val url: String, val kind: String) {
        val hostname = runCatching { URI(url) }.getOrNull()?.takeIf {
            it.scheme in listOf("http", "https") && it.rawUserInfo == null &&
                (it.port == -1 || it.port in 1..65535) && it.rawAuthority?.endsWith(':') == false
        }?.host?.removeSurrounding("[", "]")
    }

    /** Phase 37: name only (MACs stay on the hub). */
    data class Wol(val name: String)

    data class Site(val name: String, val router: String, val cidr: String, val dns: String?, val domain: String?,
        val online: Boolean? = null, val rx: Long? = null, val tx: Long? = null) {
        // Telemetry can change between preview and apply; approval fields must match exactly.
        val approval get() = copy(online = null, rx = null, tx = null)
    }

    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val siteFields = setOf("name", "router", "cidr", "dns", "domain", "online", "rx_bytes", "tx_bytes")
    private fun site(row: JsonObject): Site {
        require(siteFields.containsAll(row.keys))
        fun text(key: String) = row[key]?.jsonPrimitive?.also { require(it.isString) }?.content
        fun count(key: String) = row[key]?.jsonPrimitive?.let {
            require(!it.isString)
            it.content.toLong().also { n -> require(n >= 0 && n.toString() == it.content) }
        }
        val name = requireNotNull(text("name"))
        val router = requireNotNull(text("router"))
        val cidr = requireNotNull(text("cidr"))
        require(label.matches(name) && label.matches(router) && ':' !in cidr)
        val subnet = Prefix(cidr)
        val dns = text("dns")
        val domain = text("domain")
        if (dns == null) require(domain == null)
        else require(domain == "$name.home.arpa" && subnet.contains(Prefix("$dns/32")))
        val online = row["online"]?.let { require(it == JsonPrimitive(true) || it == JsonPrimitive(false)); it == JsonPrimitive(true) }
        return Site(name, router, cidr, dns, domain, online, count("rx_bytes"), count("tx_bytes"))
    }

    data class Directory(
        val selfIp: String,
        val selfPeers: Boolean,
        val devices: List<Device>,
        val services: List<Service> = emptyList(),
        val wol: List<Wol> = emptyList(),
        /** Phase 38: the caller may use the hub's admin API ([MeshAdmin]). */
        val selfAdmin: Boolean = false,
        val shields: Boolean = false,
        val selfName: String = "",
        val profile: String = "",
        val grants: List<String> = emptyList(),
        val adminUntil: String? = null,
        val selfLan: Boolean = false,
        val selfExit: Boolean = false,
        val routing: Routing? = null,
        val sites: List<Site> = emptyList(),
        val sampledAt: Long = 0,
        val siteRates: Map<String, Pair<Long?, Long?>> = emptyMap(),
        val expires: Long = Long.MAX_VALUE,
        val validPolicy: Boolean = false,
    ) {
        // currentSelf sets shields on every current hub. It signals support, not a restriction.
        internal fun ordinary() = validPolicy && shields && selfLan && !selfExit && !selfAdmin && adminUntil == null &&
            grants.isEmpty() && profile.isEmpty() && expires > System.currentTimeMillis()

        fun rates(previous: Directory?, site: Site): Pair<Long?, Long?> {
            if (previous == null || previous.sampledAt <= 0 || sampledAt - previous.sampledAt !in 1..90_000) return null to null
            val old = previous.sites.singleOrNull { it.approval == site.approval } ?: return null to null
            fun rate(a: Long?, b: Long?) = if (a == null || b == null || b < a) null else
                ((b - a) / ((sampledAt - previous.sampledAt) / 1000.0)).toLong()
            return rate(old.rx, site.rx) to rate(old.tx, site.tx)
        }
    }

    @kotlinx.serialization.Serializable
    data class Routing(
        @kotlinx.serialization.SerialName("mesh_routes") val mesh: List<String> = emptyList(),
        @kotlinx.serialization.SerialName("lan_routes") val lan: List<String> = emptyList(),
        @kotlinx.serialization.SerialName("filtered_dns") val dns: String? = null,
    )

    fun parse(json: String): Directory {
        val o = Json.parseToJsonElement(json).jsonObject
        fun JsonObject.s(k: String) = this[k]?.jsonPrimitive?.contentOrNull.orEmpty()
        val self = o["self"]?.jsonObject
        // Reject the whole list: dropping one malformed row could hide an overlap.
        val sites = runCatching {
            val rows = o["sites"]?.jsonArray ?: return@runCatching emptyList()
            require(self?.get("lan") == JsonPrimitive(true) && self["service_grants"]?.jsonArray.isNullOrEmpty())
            require(self.s("profile").let { it.isEmpty() || it in MeshAdmin.fullProfiles })
            self["expires_at"]?.jsonPrimitive?.contentOrNull?.let {
                require(java.time.Instant.parse(it).isAfter(java.time.Instant.now()))
            }
            require(rows.size <= 512)
            rows.map { site(it.jsonObject) }.also { list -> require(list.distinctBy { it.name }.size == list.size) }
        }.getOrDefault(emptyList())
        return Directory(
            self?.s("mesh_ip").orEmpty(),
            self?.get("peers") == JsonPrimitive(true),
            o["devices"]?.jsonArray.orEmpty().map {
                val d = it.jsonObject
                val addrs = d["addresses"]?.jsonArray?.map { a -> a.jsonPrimitive.content.substringBefore('/') }
                    ?.filter { a -> a.isNotEmpty() }
                    ?.takeIf { a -> a.isNotEmpty() } ?: listOf(d.s("mesh_ip"), d.s("ip6")).filter { a -> a.isNotEmpty() }
                Device(d.s("name"), d.s("mesh_ip"), d.s("kind"), d["online"]?.jsonPrimitive?.booleanOrNull == true,
                    d.s("public_key"), d.s("endpoint"), addrs)
            },
            o["services"]?.jsonArray.orEmpty().map { it.jsonObject }
                .map { Service(it.s("name"), it.s("url"), it.s("kind")) }
                .filter { it.name.isNotBlank() && it.hostname != null },
            o["wol"]?.jsonArray.orEmpty().map { it.jsonObject }.map { Wol(it.s("name")) },
            self?.get("admin") == JsonPrimitive(true),
            self?.get("shields") == JsonPrimitive(true),
            self?.s("name").orEmpty(), self?.s("profile").orEmpty(), self?.serviceGrants().orEmpty(),
            self?.get("admin_until")?.jsonPrimitive?.contentOrNull,
            self?.get("lan") == JsonPrimitive(true), self?.get("exit") == JsonPrimitive(true),
            self?.get("routing")?.let { runCatching { Json.decodeFromString<Routing>(it.toString()) }.getOrNull() },
            sites,
            validPolicy = self != null && "expires_at" in self && "admin_until" !in self && "profile" !in self &&
                ("service_grants" !in self || self["service_grants"] is JsonArray) &&
                listOf("exit", "admin", "lan", "shields", "peers").all { key ->
                    self[key] == JsonPrimitive(true) || self[key] == JsonPrimitive(false)
                },
            expires = runCatching { self?.get("expires_at")?.jsonPrimitive?.contentOrNull?.let {
                java.time.Instant.parse(it).toEpochMilli()
            } ?: Long.MAX_VALUE }.getOrDefault(0L),
        )
    }

    /** Blocking. Raw socket (like Beam): cleartext HTTP is blocked for OkHttp at this targetSdk. */
    fun fetch(hub: String): Directory = parse(request(hub, "GET", "/v1/mesh/directory"))

    /** Blocking HTTP/1.0 to the hub's directory listener (source-IP auth over the tunnel); the 2xx body. */
    fun request(hub: String, method: String, path: String, json: String? = null,
        socket: Socket = Socket(), timeout: Int = 15_000, limit: Int = Int.MAX_VALUE, deadline: Long? = null): String =
        socket.use { s ->
            s.connect(InetSocketAddress(hub, PORT), minOf(timeout, 5_000))
            s.soTimeout = timeout
            val body = json?.toByteArray() ?: ByteArray(0)
            val head = "$method $path HTTP/1.0\r\nHost: $hub:$PORT\r\n" +
                (if (json != null) "Content-Type: application/json\r\nContent-Length: ${body.size}\r\n" else "") + "\r\n"
            // HTTP/1.0: no chunked encoding, body ends at EOF
            s.getOutputStream().apply { write(head.toByteArray() + body); flush() }
            val bytes = java.io.ByteArrayOutputStream()
            val input = s.getInputStream()
            val buffer = ByteArray(8192)
            while (true) {
                if (deadline != null) {
                    val left = deadline - android.os.SystemClock.elapsedRealtime()
                    if (left <= 0) throw java.net.SocketTimeoutException()
                    s.soTimeout = minOf(timeout.toLong(), left).toInt()
                }
                val count = input.read(buffer)
                if (count < 0) break
                require(count <= limit - bytes.size())
                bytes.write(buffer, 0, count)
            }
            val res = bytes.toString("UTF-8")
            val status = res.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull()
            if (status == null || status !in 200..299) throw HttpError(status, "$path: HTTP $status ${res.substringAfter("\r\n\r\n").take(200)}".trim())
            res.substringAfter("\r\n\r\n")
        }

    /** POST /v1/mesh/wol: the hub sends the magic packet for a registered machine; throws "HTTP 403/429 …". */
    fun wake(hub: String, w: Wol) {
        request(hub, "POST", "/v1/mesh/wol", kotlinx.serialization.json.buildJsonObject {
            put("name", kotlinx.serialization.json.JsonPrimitive(w.name))
        }.toString())
    }

    class HttpError(val code: Int?, message: String) : IllegalStateException(message)

    enum class PathKind { DIRECT, RELAYED, LIGHTHOUSE, UNKNOWN }

    /**
     * Path of a Nebula host from its Status() endpoint: a lighthouse itself, `relay <ip>` = relayed via that host
     * (named from [names], ip -> name), `ip:port` = direct, null = no tunnel yet. Returns the kind plus the relay name.
     */
    fun pathOf(endpoint: String?, isLighthouse: Boolean, names: Map<String, String>): Pair<PathKind, String?> =
        when {
            isLighthouse -> PathKind.LIGHTHOUSE to null
            endpoint == null -> PathKind.UNKNOWN to null
            endpoint.startsWith("relay ") -> endpoint.removePrefix("relay ").let { PathKind.RELAYED to (names[it] ?: it) }
            else -> PathKind.DIRECT to null
        }

    /**
     * Hub speed test (Phase 37): GET /v1/mesh/speed/down?bytes=N or POST /v1/mesh/speed/up with N bytes; Mbit/s.
     * Throws "HTTP 429" when rate-limited.
     */
    fun speed(hub: String, up: Boolean, bytes: Int = SPEED_BYTES, socket: Socket = Socket()): Double =
        socket.use { s ->
            s.connect(InetSocketAddress(hub, PORT), 5_000)
            s.soTimeout = 30_000
            val path = if (up) "/v1/mesh/speed/up" else "/v1/mesh/speed/down?bytes=$bytes"
            val head = (if (up) "POST" else "GET") + " $path HTTP/1.0\r\nHost: $hub:$PORT\r\n" +
                (if (up) "Content-Type: application/octet-stream\r\nContent-Length: $bytes\r\n" else "") + "\r\n"
            val out = s.getOutputStream()
            val t0 = System.nanoTime()
            out.write(head.toByteArray())
            if (up) ByteArray(64 * 1024).let { buf -> var left = bytes; while (left > 0) { val n = minOf(left, buf.size); out.write(buf, 0, n); left -= n } }
            out.flush()
            val input = s.getInputStream().buffered()
            val status = readHeadLine(input)
            if (status?.split(' ')?.getOrNull(1) != "200") error("HTTP ${status?.split(' ')?.getOrNull(1)}")
            while (readHeadLine(input)?.isNotEmpty() == true) { }
            val buf = ByteArray(64 * 1024)
            var got = 0L
            while (true) { val n = input.read(buf); if (n < 0) break; got += n }
            val secs = (System.nanoTime() - t0) / 1e9
            check(up || got == bytes.toLong())
            mbps(if (up) bytes.toLong() else got, secs)
        }

    const val SPEED_BYTES = 10_000_000

    fun mbps(bytes: Long, secs: Double): Double = if (secs <= 0) 0.0 else bytes * 8 / secs / 1e6

    private fun readHeadLine(input: java.io.InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) return if (sb.isEmpty()) null else sb.toString()
            if (c == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(c.toChar())
        }
    }

    /**
     * Contract section 6: a direct [Peer] for every other online peers client with a known endpoint, unless self is
     * on the WebSocket relay or that endpoint already failed (no handshake) less than [RETRY_MS] ago.
     */
    fun directPeers(
        dir: Directory,
        onRelay: Boolean,
        failed: Map<String, Pair<String, Long>>,
        now: Long,
        hub: String? = null,
        enrolledKeys: Set<String> = emptySet(),
    ): List<PeerSection> {
        if (onRelay || !dir.selfPeers) return emptyList()
        return dir.devices
            .filter { it.kind == "client" && it.online && it.endpoint.isNotEmpty() && it.meshIp != dir.selfIp }
            // Even before Away is selected, directory traffic must stay on the enrolled peer.
            .filter { it.meshIp != hub && it.publicKey !in enrolledKeys && ':' !in it.meshIp &&
                runCatching { Prefix("${it.meshIp}/32", false) }.isSuccess }
            .filter { d -> failed[d.publicKey]?.let { (ep, at) -> ep == d.endpoint && now - at < RETRY_MS } != true }
            .map {
                PeerSection(publicKey = it.publicKey, endpoint = it.endpoint, allowedIPs = "${it.meshIp}/32",
                    persistentKeepalive = "25")
            }
    }
}
