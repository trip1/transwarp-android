package com.zaneschepke.wireguardautotunnel.util.network

import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Directory
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Service
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Wol
import java.net.URI
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal class Engineering(
    private val bridge: MeshBridge,
    private val wire: (String, String, String?) -> String = { method, path, body ->
        MeshDirectory.request(bridge.hub, method, path, body, limit = 512 * 1024)
    },
) {
    @Serializable data class SystemStatus(val kind: String, val name: String, val state: String, val detail: String = "")
    @Serializable data class Status(val systems: List<SystemStatus>, val requests: List<Request>)
    @Serializable data class Request(val id: String, val actor: String, val host: String, val state: String,
        @SerialName("expires_at") val expires: String) {
        init {
            require(id.matches(Regex("[a-f0-9]{32}")))
            require(listOf(actor, host).all { it.isNotBlank() && it.length <= 255 && it.none(Char::isISOControl) })
            require(state in listOf("pending", "sent", "denied", "failed"))
            Instant.parse(expires)
        }
        fun pending() = state == "pending" && Instant.parse(expires).isAfter(Instant.now())
    }

    private val json = Json { ignoreUnknownKeys = true }
    private suspend fun current(dir: Directory) = bridge.directory().also {
        check(it.selfIp.isNotBlank() && it.selfName.isNotBlank() && it.selfName == dir.selfName && it.selfIp == dir.selfIp)
    }

    suspend fun load(dir: Directory): Status = withContext(Dispatchers.IO) {
        val status = json.decodeFromString<Status>(wire("GET", "/v1/mesh/engineering", null))
        val admin = current(dir).selfAdmin && dir.selfAdmin
        Status(status.systems.filter { admin && it.kind in listOf("gofire", "proxmox", "unifi", "pihole") &&
            it.state in listOf("up", "down", "unknown") }, status.requests.filter { admin || it.actor == dir.selfName })
    }

    fun controlUrl(service: Service): String? {
        if (service.kind != "viewscreen" || service.hostname == null) return null
        val uri = URI(service.url)
        if (uri.scheme != "https" || uri.rawPath !in listOf("", "/") || uri.rawQuery != null || uri.rawFragment != null) return null
        return "https://${uri.rawAuthority}/?role=control"
    }

    // No host = one explicit readiness check. A sent request waits without a second magic packet.
    suspend fun handoff(dir: Directory, relay: Service, desktop: Service, host: Wol? = null, sent: Request? = null): String? {
        val url = controlUrl(relay) ?: return null
        fun allowed(d: Directory) = d.selfName == dir.selfName && d.selfIp == dir.selfIp &&
            d.services.singleOrNull { it.name == relay.name } == relay &&
            d.services.singleOrNull { it.name == desktop.name } == desktop && desktop.hostname != null &&
            (host == null || d.selfLan && host in d.wol)
        if (!allowed(dir)) return null
        if (sent != null && (sent.state != "sent" || sent.actor != dir.selfName || sent.host != host?.name ||
                sent !in load(dir).requests)) return null
        val latest = current(dir)
        if (!allowed(latest)) return null
        return url.takeIf { bridge.waitFor(latest, desktop, host, sendWake = sent == null, ::allowed) }
    }

    suspend fun request(dir: Directory, host: Wol): Request = withContext(Dispatchers.IO) {
        val latest = current(dir)
        check(latest.selfLan && host in latest.wol && dir.selfLan && host in dir.wol)
        val body = buildJsonObject { put("host", host.name) }
        json.decodeFromString<Request>(wire("POST", "/v1/mesh/engineering/wake", body.toString())).also {
            check(it.host == host.name && it.actor == dir.selfName && it.state == "pending")
        }
    }

    suspend fun decide(dir: Directory, request: Request, approve: Boolean): Request = withContext(Dispatchers.IO) {
        check(dir.selfAdmin && current(dir).selfAdmin && request.actor != dir.selfName && request.pending())
        val body = buildJsonObject { put("id", request.id); put("approve", approve) }
        json.decodeFromString<Request>(wire("POST", "/v1/mesh/admin/engineering/decision", body.toString())).also {
            check(it.id == request.id && it.actor == request.actor && it.host == request.host)
            check(if (approve) it.state == "sent" || it.state == "failed" else it.state == "denied")
        }
    }
}
