package com.zaneschepke.wireguardautotunnel.util.network

import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Directory
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Service
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Wol
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

class MeshBridge(
    internal val hub: String,
    private val fetch: (String) -> Directory = MeshDirectory::fetch,
    private val wake: (String, Wol) -> Unit = MeshDirectory::wake,
    private val get: (String) -> String = { MeshDirectory.request(hub, "GET", it) },
) {
    suspend fun directory() = withContext(Dispatchers.IO) { fetch(hub) }

    // Missing on older hubs. Only the optional summary may fail open, never a readiness check.
    suspend fun dashboard(dir: Directory) = withContext(Dispatchers.IO) {
        runCatching { stats(dir) }.getOrNull()
    }

    private fun stats(dir: Directory, name: String? = null): Stats {
        val query = name?.let { "?service=" + URLEncoder.encode(it, "UTF-8") }.orEmpty()
        return parse(get("/v1/mesh/bridge$query"), dir)
    }

    // The directory, not cached settings or a TCP result, authorizes each action.
    suspend fun ready(service: Service, host: Wol?, update: (Directory) -> Unit): Boolean {
        fun allowed(dir: Directory) = service.hostname != null && service in dir.services &&
            (host == null || dir.selfLan && host in dir.wol)
        val dir = directory().also(update)
        if (!allowed(dir)) return false
        if (host == null) return true
        return waitFor(dir, service, host, sendWake = true) { allowed(it.also(update)) }
    }

    internal suspend fun waitFor(dir: Directory, service: Service, host: Wol?, sendWake: Boolean,
        allowed: (Directory) -> Boolean): Boolean {
        return withTimeoutOrNull(60_000) {
            if (host != null && sendWake) withContext(Dispatchers.IO) { wake(hub, host) }
            while (true) {
                when (withContext(Dispatchers.IO) { stats(dir, service.name) }.services[service.name]?.state) {
                    "up" -> break
                    "down" -> if (host == null) return@withTimeoutOrNull false else delay(3_000)
                    else -> return@withTimeoutOrNull false
                }
            }
            allowed(directory())
        } ?: false
    }

    data class Health(val state: String, val latency: Long?)
    data class Host(val cpu: Double?, val memUsed: Long?, val memTotal: Long?, val diskUsed: Long?,
        val diskTotal: Long?, val uptime: Long?)
    data class Stats(val services: Map<String, Health>, val host: Host?)

    // Persist only opaque name keys and user labels, never the directory or URLs.
    @kotlinx.serialization.Serializable
    data class Options(val favorite: Boolean = false, val category: String = "", val wakeId: String? = null) {
        fun host(dir: Directory) = if (!dir.selfLan || wakeId == null) null else dir.wol.singleOrNull { id(it.name) == wakeId }
    }

    companion object {
        fun id(name: String) = MeshEnroll.sha256Hex(name.toByteArray())

        fun parse(body: String, dir: Directory): Stats {
            fun JsonObject.number(key: String) = (get(key) as? JsonPrimitive)?.takeUnless { it.isString }
            fun JsonObject.count(key: String) = number(key)?.longOrNull?.takeIf { it >= 0 }
            val root = Json.parseToJsonElement(body).jsonObject
            val visible = dir.services.map { it.name }.toSet()
            val services = (root["services"] as JsonArray).filterIsInstance<JsonObject>().mapNotNull { row ->
                val name = (row["name"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                if (name == null || name !in visible) return@mapNotNull null
                val state = (row["state"] as? JsonPrimitive)?.content
                name to Health(state?.takeIf { it == "up" || it == "down" } ?: "unknown", row.count("latency_ms"))
            }.toMap()
            val host = (root["host"] as? JsonObject)?.takeIf { dir.selfAdmin }?.run {
                Host(number("cpu_percent")?.doubleOrNull?.takeIf { it in 0.0..100.0 },
                    count("mem_used_bytes"), count("mem_total_bytes"), count("disk_used_bytes"),
                    count("disk_total_bytes"), count("uptime_seconds"))
            }
            return Stats(services, host)
        }
    }
}
