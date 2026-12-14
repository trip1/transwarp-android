package com.zaneschepke.wireguardautotunnel.util.network

import java.io.File
import java.io.InputStream
import java.io.DataInputStream
import java.nio.file.Files
import java.security.MessageDigest
import java.time.Instant
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*
import okio.Buffer
import okio.buffer
import okio.sink
import okio.source

internal const val CHUNK = 262144
internal const val MAX_CARGO = 1073741824L
private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

internal fun cargoName(name: String): String {
    require(name.isNotBlank() && !name.startsWith('.') && !name.endsWith('.') && !name.endsWith(' ') && ':' !in name && name.none { it.isISOControl() || it in "/\\" || it in '\u202a'..'\u202e' })
    require(name.encodeToByteArray(throwOnInvalidSequence = true).size <= 255)
    return name
}

internal fun cargoPath(root: String, path: String): String {
    require(label.matches(root) && path.toByteArray().size <= 4096)
    if (path.isNotEmpty()) path.split('/').forEach(::cargoName)
    return "root=$root&path=" + URLEncoder.encode(path, "UTF-8").replace("+", "%20").replace("*", "%2A")
}

internal fun digestCargo(input: InputStream, guard: () -> Unit): Pair<Long, String> {
    val digest = MessageDigest.getInstance("SHA-256")
    val bytes = ByteArray(CHUNK)
    var size = 0L
    while (true) {
        guard()
        val n = input.read(bytes)
        if (n < 0) break
        size += n
        require(n > 0 && size <= MAX_CARGO)
        digest.update(bytes, 0, n)
    }
    return size to digest.digest().joinToString("") { "%02x".format(it) }
}

/** HTTP/1.0, connection close. Only accepts sockets already bound to the selected VPN. */
internal class Cargo(private val hub: String, private val socket: () -> Socket) {
    private fun call(path: String, body: ByteArray? = null, method: String = "GET", token: String = "",
        limit: Int = 2_097_152): ByteArray = socket().use { s ->
        s.connect(InetSocketAddress(hub, MeshDirectory.PORT), 5000)
        val out = s.sink().buffer()
        out.timeout().deadline(30, TimeUnit.SECONDS)
        out.writeUtf8("$method /v1/mesh/cargo/$path HTTP/1.0\r\nHost: $hub:${MeshDirectory.PORT}\r\nCache-Control: no-store\r\n")
        if (token.isNotEmpty()) {
            require(token.matches(Regex("[a-f0-9]{64}")))
            out.writeUtf8("X-Transwarp-Share: $token\r\n")
        }
        if (body != null) {
            val type = if (path.startsWith("write?")) "octet-stream" else "json"
            out.writeUtf8("Content-Type: application/$type\r\nContent-Length: ${body.size}\r\n")
        }
        out.writeUtf8("\r\n")
        if (body != null) out.write(body)
        out.flush()
        val input = s.source().buffer()
        input.timeout().deadline(60, TimeUnit.SECONDS)
        val status = input.readUtf8LineStrict(1024).split(' ').getOrNull(1)?.toIntOrNull()
        if (status != 200) throw MeshDirectory.HttpError(status, "Cargo HTTP $status")
        var length: Int? = null
        var remaining = 16384L
        while (true) {
            val line = input.readUtf8LineStrict(remaining)
            if (line.isEmpty()) break
            remaining -= line.length + 1
            val key = line.substringBefore(':')
            require(!key.equals("Transfer-Encoding", true))
            if (key.equals("Content-Length", true)) {
                require(length == null)
                length = line.substringAfter(':').trim().toInt()
                require(length in 0..limit)
            }
        }
        val bytes = Buffer()
        while (input.read(bytes, 8192) != -1L) require(bytes.size <= limit)
        require(length == null || bytes.size == length.toLong())
        bytes.readByteArray()
    }

    private inline fun <reified T> json(path: String, body: JsonObject? = null,
        method: String = if (body == null) "GET" else "POST", token: String = ""): T =
        Json.decodeFromString(call(path, body?.toString()?.toByteArray(), method, token).decodeToString(throwOnInvalidSequence = true))

    @Serializable private class Roots(val roots: List<String>)
    @Serializable class Entry(val name: String, val dir: Boolean, val size: Long)
    @Serializable private class Listing(val entries: List<Entry>)

    fun roots() = json<Roots>("roots").roots.onEach { require(label.matches(it)) }
    fun list(root: String, path: String) = json<Listing>("list?${cargoPath(root, path)}").entries.onEach {
        Ref(root, path).child(it.name)
        require(it.size >= 0)
    }

    @Serializable class Ref(val root: String = "", val path: String = "", val token: String = "") {
        init {
            if (token.isEmpty()) cargoPath(root, path)
            else require(root.isEmpty() && path.isEmpty() && token.matches(Regex("[a-f0-9]{64}")))
        }
        fun query() = if (token.isEmpty()) "?${cargoPath(root, path)}" else ""
        fun child(name: String) = Ref(root, (if (path.isEmpty()) "" else "$path/") + cargoName(name))
        companion object {
            fun fromLink(link: String): Ref {
                require(link.startsWith("transwarp://cargo/"))
                return Ref(token = link.removePrefix("transwarp://cargo/").also { require(it.isNotEmpty()) })
            }
        }
    }

    @Serializable class Share(val token: String, val expires_at: String) {
        val link get() = "transwarp://cargo/$token"
    }
    fun share(ref: Ref) = json<Share>("share", buildJsonObject {
        put("root", ref.root); put("path", ref.path); put("ttl", 900)
    }).also { Ref.fromLink(it.link); Instant.parse(it.expires_at) }

    @Serializable private class Clip(val text: String)
    @Serializable private class Ok(val ok: Boolean)
    fun clipboard(text: String? = null): String {
        val value = text ?: json<Clip>("clipboard").text
        require(value.encodeToByteArray(throwOnInvalidSequence = true).size <= 65536)
        if (text != null) check(json<Ok>("clipboard", buildJsonObject { put("text", text) }, "PUT").ok)
        return value
    }

    @Serializable private class Ack(val id: String = "", val offset: Long, val done: Boolean)
    fun upload(ref: Ref, size: Long, hash: String, input: InputStream, progress: (Long, Long) -> Unit): Boolean {
        require(ref.path.isNotEmpty() && size in 0..MAX_CARGO && hash.matches(Regex("[a-f0-9]{64}")))
        val start = json<Ack>("begin", buildJsonObject {
            put("root", ref.root); put("path", ref.path); put("size", size); put("sha256", hash)
        })
        var offset = start.offset
        require(offset in 0..size && start.done == (offset == size))
        require(start.id.matches(Regex("[a-f0-9]{32}")) || start.done && start.id.isEmpty())
        progress(offset, size)
        if (start.done) return start.id.isNotEmpty()
        val data = DataInputStream(input)
        var skip = offset
        while (skip > 0) {
            val n = data.skip(skip)
            if (n == 0L) { data.readByte(); skip-- } else skip -= n
        }
        while (offset < size) {
            val bytes = ByteArray(minOf(CHUNK.toLong(), size - offset).toInt())
            data.readFully(bytes)
            val reply = call("write?id=${start.id}&offset=$offset", bytes, "PUT", limit = 4096)
            val ack = Json.decodeFromString<Ack>(reply.decodeToString(throwOnInvalidSequence = true))
            offset += bytes.size
            require(ack.id == start.id && ack.offset == offset && ack.done == (offset == size))
            progress(offset, size)
        }
        return true
    }

    @Serializable class Stat(val name: String, val size: Long, val sha256: String)
    fun stat(ref: Ref) = json<Stat>("stat${ref.query()}", token = ref.token).also {
        cargoName(it.name)
        require(ref.token.isNotEmpty() || ref.path.substringAfterLast('/') == it.name)
        require(it.size in 0..MAX_CARGO && it.sha256.matches(Regex("[a-f0-9]{64}")))
    }

    // Both paths are generated in app-private storage. A hard link publishes atomically without replacement.
    fun download(ref: Ref, part: File, file: File, expected: Stat? = null, progress: (Long, Long) -> Unit) {
        val info = stat(ref)
        if (expected != null) require(info.name == expected.name && info.size == expected.size && info.sha256 == expected.sha256)
        var offset = part.length()
        require(offset <= info.size)
        progress(offset, info.size)
        java.io.FileOutputStream(part, true).use { out ->
            while (offset < info.size) {
                val query = if (ref.token.isEmpty()) ref.query() + "&" else "?"
                val bytes = call("read${query}offset=$offset", token = ref.token, limit = CHUNK)
                require(bytes.isNotEmpty() && bytes.size <= info.size - offset)
                out.write(bytes)
                offset += bytes.size
                progress(offset, info.size)
            }
            out.fd.sync()
        }
        val actual = part.inputStream().use { digestCargo(it) { progress(offset, info.size) } }
        if (actual != (info.size to info.sha256)) {
            part.delete()
            error("Integrity check failed")
        }
        progress(offset, info.size)
        Files.createLink(file.toPath(), part.toPath())
        part.delete()
    }
}
