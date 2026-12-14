package com.zaneschepke.wireguardautotunnel.util.network

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.util.UUID
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** WorkManager sees only the random key. This record and any partial stay under noBackupFilesDir. */
@Serializable
internal data class CargoJob(
    val tunnel: Int, val owner: String, val ref: Cargo.Ref,
    val source: String = "", val tree: Boolean = false, val expected: Cargo.Stat? = null,
    val key: String = UUID.randomUUID().toString(), val next: Int = 0, val conflicts: Int = 0,
    val skipped: Int = 0, val unsupported: Int = 0, val status: String = "Queued", val done: Boolean = false,
    val uploadHash: String = "",
) {
    init { require(UUID.fromString(key).toString() == key) }

    fun checkSession(stored: String, running: String?) {
        check(owner == stored && owner == running)
    }

    fun pin(hash: String): CargoJob {
        check(uploadHash.isEmpty() || uploadHash == hash)
        return copy(uploadHash = hash)
    }

    fun synced(upload: () -> Boolean): CargoJob = try {
        copy(next = next + 1, uploadHash = "", skipped = skipped + if (upload()) 0 else 1)
    } catch (e: MeshDirectory.HttpError) {
        if (!tree || e.code !in listOf(409, 413, 400)) throw e
        if (e.code == 409) copy(next = next + 1, uploadHash = "", conflicts = conflicts + 1)
        else copy(next = next + 1, uploadHash = "", unsupported = unsupported + 1)
    }

    fun save(dir: File) {
        dir.mkdirs()
        val tmp = File(dir, "$key.tmp")
        tmp.outputStream().use { it.write(Json.encodeToString(this).toByteArray()); it.fd.sync() }
        Files.move(tmp.toPath(), File(dir, "$key.json").toPath(), ATOMIC_MOVE)
    }

    companion object {
        fun load(dir: File, key: String): CargoJob {
            require(UUID.fromString(key).toString() == key)
            return Json.decodeFromString<CargoJob>(File(dir, "$key.json").readText()).also { require(it.key == key) }
        }
    }
}
