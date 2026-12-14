package com.zaneschepke.wireguardautotunnel.core.worker

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.DocumentsContract as Docs
import android.provider.DocumentsContract.Document as Doc
import android.system.Os
import android.system.OsConstants
import androidx.work.*
import com.wgtunnel.backend.model.BackendMode
import com.zaneschepke.wireguardautotunnel.core.orchestration.DirectPaths
import com.zaneschepke.wireguardautotunnel.core.orchestration.TunnelCoordinator
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.domain.repository.TunnelRepository
import com.zaneschepke.wireguardautotunnel.util.network.*
import java.io.File
import java.io.IOException
import java.net.Socket
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.*
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

internal val Context.cargoDir get() = File(noBackupFilesDir, "cargo")
internal fun Context.received(item: CargoJob) = File(filesDir, "cargo-${item.key}")
internal fun Context.cargoJobs() = cargoDir.listFiles().orEmpty().filter { it.extension == "json" }
    .sortedByDescending { it.lastModified() }.mapNotNull { runCatching { CargoJob.load(cargoDir, it.nameWithoutExtension) }.getOrNull() }

internal fun Context.schedule(item: CargoJob) {
    val request = OneTimeWorkRequestBuilder<CargoWorker>().addTag("cargo").addTag(item.key)
        .setInputData(workDataOf("key" to item.key)).build()
    WorkManager.getInstance(this).enqueueUniqueWork(item.key, ExistingWorkPolicy.KEEP, request).result.get()
}

// WorkManager marks cancellation before a blocking read necessarily returns.
private val inUse = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

internal fun Context.removeCargo(item: CargoJob) {
    check(inUse.add(item.key))
    try { removeFiles(item) } finally { inUse.remove(item.key) }
}

private fun Context.removeFiles(item: CargoJob) {
    val copy = received(item)
    if (copy.exists()) check(copy.delete())
    for (suffix in listOf("part", "items", "tmp", "json")) {
        val file = File(cargoDir, "${item.key}.$suffix")
        check(!file.exists() || file.delete())
    }
    if (item.source.isNotEmpty() && cargoJobs().none { it.source == item.source }) {
        runCatching { contentResolver.releasePersistableUriPermission(Uri.parse(item.source), Intent.FLAG_GRANT_READ_URI_PERMISSION) }
    }
}

internal fun cargoMessage(e: Throwable) = when ((e as? MeshDirectory.HttpError)?.code) {
    403 -> "Access denied. Check LAN access and Cargo membership."
    404 -> "Cargo unavailable, file missing or link expired."
    409 -> "Conflict · nothing replaced."
    413 -> "Too large or staging full."
    else -> if (e is SecurityException || e is IllegalArgumentException) "Unsupported path, file or response."
        else "Check the selected VPN, file access and available storage. Retry to resume."
}

/** Pin one VPN network and one enrollment for the whole operation. No proxy/underlay fallback. */
internal suspend fun <T> TunnelCoordinator.withCargo(t: TunnelConfig, task: CargoJob? = null,
    action: suspend (Cargo, () -> Unit, (String) -> Socket) -> T): T = withContext(Dispatchers.IO) {
    val hub = requireNotNull(DirectPaths.hubOf(t))
    Prefix("$hub/32")
    val owner = Selection.identityOf(t)
    val session = routing.cargoSession
    task?.checkSession(owner, session?.second)
    val vpn = routing.vpnFor(t, hub)
    val running = coroutineContext.job
    fun guard() {
        running.ensureActive()
        val active = backendStatus.value.activeTunnels[t.id]
        check(session == (t.id to owner) && routing.cargoSession === session && active != null &&
            (t.isNebula || active.mode is BackendMode.Vpn))
    }
    val current = AtomicReference<Socket?>()
    fun socket(ip: String): Socket {
        guard()
        Prefix("$ip/32")
        check(routing.vpnFor(t, ip) == vpn)
        return vpn.socketFactory.createSocket().also { current.set(it) }
    }
    val closer = launch(start = CoroutineStart.UNDISPATCHED) {
        try {
            while (routing.cargoSession === session) delay(1000)
        } finally { current.get()?.close() }
    }
    try {
        guard()
        action(Cargo(hub) { socket(hub) }, ::guard, ::socket).also {
            guard()
            check(routing.vpnFor(t, hub) == vpn)
        }
    } finally { closer.cancel() }
}

private const val LOCAL = "com.android.externalstorage.documents"

internal fun Context.localDocument(uri: Uri, tree: Boolean = false) {
    require(uri.scheme == "content" && (uri.authority == LOCAL || !tree && uri.authority in
        setOf("com.android.providers.downloads.documents", "com.android.providers.media.documents")))
    require(if (tree) Docs.isTreeUri(uri) else Docs.isDocumentUri(this, uri))
}

internal fun Context.fileName(uri: Uri): String {
    localDocument(uri)
    return requireNotNull(contentResolver.query(uri, arrayOf(Doc.COLUMN_DISPLAY_NAME), null, null, null)).use {
        require(it.moveToFirst())
        cargoName(it.getString(0))
    }
}

internal fun Context.openCargo(uri: Uri): ParcelFileDescriptor.AutoCloseInputStream {
    localDocument(uri)
    val fd = requireNotNull(contentResolver.openFileDescriptor(uri, "r"))
    try {
        val st = Os.fstat(fd.fileDescriptor)
        require(OsConstants.S_ISREG(st.st_mode) && st.st_size in 0..MAX_CARGO)
        return ParcelFileDescriptor.AutoCloseInputStream(fd)
    } catch (e: Exception) { fd.close(); throw e }
}

@Serializable private class Source(val uri: String, val remote: Cargo.Ref)

/** Snapshot the selected tree once. Never follow a provider's child ID outside its direct parent. */
private fun Context.scan(item: CargoJob, guard: () -> Unit): Pair<List<Source>, Int> {
    val tree = Uri.parse(item.source)
    localDocument(tree, true)
    val files = mutableListOf<Source>()
    var unsupported = 0
    var count = 0
    fun visit(id: String, remote: Cargo.Ref, depth: Int) {
        guard()
        require(depth <= 64)
        val children = Docs.buildChildDocumentsUriUsingTree(tree, id)
        val columns = arrayOf(Doc.COLUMN_DOCUMENT_ID, Doc.COLUMN_DISPLAY_NAME, Doc.COLUMN_MIME_TYPE, Doc.COLUMN_SIZE)
        val folders = mutableListOf<Pair<String, Cargo.Ref>>()
        requireNotNull(contentResolver.query(children, columns, null, null, null)).use { rows ->
            require(!rows.extras.getBoolean(Docs.EXTRA_LOADING) && rows.extras.getString(Docs.EXTRA_ERROR) == null)
            while (rows.moveToNext()) {
                guard()
                require(++count <= 4096)
                val child = rows.getString(0)
                val name = rows.getString(1)
                val dest = runCatching { remote.child(name) }.getOrNull()
                val prefix = if (id.endsWith(':')) id else "$id/"
                if (dest == null || child != prefix + name || rows.getLong(3) > MAX_CARGO) { unsupported++; continue }
                if (rows.getString(2) == Doc.MIME_TYPE_DIR) folders.add(child to dest)
                else files.add(Source(Docs.buildDocumentUriUsingTree(tree, child).toString(), dest))
            }
        }
        folders.forEach { (child, dest) -> visit(child, dest, depth + 1) }
    }
    visit(Docs.getTreeDocumentId(tree), item.ref, 0)
    return files to unsupported
}

internal class CargoWorker(context: Context, params: WorkerParameters,
    private val repo: TunnelRepository, private val coordinator: TunnelCoordinator) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val key = inputData.getString("key") ?: return@withContext Result.failure()
        if (!inUse.add(key)) return@withContext Result.retry()
        try { transfer(key) } finally { inUse.remove(key) }
    }

    private suspend fun transfer(key: String): Result = coroutineScope {
        val ctx = applicationContext
        val dir = ctx.cargoDir
        var item = runCatching { CargoJob.load(dir, key) }.getOrNull() ?: return@coroutineScope Result.failure()
        if (item.done) return@coroutineScope Result.success()
        fun save(next: CargoJob) { ensureActive(); next.save(dir); item = next }
        try {
            val t = repo.getById(item.tunnel) ?: return@coroutineScope Result.failure()
            if (Selection.identityOf(t) != item.owner) return@coroutineScope Result.failure()
            if (coordinator.routing.cargoSession != (t.id to item.owner)) {
                save(item.copy(status = "Waiting for this VPN"))
                return@coroutineScope Result.retry()
            }
            coordinator.withCargo(t, item) { hub, guard, _ ->
                var last = -1000L
                fun progress(at: Long, size: Long) {
                    guard()
                    val now = SystemClock.elapsedRealtime()
                    if (now - last >= 500) {
                        setProgressAsync(workDataOf("at" to at, "size" to size, "next" to item.next))
                        last = now
                    }
                }
                val expected = item.expected
                if (expected != null) {
                    val part = File(dir, "$key.part")
                    val target = ctx.received(item)
                    if (!target.exists()) hub.download(item.ref, part, target, expected, ::progress)
                    else check(target.inputStream().use { digestCargo(it, guard) } == (expected.size to expected.sha256))
                    part.delete()
                } else {
                    val manifest = File(dir, "$key.items")
                    val sources = when {
                        !item.tree -> listOf(Source(item.source, item.ref))
                        manifest.exists() -> Json.decodeFromString<List<Source>>(manifest.readText())
                        else -> {
                            val (list, unsupported) = ctx.scan(item, guard)
                            save(item.copy(unsupported = unsupported))
                            val temp = File(dir, "$key.tmp")
                            temp.outputStream().use { it.write(Json.encodeToString(list).toByteArray()); it.fd.sync() }
                            check(temp.renameTo(manifest))
                            list
                        }
                    }
                    require(item.next in 0..sources.size)
                    for (source in sources.drop(item.next)) {
                        guard()
                        val uri = Uri.parse(source.uri)
                        val next = try {
                            ctx.openCargo(uri).use { input ->
                                val (size, hash) = digestCargo(input, guard)
                                save(item.pin(hash))
                                input.channel.position(0)
                                item.synced { hub.upload(source.remote, size, hash, input, ::progress) }
                            }
                        } catch (e: java.io.FileNotFoundException) {
                            if (!item.tree) throw e
                            item.copy(next = item.next + 1, uploadHash = "", unsupported = item.unsupported + 1)
                        }
                        save(next)
                    }
                }
            }
            save(item.copy(status = "Complete", done = true,
                ref = if (item.ref.token.isEmpty()) item.ref else Cargo.Ref("received")))
            Result.success()
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) {
            ensureActive()
            save(item.copy(status = cargoMessage(e)))
            if (e is IOException && runAttemptCount < 5) Result.retry() else Result.failure()
        }
    }
}
