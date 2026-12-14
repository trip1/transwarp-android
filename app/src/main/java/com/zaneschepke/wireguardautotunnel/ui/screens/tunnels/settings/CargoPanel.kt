package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.settings

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.zaneschepke.wireguardautotunnel.BuildConfig
import com.zaneschepke.wireguardautotunnel.core.orchestration.TunnelCoordinator
import com.zaneschepke.wireguardautotunnel.core.worker.*
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.ui.common.button.SurfaceRow
import com.zaneschepke.wireguardautotunnel.ui.common.label.GroupLabel
import com.zaneschepke.wireguardautotunnel.ui.common.text.DescriptionText
import com.zaneschepke.wireguardautotunnel.util.network.*
import kotlinx.coroutines.*

@Composable
internal fun CargoPanel(t: TunnelConfig, coordinator: TunnelCoordinator, connected: Boolean) {
    var expanded by remember { mutableStateOf(false) }
    SurfaceRow(title = "Cargo Bay", description = { DescriptionText("Browse exports · transfers · Beam · shared clipboard") },
        onClick = { expanded = !expanded })
    if (!expanded) return
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val owner = remember(t) { Selection.identityOf(t) }
    var message by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var refresh by remember { mutableIntStateOf(0) }
    var folder by remember { mutableStateOf<Cargo.Ref?>(null) }
    var entries by remember { mutableStateOf(emptyList<Cargo.Entry>()) }
    var roots by remember { mutableStateOf<List<String>?>(null) }
    var peers by remember { mutableStateOf(emptyList<MeshDirectory.Device>()) }
    var target by remember { mutableStateOf<MeshDirectory.Device?>(null) }
    val clipboard = remember { requireNotNull(context.getSystemService(ClipboardManager::class.java)) }
    fun copy(text: String) {
        clipboard.setPrimaryClip(ClipData.newPlainText("Cargo", text).apply {
            description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
        })
    }
    fun perform(action: suspend () -> String) {
        if (busy) return
        busy = true
        message = "Working…"
        scope.launch {
            try { message = action() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { message = cargoMessage(e) }
            finally { busy = false; refresh++ }
        }
    }
    suspend fun <T> request(action: Cargo.() -> T) = coordinator.withCargo(t) { hub, _, _ -> hub.action() }
    fun browse(next: Cargo.Ref?) = perform {
        if (next == null) {
            folder = null
            roots = null
            roots = request { roots() }
        }
        entries = if (next == null) emptyList() else request { list(next.root, next.path) }
        folder = next
        if (next != null && entries.isEmpty()) "No visible files." else ""
    }
    suspend fun enqueue(item: CargoJob) = withContext(Dispatchers.IO) {
        if (item.source.isNotEmpty()) context.contentResolver.takePersistableUriPermission(Uri.parse(item.source), Intent.FLAG_GRANT_READ_URI_PERMISSION)
        item.save(context.cargoDir)
        context.schedule(item)
        "Queued · see Transfers."
    }
    fun download(ref: Cargo.Ref) = perform {
        val stat = request { stat(ref) }
        enqueue(CargoJob(t.id, owner, ref, expected = stat))
    }
    fun upload(uri: Uri, tree: Boolean) = perform {
        val dest = requireNotNull(folder)
        val remote = withContext(Dispatchers.IO) {
            context.localDocument(uri, tree)
            if (tree) dest else dest.child(context.fileName(uri))
        }
        enqueue(CargoJob(t.id, owner, remote, uri.toString(), tree))
    }
    val file = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { it?.let { upload(it, false) } }
    val tree = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { it?.let { upload(it, true) } }
    val beam = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val peer = target
        target = null
        if (uri != null && peer != null) perform {
            coordinator.withCargo(t) { _, guard, socket ->
                val fresh = coordinator.routing.directory(t)
                check(fresh.devices.any { it.name == peer.name && it.publicKey == peer.publicKey && it.reachable == peer.reachable })
                val name = context.fileName(uri)
                context.openCargo(uri).use { input ->
                    val size = input.channel.size()
                    require(size in 0..Beam.MAX_BYTES)
                    guard()
                    check(Beam.send(peer.reachable, name, size, input, socket(peer.reachable)) == 201)
                }
            }
            "Beam delivered."
        }
    }
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (message.isNotEmpty()) DescriptionText(message)
        if (!connected) DescriptionText("Connect this VPN for Cargo. Queued transfers need the same enrollment.")
        CargoTransfers(owner, refresh, ::perform)
        if (!connected) return@Column
        val dest = folder
        GroupLabel("Hub exports · ${dest?.let { "${it.root}/${it.path}" } ?: "NAS"}")
        Row {
            TextButton(enabled = !busy, onClick = { browse(null) }) { Text("Browse roots") }
            if (dest != null) {
                TextButton(enabled = !busy, onClick = { browse(if (dest.path.isEmpty()) null else
                    Cargo.Ref(dest.root, dest.path.substringBeforeLast('/', ""))) }) { Text("Up") }
                TextButton(enabled = !busy, onClick = { browse(dest) }) { Text("Refresh") }
            }
        }
        if (dest == null) roots?.forEach { root ->
            SurfaceRow(title = root, enabled = !busy, onClick = { browse(Cargo.Ref(root)) })
        } else {
            DescriptionText("Local files only · 1 GiB each. Sync copies folder contents here once, including subfolders. No overwrites or deletions.")
            Row {
                TextButton(enabled = !busy, onClick = { file.launch(arrayOf("*/*")) }) { Text("Upload file") }
                TextButton(enabled = !busy, onClick = { tree.launch(null) }) { Text("Sync folder here") }
            }
            key(dest) {
                LazyColumn(Modifier.heightIn(max = 340.dp)) {
                    items(entries) { entry ->
                        val child = dest.child(entry.name)
                        if (entry.dir) SurfaceRow(title = "${entry.name}/", enabled = !busy, onClick = { browse(child) })
                        else {
                            Text("${entry.name} · ${entry.size} B")
                            Row {
                                TextButton(enabled = !busy && entry.size <= MAX_CARGO, onClick = { download(child) }) { Text("Download") }
                                TextButton(enabled = !busy && entry.size <= MAX_CARGO, onClick = { perform {
                                    val share = request { share(child) }
                                    copy(share.link)
                                    "Member link copied · expires ${share.expires_at}"
                                } }) { Text("Copy 15 min link") }
                            }
                        }
                    }
                }
            }
        }
        if (roots != null) {
            GroupLabel("Members on this hub")
            TextButton(enabled = !busy, onClick = { perform {
                val link = requireNotNull(clipboard.primaryClip?.getItemAt(0)?.text).toString()
                val ref = Cargo.Ref.fromLink(link)
                enqueue(CargoJob(t.id, owner, ref, expected = request { stat(ref) }))
            } }) { Text("Paste member link and download") }
            DescriptionText("Shared clipboard · available to all Cargo members for 5 minutes. Plain text up to 64 KiB.")
            TextButton(enabled = !busy, onClick = { perform {
                val text = requireNotNull(clipboard.primaryClip?.getItemAt(0)?.text).toString()
                request { clipboard(text) }
                "Clipboard sent."
            } }) { Text("Send phone clipboard to members") }
            TextButton(enabled = !busy, onClick = { perform {
                copy(request { clipboard() })
                "Shared text copied."
            } }) { Text("Copy shared text to phone") }
        }
        GroupLabel("Beam to desktop · foreground only")
        TextButton(enabled = !busy, onClick = { perform {
            val dir = coordinator.withCargo(t) { _, _, _ -> coordinator.routing.directory(t) }
            peers = dir.devices.filter { it.meshIp != dir.selfIp && it.online && it.kind != "node" }
            if (peers.isEmpty()) "No online peers." else "Choose a receiver, then a local file (512 MiB max)."
        } }) { Text("Find receivers") }
        peers.forEach { peer ->
            SurfaceRow(title = "${peer.name} · ${peer.reachable}", enabled = !busy, onClick = {
                target = peer
                beam.launch(arrayOf("*/*"))
            })
        }
    }
}

@Composable
private fun CargoTransfers(owner: String, refresh: Int, perform: (suspend () -> String) -> Unit) {
    val context = LocalContext.current
    val wm = remember { WorkManager.getInstance(context) }
    val work by remember { wm.getWorkInfosByTagFlow("cargo") }.collectAsState(initial = null)
    val states = work ?: return
    val queue by produceState(emptyList<CargoJob>(), owner, refresh, states.map { it.id to it.state }) {
        value = withContext(Dispatchers.IO) { context.cargoJobs().filter { it.owner == owner } }
    }
    if (queue.isEmpty()) return
    GroupLabel("Transfers · downloads stay private until shared")
    LazyColumn(Modifier.heightIn(max = 300.dp)) {
        items(queue, key = { it.key }) { item ->
            val active = states.firstOrNull { item.key in it.tags && !it.state.isFinished }
            val status = when (active?.state) {
                WorkInfo.State.RUNNING -> {
                    val data = active.progress
                    "${data.getLong("at", 0)} / ${data.getLong("size", 0)} B · ${data.getInt("next", item.next)} processed"
                }
                null -> if (!item.done && states.any { item.key in it.tags && it.state == WorkInfo.State.CANCELLED }) "Cancelled" else item.status
                else -> "Pending · ${item.status}"
            }
            val stat = item.expected
            Text(stat?.name ?: "${item.ref.root}/${item.ref.path}")
            DescriptionText(status)
            if (item.tree || item.skipped > 0) DescriptionText("${item.next} processed · ${item.skipped} identical · ${item.conflicts} conflicts · ${item.unsupported} unsupported")
            Row {
                if (active != null) TextButton(onClick = { wm.cancelWorkById(active.id) }) { Text("Cancel") }
                else {
                    if (!item.done) TextButton(onClick = { perform {
                        withContext(Dispatchers.IO) { context.schedule(item) }; "Queued."
                    } }) { Text("Retry") }
                    if (item.done && stat != null) TextButton(onClick = { perform {
                        val uri = FileProvider.getUriForFile(context, BuildConfig.FILE_PROVIDER_AUTHORITY, context.received(item), stat.name)
                        val send = Intent(Intent.ACTION_SEND).setType("application/octet-stream")
                            .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        context.startActivity(Intent.createChooser(send, "Share verified copy")); ""
                    } }) { Text("Share file") }
                    var confirm by remember { mutableStateOf(false) }
                    TextButton(onClick = { confirm = true }) { Text("Remove") }
                    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Remove transfer?") },
                        text = { Text("Deletes the private copy or partial. Original files and hub data are unchanged.") },
                        confirmButton = { TextButton(onClick = {
                            confirm = false
                            perform {
                                withContext(Dispatchers.IO) {
                                    context.removeCargo(item)
                                }
                                "Removed."
                            }
                        }) { Text("Remove") } }, dismissButton = { TextButton(onClick = { confirm = false }) { Text("Keep") } })
                }
            }
        }
    }
}
