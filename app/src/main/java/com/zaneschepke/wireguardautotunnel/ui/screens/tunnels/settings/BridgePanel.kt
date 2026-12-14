package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.settings

import android.content.ClipData
import android.content.ClipboardManager
import android.text.format.Formatter
import android.widget.Toast
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import com.zaneschepke.wireguardautotunnel.R
import com.zaneschepke.wireguardautotunnel.data.DataStoreManager
import com.zaneschepke.wireguardautotunnel.ui.common.button.SurfaceRow
import com.zaneschepke.wireguardautotunnel.ui.common.label.GroupLabel
import com.zaneschepke.wireguardautotunnel.ui.common.text.DescriptionText
import com.zaneschepke.wireguardautotunnel.util.extensions.openWebUrl
import com.zaneschepke.wireguardautotunnel.util.network.MeshBridge
import com.zaneschepke.wireguardautotunnel.util.network.MeshBridge.Options
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Directory
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Service
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Wol
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import org.koin.compose.koinInject

@Composable
internal fun BridgePanel(hub: String, identity: String, freshDirectory: MutableState<Directory?>) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    if (lifecycle.currentStateAsState().value != Lifecycle.State.RESUMED) return
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val client = remember { MeshBridge(hub) }
    val store = koinInject<DataStoreManager>()
    val key = remember { stringPreferencesKey("bridge_" + MeshBridge.id("$hub:$identity")) }
    val raw by remember { store.getFromStoreFlow(key) }.collectAsState(initial = null)
    val prefs = remember(raw) {
        runCatching { Json.decodeFromString<Map<String, Options>>(raw ?: "{}") }.getOrDefault(emptyMap())
    }
    var refresh by remember { mutableIntStateOf(0) }
    var loading by remember { mutableStateOf(true) }
    var directory by freshDirectory
    var stats by remember { mutableStateOf<MeshBridge.Stats?>(null) }
    var action by remember { mutableStateOf<Job?>(null) }
    var waiting by remember { mutableStateOf<Service?>(null) }
    var editing by remember { mutableStateOf<Service?>(null) }
    fun notify(message: Int) = Toast.makeText(context, message, Toast.LENGTH_LONG).show()

    LifecycleResumeEffect(Unit) {
        onPauseOrDispose {
            action?.cancel()
            directory = null
        }
    }
    LaunchedEffect(refresh) {
        loading = true
        stats = null
        directory = null
        val snapshot = try {
            client.directory()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            loading = false
            return@LaunchedEffect
        }
        directory = snapshot
        val summary = client.dashboard(snapshot)
        if (snapshot == directory) stats = summary
        loading = false
    }

    fun useService(service: Service, host: Wol? = null, copy: Boolean = false) {
        if (action != null) return
        waiting = service.takeIf { host != null }
        action = scope.launch {
            try {
                val ready = client.ready(service, host) { fresh ->
                    if (fresh.services != directory?.services || !fresh.selfAdmin && stats?.host != null) stats = null
                    directory = fresh
                }
                if (lifecycle.currentState != Lifecycle.State.RESUMED) return@launch
                if (!ready) notify(if (host == null) R.string.bridge_denied else R.string.bridge_timeout)
                else if (copy) context.getSystemService(ClipboardManager::class.java)
                    .setPrimaryClip(ClipData.newPlainText(context.getString(R.string.bridge_copy), service.hostname))
                else context.openWebUrl(service.url).onFailure { notify(R.string.no_browser_detected) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                directory = null
                notify(if (host == null) R.string.bridge_denied else R.string.bridge_timeout)
                refresh++
            } finally {
                action = null
                waiting = null
            }
        }
    }

    Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
        GroupLabel(stringResource(R.string.bridge_title), Modifier.weight(1f))
        TextButton(enabled = !loading && action == null, onClick = { refresh++ }) {
            Text(stringResource(if (loading) R.string.bridge_refreshing else R.string.shields_refresh))
        }
    }
    val inset = Modifier.padding(horizontal = 16.dp)
    val dir = directory
    if (dir == null) {
        if (!loading) DescriptionText(stringResource(R.string.shields_unavailable), inset)
        return
    }
    stats?.host?.takeIf { dir.selfAdmin }?.let { host ->
        fun bytes(value: Long?) = value?.let { Formatter.formatShortFileSize(context, it) } ?: "—"
        DescriptionText(stringResource(R.string.bridge_host, host.cpu?.let { "$it%" } ?: "—",
            "${bytes(host.memUsed)} / ${bytes(host.memTotal)}", "${bytes(host.diskUsed)} / ${bytes(host.diskTotal)}",
            host.uptime?.seconds?.toString() ?: "—"), inset)
    }
    if (!loading) DescriptionText(stringResource(if (stats == null) R.string.bridge_offline else R.string.bridge_tcp), inset)
    if (dir.services.isEmpty()) DescriptionText(stringResource(R.string.bridge_empty), inset)
    val rows = remember(dir.services, prefs) {
        dir.services.associateWith { prefs[MeshBridge.id(it.name)] ?: Options() }.entries
            .sortedWith(compareByDescending<Map.Entry<Service, Options>> { it.value.favorite }
                .thenBy { it.value.category }.thenBy { it.key.name })
    }
    Column {
        rows.forEachIndexed { index, (service, options) ->
            val previous = rows.getOrNull(index - 1)?.value
            if (previous?.favorite != options.favorite || !options.favorite && previous.category != options.category) {
                GroupLabel(when {
                    options.favorite -> stringResource(R.string.bridge_favorites)
                    options.category.isNotEmpty() -> options.category
                    else -> stringResource(R.string.mesh_services)
                }, inset)
            }
            val health = stats?.services?.get(service.name)
            val host = remember(options, dir) { options.host(dir) }
            SurfaceRow(title = service.name, selected = options.favorite, enabled = action == null,
                onClick = { useService(service) },
                description = {
                    DescriptionText(listOfNotNull(service.hostname, service.kind.ifBlank { null },
                        options.category.takeIf { options.favorite && it.isNotBlank() },
                        health?.state ?: "—", health?.latency?.let { "$it ms" }).joinToString(" · "))
                },
                trailing = { modifier ->
                    Row {
                        IconButton({ useService(service, copy = true) }, modifier, enabled = action == null) {
                            Icon(Icons.Outlined.ContentCopy, stringResource(R.string.bridge_copy))
                        }
                        IconButton({ editing = service }, enabled = action == null) {
                            Icon(Icons.Outlined.Edit, stringResource(R.string.settings))
                        }
                    }
                },
                expandedContent = {
                    if (waiting == service) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            DescriptionText(stringResource(R.string.bridge_wait, service.name), Modifier.weight(1f))
                            TextButton({ action?.cancel() }) { Text(stringResource(R.string.cancel)) }
                        }
                    } else if (host != null && health?.state in listOf("up", "down")) {
                        TextButton({ useService(service, host) }, enabled = action == null) {
                            Text(stringResource(R.string.bridge_wake, host.name))
                        }
                    }
                })
            if (editing == service) BridgeEditor(service, dir, options, { editing = null }) { updated ->
                val id = MeshBridge.id(service.name)
                val next = if (updated == Options()) prefs - id else prefs + (id to updated)
                scope.launch { store.saveToDataStore(key, Json.encodeToString(next)) }
                editing = null
            }
        }
    }
}

@Composable
private fun BridgeEditor(service: Service, dir: Directory, initial: Options, dismiss: () -> Unit, save: (Options) -> Unit) {
    var options by remember(service) { mutableStateOf(initial) }
    AlertDialog(onDismissRequest = dismiss, title = { Text(service.name) }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(options.favorite, { options = options.copy(favorite = it) })
                Text(stringResource(R.string.bridge_favorite))
            }
            OutlinedTextField(options.category, { value ->
                if (value.length <= 40 && value.all { it.isLetterOrDigit() || it in " -_&" }) options = options.copy(category = value)
            }, singleLine = true, label = { Text(stringResource(R.string.bridge_category)) })
            if (dir.selfLan && dir.wol.isNotEmpty()) {
                GroupLabel(stringResource(R.string.mesh_wol))
                val selected = options.host(dir)
                SurfaceRow(title = stringResource(R.string.none), selected = selected == null,
                    onClick = { options = options.copy(wakeId = null) })
                dir.wol.forEach { host ->
                    SurfaceRow(title = host.name, selected = host == selected,
                        onClick = { options = options.copy(wakeId = MeshBridge.id(host.name)) })
                }
            }
        }
    }, confirmButton = {
        TextButton({ save(options.copy(category = options.category.trim())) }) { Text(stringResource(R.string.save)) }
    }, dismissButton = { TextButton(dismiss) { Text(stringResource(R.string.cancel)) } })
}
