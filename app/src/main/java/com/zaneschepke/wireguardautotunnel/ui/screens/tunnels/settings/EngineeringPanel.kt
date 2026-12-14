package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import androidx.lifecycle.withResumed
import com.zaneschepke.wireguardautotunnel.ui.common.button.SurfaceRow
import com.zaneschepke.wireguardautotunnel.ui.common.label.GroupLabel
import com.zaneschepke.wireguardautotunnel.ui.common.text.DescriptionText
import com.zaneschepke.wireguardautotunnel.util.extensions.openWebUrl
import com.zaneschepke.wireguardautotunnel.util.network.Engineering
import com.zaneschepke.wireguardautotunnel.util.network.Engineering.Request
import com.zaneschepke.wireguardautotunnel.util.network.MeshBridge
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Directory
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.HttpError
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Service
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Wol
import java.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
internal fun EngineeringPanel(hub: String, dir: Directory) {
    var expanded by remember { mutableStateOf(false) }
    SurfaceRow(title = "Engineering", description = { DescriptionText("Systems · Wake requests · Viewscreen") },
        onClick = { expanded = !expanded })
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var authenticating by remember { mutableStateOf(false) }
    if (!expanded || lifecycle.currentStateAsState().value != Lifecycle.State.RESUMED && !authenticating) return

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val client = remember { Engineering(MeshBridge(hub)) }
    var status by remember { mutableStateOf<Engineering.Status?>(null) }
    var message by remember { mutableStateOf("") }
    var action by remember { mutableStateOf<Job?>(null) }
    var confirm by remember { mutableStateOf<Pair<Request, Boolean>?>(null) }
    var relay by remember { mutableStateOf<Service?>(null) }
    var target by remember { mutableStateOf<Service?>(null) }
    var host by remember { mutableStateOf<Wol?>(null) }

    fun runAction(progress: String, task: suspend () -> String) {
        if (action != null) return
        message = progress
        action = scope.launch(start = CoroutineStart.LAZY) {
            try {
                message = task()
            } catch (e: CancellationException) {
                message = "Cancelled. Refresh to check the outcome."
                throw e
            } catch (e: Exception) {
                status = null
                message = when ((e as? HttpError)?.code) {
                    400 -> "Invalid request."
                    403 -> "Access denied. Refresh the mesh directory."
                    404 -> "Engineering or the selected item is unavailable on this hub."
                    409 -> "Request expired or already handled. Refresh to check."
                    429 -> "Rate limited. Try again later."
                    else -> "Unable to verify the result. Refresh before retrying."
                }
            } finally {
                action = null
            }
        }
        action?.start()
    }
    fun refresh() = runAction("Refreshing…") {
        status = null
        status = client.load(dir)
        ""
    }
    LaunchedEffect(Unit) { refresh() }
    LaunchedEffect(status) {
        val snapshot = status ?: return@LaunchedEffect
        val expiry = snapshot.requests.filter { it.pending() }.minOfOrNull { Instant.parse(it.expires).toEpochMilli() }
        delay(minOf(60_000L, (expiry ?: Long.MAX_VALUE) - System.currentTimeMillis()))
        status = null
        confirm = null
        if (action == null) message = "Snapshot expired. Refresh for current status."
    }
    fun update(result: Request): String {
        status = status?.let { it.copy(requests = listOf(result) + it.requests.filterNot { row -> row.id == result.id }) }
        return "${result.host} · ${result.state}"
    }
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (message.isNotEmpty()) DescriptionText(message)
        if (action == null) TextButton({ refresh() }) { Text("Refresh Engineering") }
        else {
            TextButton({ action?.cancel() }) { Text("Cancel") }
            return@Column
        }
        val snapshot = status
        if (snapshot != null) {
            if (dir.selfAdmin) {
                GroupLabel("Systems")
                if (snapshot.systems.isEmpty()) DescriptionText("No system status available.")
                snapshot.systems.forEach { DescriptionText("${it.kind} · ${it.name} · ${it.state}  ${it.detail}") }
            }
            GroupLabel("Wake requests")
            if (snapshot.requests.isEmpty()) DescriptionText("No wake requests.")
            snapshot.requests.forEach { row ->
                val state = if (row.state == "pending" && !row.pending()) "expired" else row.state
                DescriptionText("${row.actor} → ${row.host} · $state · ${row.expires}")
                if (dir.selfAdmin && row.actor != dir.selfName && row.pending()) Row {
                    TextButton({ confirm = row to true }) { Text("Approve") }
                    TextButton({ confirm = row to false }) { Text("Deny") }
                }
            }
        }
        if (dir.selfLan && dir.wol.isNotEmpty()) {
            GroupLabel("Wake host")
            dir.wol.forEach { item ->
                SurfaceRow(title = item.name, selected = item == host, onClick = { host = item })
            }
        }
        val machine = host
        if (machine != null && snapshot != null) {
            SurfaceRow(title = "Request owner approval · ${machine.name}",
                onClick = { runAction("Requesting wake…") { update(client.request(dir, machine)) } })
        }
        GroupLabel("Viewscreen")
        val relays = dir.services.filter { client.controlUrl(it) != null }
        if (relays.isEmpty()) DescriptionText("No registered HTTPS Viewscreen origin.")
        relays.forEach { item ->
            SurfaceRow(title = "${item.name} · ${item.hostname}", selected = relay == item,
                onClick = { relay = item; target = null })
        }
        val screen = relay ?: return@Column
        DescriptionText("Select the desktop service to check. A separate relay cannot confirm desktop readiness. Viewscreen handles sign-in.")
        dir.services.forEach { item ->
            SurfaceRow(title = "${item.name} · ${item.hostname}", selected = target == item,
                onClick = { target = item })
        }
        val desktop = target ?: return@Column
        fun open(wake: Wol? = null, sent: Request? = null) = runAction("Checking ${desktop.name}…") {
            val url = client.handoff(dir, screen, desktop, wake, sent)
            when {
                url == null -> "Not ready or permissions changed. Refresh the mesh directory."
                lifecycle.currentState != Lifecycle.State.RESUMED -> "Cancelled."
                context.openWebUrl(url).isFailure -> "No browser available."
                else -> "Viewscreen handed to browser."
            }
        }
        SurfaceRow(title = "Open if ready", onClick = { open() })
        if (machine != null) {
            SurfaceRow(title = "Wake ${machine.name} directly and open when ready", onClick = { open(machine) })
            snapshot?.requests?.firstOrNull { it.actor == dir.selfName && it.host == machine.name && it.state == "sent" }?.let { sent ->
                SurfaceRow(title = "Wake sent · Wait and open without waking again",
                    onClick = { open(machine, sent) })
            }
        }
    }
    confirm?.let { (row, approve) ->
        val verb = if (approve) "Approve" else "Deny"
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("$verb wake for ${row.host}?") },
            text = { Text("Requested by ${row.actor}." + if (approve) " Sends one Wake-on-LAN packet." else "") },
            dismissButton = { TextButton({ confirm = null }) { Text("Cancel") } },
            confirmButton = { TextButton({
                confirm = null
                runAction("Confirming…") {
                    authenticating = true
                    try {
                        val activity = context.activity() ?: return@runAction "Screen lock unavailable."
                        if (!authenticate(activity)) return@runAction "Authentication cancelled."
                        lifecycle.withResumed { }
                    } finally { authenticating = false }
                    update(client.decide(dir, row, approve))
                }
            }) { Text(verb) } })
    }
}
