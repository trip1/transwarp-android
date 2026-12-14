package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.settings

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities.TRANSPORT_VPN
import android.os.SystemClock
import android.util.Patterns
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.currentStateAsState
import chat.warpsignal.nebmobile.Nebmobile
import com.zaneschepke.wireguardautotunnel.core.orchestration.DirectPaths
import com.zaneschepke.wireguardautotunnel.core.orchestration.EndpointLadder
import com.zaneschepke.wireguardautotunnel.core.orchestration.SmartRoutes
import com.zaneschepke.wireguardautotunnel.service.NebulaVpnService
import com.zaneschepke.wireguardautotunnel.ui.common.button.SurfaceRow
import com.zaneschepke.wireguardautotunnel.ui.common.label.GroupLabel
import com.zaneschepke.wireguardautotunnel.ui.common.text.DescriptionText
import com.zaneschepke.wireguardautotunnel.ui.state.TunnelUiState
import com.zaneschepke.wireguardautotunnel.util.network.*
import com.zaneschepke.wireguardautotunnel.util.network.Astrometrics.Counters
import java.net.InetAddress
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first

// Pin every socket to the matching VPN. Never fall back to the default network after a disconnect.
private suspend fun Network.get(hub: String, path: String) = withContext(Dispatchers.IO) {
    suspendCancellableCoroutine { continuation ->
        val socket = socketFactory.createSocket()
        continuation.invokeOnCancellation { socket.close() }
        continuation.resumeWith(runCatching {
            MeshDirectory.request(hub, "GET", path, socket = socket,
                timeout = if (path.endsWith("check=1")) 5000 else 1800, limit = 512 * 1024)
        })
    }
}

private data class DevicePoint(val path: String, val counters: Counters?, val rates: Pair<Long, Long>?)
private data class Sample(val burst: Astrometrics.Burst, val devices: Map<String, DevicePoint>)

private fun devices(state: TunnelUiState, previous: Sample?, labels: MutableMap<String, String>, homeLan: List<String>): Map<String, DevicePoint> {
    val tunnel = state.tunnel ?: return emptyMap()
    val dir = DirectPaths.directories.value[tunnel.id]
    val direct = DirectPaths.direct.value[tunnel.id].orEmpty()
    val route = EndpointLadder.routes.value[tunnel.id]
    val now = System.currentTimeMillis()
    val points = mutableMapOf<String, DevicePoint>()
    val peers = state.activeConfig?.peers.orEmpty()
    val headers = if (tunnel.isNebula) emptyList() else tunnel.getConfig().headerComments
    // ponytail: cap this inline panel at 64 devices; use a paged list for larger meshes.
    for (peer in peers.take(64)) {
        val addresses = Beam.interfaceAddresses(peer.allowedIPs)
        val dev = dir?.devices?.firstOrNull { d ->
            if (tunnel.isNebula) d.name == peer.publicKey || d.addresses.any { it in addresses }
            else d.publicKey.isNotEmpty() && d.publicKey == peer.publicKey
        }
        val id = MeshBridge.id(peer.publicKey)
        labels[id] = dev?.name ?: if (tunnel.isNebula) peer.publicKey else MeshEnroll.peerName(
            headers, peer.publicKey) ?: "Peer ${points.size + 1}"
        val fresh = now - state.lastStatsAtMs in 0L..20_000L
        val path = Astrometrics.path(fresh && (tunnel.isNebula || (peer.lastHandshakeSeconds ?: 0) > 0),
            peer.endpoint, tunnel.isNebula, route, homeLan)
        val counters = peer.rxBytes?.let { rx -> peer.txBytes?.let { Counters(state.lastStatsAtMs, rx, it) } }
            ?.takeIf { now - it.time in 0L..20_000L }
        points[id] = DevicePoint(path, counters, counters?.rates(previous?.devices?.get(id)?.counters, now))
    }
    // A routed device has no independent WG counters. Never attribute the hub's traffic to it.
    if (!tunnel.isNebula) for (d in dir?.devices.orEmpty()) {
        if (points.size >= 64) break
        if (!d.online || d.meshIp == dir?.selfIp || d.publicKey.isBlank()) continue
        val id = MeshBridge.id(d.publicKey)
        labels[id] = d.name
        points.putIfAbsent(id, DevicePoint(if (d.publicKey in direct) "direct configured" else "unknown", null, null))
    }
    return points
}

@Composable
internal fun AstrometricsPanel(state: TunnelUiState, routing: SmartRoutes, hub: String, address: String?,
    mtu: Int?, routes: List<String>) {
    val events = remember { mutableStateListOf<String>() }
    key(state.isRunning) { Checks(state, hub, address, mtu, routes, routing) }
    if (LocalLifecycleOwner.current.lifecycle.currentStateAsState().value != Lifecycle.State.RESUMED) return
    val recovery = remember { Astrometrics.Recovery() }
    val network by routing.network.collectAsState(routing.current)
    LaunchedEffect(state.isRunning, network, state.lastStatsAtMs) {
        val rx = if (recovery.awaitingRx && System.currentTimeMillis() - state.lastStatsAtMs in 0L..20_000L)
            state.activeConfig?.peers.orEmpty().associate { it.publicKey to (it.rxBytes ?: -1L) }
        else emptyMap()
        recovery.observe(SystemClock.elapsedRealtime(), state.isRunning, network, rx)?.let {
            events.add(it)
            if (events.size > 12) events.removeAt(0)
        }
    }
    if (events.isNotEmpty()) DescriptionText("Observed recovery (includes idle time)\n" + events.joinToString("\n"),
        Modifier.padding(horizontal = 16.dp))
}

@Composable
private fun Checks(state: TunnelUiState, hub: String, address: String?, mtu: Int?, routes: List<String>, routing: SmartRoutes) {
    val tunnel = state.tunnel ?: return
    val latest by rememberUpdatedState(state)
    val cm = LocalContext.current.getSystemService(ConnectivityManager::class.java)
    val history = remember { mutableStateListOf<Sample>() }
    var labels by remember { mutableStateOf(emptyMap<String, String>()) }
    var message by remember { mutableStateOf("") }
    if (LocalLifecycleOwner.current.lifecycle.currentStateAsState().value != Lifecycle.State.RESUMED) return
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    Column(Modifier.padding(horizontal = 16.dp)) {
        GroupLabel("Astrometrics")
        SurfaceRow(title = if (busy) "Checking gateway…" else "Run Diagnostics", enabled = state.isRunning && !busy,
            description = { DescriptionText(if (state.isRunning) "Five gateway probes · session trends · read only"
                else "Connect this tunnel to run checks.") }, onClick = {
                if (busy || !state.isRunning) return@SurfaceRow
                busy = true
                message = ""
                scope.launch {
                    try {
                        require(Patterns.IP_ADDRESS.matcher(hub).matches())
                        val target = InetAddress.getByName(hub)
                        val vpn = requireNotNull(cm?.activeNetwork)
                        require(cm.getNetworkCapabilities(vpn)?.hasTransport(TRANSPORT_VPN) == true)
                        val links = requireNotNull(cm.getLinkProperties(vpn))
                        val local = Beam.interfaceAddresses(address)
                        require(links.linkAddresses.any { it.address.hostAddress in local } && links.routes.any { it.matches(target) })
                        @Suppress("DEPRECATION")
                        val overlap = cm.allNetworks.any { net ->
                            cm.getNetworkCapabilities(net)?.hasTransport(TRANSPORT_VPN) == false &&
                                cm.getLinkProperties(net)?.routes.orEmpty().any { route ->
                                    !route.isDefaultRoute && !route.destination.address.isLinkLocalAddress && (route.matches(target) || links.linkAddresses.any { route.matches(it.address) } ||
                                        links.routes.any { !it.isDefaultRoute && it.matches(route.destination.address) })
                                }
                        }
                        val ping: (suspend () -> Double?)? = if (!tunnel.isNebula) null else ({
                            withContext(Nebula.dispatcher) {
                                check(NebulaVpnService.active.value?.first == tunnel.id)
                                Nebmobile.ping(hub, Nebula.PING_TIMEOUT_MS).toDouble()
                            }
                        })
                        val report = withTimeout(25_000) { Astrometrics.run(ping) { vpn.get(hub, it) } }
                        check(cm.activeNetwork == vpn)
                        val names = mutableMapOf<String, String>()
                        val points = devices(latest, history.lastOrNull(), names, routing.homeLan(tunnel.id))
                        labels = names
                        history.add(Sample(report.burst, points))
                        if (history.size > 12) history.removeAt(0)
                        message = report.summary(overlap, Nebula.DEFAULT_ROUTE in routes)
                    } catch (_: TimeoutCancellationException) {
                        message = "Gateway checks timed out. Check the tunnel and retry."
                    } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { message = "Cannot verify this VPN and gateway route. Reconnect or check split tunneling." }
                    finally { busy = false }
                }
            })
        if (state.isRunning) {
            var bulk by remember { mutableStateOf(false) }
            SurfaceRow(title = "Include 10 MB adaptive download · ${if (bulk) "On" else "Off"}",
                enabled = !busy, selected = bulk, onClick = { bulk = !bulk })
            SurfaceRow(title = "Run adaptive check", enabled = !busy,
                description = { DescriptionText("Away only · five HTTP probes on either protocol · memory only") },
                onClick = {
                    if (busy) return@SurfaceRow
                    busy = true
                    message = "Checking Away…"
                    scope.launch {
                        try {
                            val session = requireNotNull(routing.adaptive)
                            session.invalidate(tunnel.id)
                            val run = requireNotNull(routing.active.value)
                            val grant = requireNotNull(routing.choice(tunnel.id).first())
                            require(run.first == tunnel.id && grant.mode == Mode.AWAY && !grant.failover &&
                                run.second == routing.plan(tunnel, grant) && routing.trusted == null &&
                                routing.cargoSession == (tunnel.id to Selection.identityOf(tunnel)))
                            val vpn = routing.vpnFor(tunnel, hub)
                            val at = SystemClock.elapsedRealtime()
                            // Never compare Nebula's native ICMP burst with WireGuard HTTP.
                            val report = withTimeout(25_000) { Astrometrics.run(null) { vpn.get(hub, it) } }
                            val dir = requireNotNull(report.directory)
                            require(dir.ordinary() && report.status == 200 && report.lan == true && report.exit == false)
                            val reading = Reading.http(report.burst)
                            val down = if (bulk && reading?.failures == 0.0) withContext(Dispatchers.IO) {
                                runCatching { MeshDirectory.speed(hub, false, socket = vpn.socketFactory.createSocket()) }.getOrNull()
                            } else null
                            check(routing.vpnFor(tunnel, hub) == vpn && routing.active.value === run &&
                                session === routing.adaptive && latest.tunnel == tunnel && latest.isRunning)
                            check(session.record(tunnel, grant, dir, reading?.copy(download = down), at))
                            message = report.summary(false, false) + when {
                                reading == null -> "\nInsufficient replies. Adaptive keeps your choice."
                                down != null -> "\nAdaptive · %.1f Mbps".format(down)
                                bulk -> "\nNo reliable download; bulk keeps your choice."
                                else -> "\nAdaptive check saved in memory."
                            }
                        } catch (_: TimeoutCancellationException) { message = "Adaptive check timed out." }
                        catch (e: CancellationException) { throw e }
                        catch (_: Exception) { message = "Check failed. Verify ordinary Away, grants and network, then retry." }
                        finally { busy = false }
                    }
                })
        }
        if ((MeshEnroll.expiresInDays(tunnel.quickConfig) ?: 1) < 0) DescriptionText("Credentials expired. Ask the admin for a new enrollment code.")
        if (message.isNotEmpty()) DescriptionText("Configured MTU: ${mtu ?: "automatic"}\n$message")
        if (history.isNotEmpty()) {
            DescriptionText("Oldest → newest · last ${history.size} runs · — unavailable")
            Trend("Gateway RTT (ms)", history.map { it.burst.mean })
            Trend("Jitter (ms)", history.map { it.burst.jitter })
            Trend("RTT range (ms)", history.map { it.burst.spread })
            Trend(if (tunnel.isNebula) "ICMP probe loss (%)" else "HTTP probe failures (%)",
                history.map { it.burst.failurePercent })
            if (labels.isEmpty()) DescriptionText("No peer samples. Enable live statistics and retry.")
            for ((id, name) in labels) {
                val rows = history.map { it.devices[id] }
                DescriptionText("$name · " + rows.joinToString(" → ") { it?.path ?: "—" })
                Trend("Received (B/s)", rows.map { it?.rates?.first })
                Trend("Sent (B/s)", rows.map { it?.rates?.second })
            }
        }
    }
}

@Composable
private fun Trend(label: String, values: List<Number?>) {
    val high = values.maxOfOrNull { it?.toDouble() ?: 0.0 }?.coerceAtLeast(1.0) ?: 1.0
    val chart = values.joinToString("") { v -> v?.let { "▁▂▃▄▅▆▇█"[(7 * it.toDouble() / high).toInt()].toString() } ?: "—" }
    val text = values.map { if (it is Double) "%.1f".format(it) else it?.toString() ?: "unavailable" }
    DescriptionText("$label  $chart  ${text.last()}", Modifier.clearAndSetSemantics { contentDescription = "$label: ${text.joinToString()}" })
}

private fun Astrometrics.Report.summary(overlap: Boolean, full: Boolean) = buildList {
    fun grant(value: Boolean?) = when (value) { true -> "granted"; false -> "not granted"; null -> "unknown" }
    add(when (status) {
        200 -> "Gateway responded"
        403 -> "Access inactive (403). Ask the admin to check enrollment."
        404 -> "Older hub (404). Update the hub for diagnostics."
        429 -> "Rate limited (429). Wait a minute before retrying."
        null -> "Gateway HTTP unreachable. Check the tunnel and hub service."
        else -> "Gateway HTTP $status. Check hub health."
    })
    val method = if (burst.icmp) "ICMP · ${burst.loss}% probe loss" else "HTTP · packet loss unavailable"
    val count = if (burst.attempts.isEmpty()) "unsupported" else "${burst.replies.size}/${burst.attempts.size} replies"
    add("$method · $count · quality ${burst.score?.let { "$it/100" } ?: "N/A"} (heuristic)")
    if (burst.icmp && burst.replies.isEmpty()) add("No echo replies. Check the gateway and ICMP rules.")
    add("Hub DNS: ${dns ?: "unknown"}${dnsMs?.let { " ($it ms)" }.orEmpty()}" + if (dns == "down") " · check the hub resolver" else "")
    add("Hub WAN: ${wan ?: "unknown"} (not a device exit test)" + if (wan == "down") " · check hub uplink" else "")
    add("LAN ${grant(lan)} · exit ${grant(exit)} · default route ${if (full) "configured" else "off"}")
    if (full && exit == false) add("Ask the admin for exit access before using Full Warp.")
    if (overlap) add("Possible LAN/VPN address overlap. Compare subnets or try another network.")
    add(when (padded) {
        true -> "Small + 1152-byte padded responses received. Not proof of path MTU."
        false -> "Small response only. Retry and check MTU or filtering; not proof of path MTU."
        null -> "Padded response check unavailable."
    })
    add("Bridge: " + (services?.let { states -> if (states.isEmpty()) "no visible services" else
        "${states.count { it == "up" }} up · ${states.count { it == "down" }} down · ${states.count { it == "unknown" }} unknown" } ?: "unknown"))
}.joinToString("\n")
