package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.settings

import com.zaneschepke.wireguardautotunnel.core.orchestration.TunnelCoordinator
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.util.network.Mode
import com.zaneschepke.wireguardautotunnel.util.network.Workload
import com.zaneschepke.wireguardautotunnel.domain.repository.TunnelRepository
import com.zaneschepke.wireguardautotunnel.util.network.SmartPlan
import com.zaneschepke.wireguardautotunnel.util.network.Selection
import com.zaneschepke.wireguardautotunnel.util.network.siteWarnings
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.Map
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Route
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import chat.warpsignal.nebmobile.Nebmobile
import com.zaneschepke.wireguardautotunnel.MainActivity
import com.zaneschepke.wireguardautotunnel.R
import com.zaneschepke.wireguardautotunnel.domain.repository.DnsSettingsRepository
import com.zaneschepke.wireguardautotunnel.ui.screens.settings.components.BackupEncryptionDialog
import com.zaneschepke.wireguardautotunnel.util.network.MeshEnroll
import com.zaneschepke.wireguardautotunnel.core.orchestration.DirectPaths
import com.zaneschepke.wireguardautotunnel.ui.LocalNavController
import com.zaneschepke.wireguardautotunnel.ui.navigation.Route
import com.zaneschepke.wireguardautotunnel.ui.common.button.SurfaceRow
import com.zaneschepke.wireguardautotunnel.ui.common.label.GroupLabel
import com.zaneschepke.wireguardautotunnel.ui.common.text.DescriptionText
import com.zaneschepke.wireguardautotunnel.util.network.Astrometrics
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.PathKind
import com.zaneschepke.wireguardautotunnel.util.network.Nebula
import com.zaneschepke.wireguardautotunnel.util.network.NetworkUtils
import com.zaneschepke.wireguardautotunnel.viewmodel.TunnelViewModel
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.koin.compose.koinInject
import org.orbitmvi.orbit.compose.collectAsState

/** Mesh (gofire Phase 37): services launcher, Wake-on-LAN, per-device path + ping, hub speed test. */
@Composable
fun MeshScreen(viewModel: TunnelViewModel) {
    val uiState by viewModel.collectAsState()
    val tunnel = uiState.tunnel ?: return
    val hub = remember(tunnel) { DirectPaths.hubOf(tunnel) } ?: return
    val dir = DirectPaths.directories.collectAsState().value[tunnel.id]
    val fresh = remember(tunnel.id, hub, dir?.services, dir?.wol, dir?.selfLan, dir?.selfAdmin,
        dir?.grants, dir?.selfName) { mutableStateOf<MeshDirectory.Directory?>(null) }
    val direct = DirectPaths.direct.collectAsState().value[tunnel.id].orEmpty()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val networkUtils: NetworkUtils = koinInject()
    val profile = remember(tunnel.nebulaProfile) { tunnel.nebulaProfile.takeIf { it.isNotEmpty() }?.let(Nebula::parse) }
    val config = remember(tunnel) { if (profile == null) tunnel.getRunConfig() else null }
    val coordinator = koinInject<TunnelCoordinator>()
    val active = coordinator.routing.active.collectAsState().value?.takeIf { it.first == tunnel.id }?.second
    val routes = active?.routes ?: remember(tunnel) {
        if (profile == null) config?.peers.orEmpty().flatMap { it.allowedIPs.orEmpty().split(',').map(String::trim) }
        else buildList {
            profile.network6?.let { add(it) }
            if (profile.isClient) {
                val run = profile.forRun(tunnel.isExitNode)
                addAll(run.routes.map { it.cidr })
                if (run.hasExit) add("::/0") // NebulaVpnService also captures v6 on exit
            }
        }
    }
    val expires = remember(tunnel.quickConfig) { MeshEnroll.header(tunnel.quickConfig, "Expires") }
    val activity = context.activity() as? MainActivity
    var backup by remember { mutableStateOf(false) }
    if (backup) BackupEncryptionDialog(isRestore = false, encryptedOnly = true, onDismiss = { backup = false },
        onConfirm = { _, password ->
            backup = false
            if (!password.isNullOrBlank()) activity?.beginBackup(password)
        })
    val toast = { msg: String -> Toast.makeText(context, msg, Toast.LENGTH_LONG).show() }

    Column(
        horizontalAlignment = Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.Top),
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
    ) {
        SmartRoutingPanel(tunnel, coordinator, active, dir.takeIf { uiState.isRunning })
        key(tunnel) { AdaptivePanel(tunnel, coordinator, uiState.isRunning) }
        key(tunnel, uiState.isRunning) { CargoPanel(tunnel, coordinator, uiState.isRunning) }
        key(tunnel) {
            AstrometricsPanel(uiState, coordinator.routing, hub, profile?.addresses ?: config?.`interface`?.address,
                if (profile != null) Nebula.MTU else config?.`interface`?.mtu, routes)
        }
        if (dir == null) DescriptionText(stringResource(R.string.mesh_waiting), Modifier.padding(horizontal = 16.dp))
        val navController = LocalNavController.current
        Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            GroupLabel(stringResource(R.string.shields))
            if (dir != null) {
                DescriptionText(listOfNotNull(dir.profile.ifEmpty { "legacy" }, dir.selfIp,
                    "LAN".takeIf { dir.selfLan }, "exit".takeIf { dir.selfExit }, "peers".takeIf { profile == null && dir.selfPeers },
                    "admin".takeIf { dir.selfAdmin }, dir.adminUntil?.let { stringResource(R.string.shields_until, it) },
                    fresh.value?.grants?.joinToString(", ")?.ifEmpty { null }).joinToString(" · "))
                if (dir.selfAdmin && dir.profile.isEmpty()) DescriptionText(stringResource(R.string.shields_permanent))
                if (profile != null) DescriptionText(stringResource(R.string.shields_rules))
            }
            expires?.let { DescriptionText(stringResource(R.string.shields_expires, it)) }
            if (active != null) DescriptionText("VPN DNS · ${active.dns}")
            else if (profile == null) {
                val repository = koinInject<DnsSettingsRepository>()
                val settings by remember(repository) { repository.flow }.collectAsState(initial = null)
                val dns = if (settings?.isGlobalTunnelConfigDnsEnabled == true) stringResource(R.string.shields_global)
                    else config?.`interface`?.dns.orEmpty()
                DescriptionText("DNS · $dns · ${settings?.tunnelDnsMode?.asString(context).orEmpty()}")
            } else DescriptionText("DNS · " + if (profile.isClient) profile.dns else "—")
            val v6 = routes.filter { ':' in it }
            DescriptionText(stringResource(R.string.shields_routes,
                stringResource(if (Nebula.DEFAULT_ROUTE in routes) R.string.shields_default else R.string.shields_split),
                when {
                    "::/0" in v6 || "0:0:0:0:0:0:0:0/0" in v6 -> stringResource(R.string.shields_v6_default)
                    v6.isEmpty() -> stringResource(R.string.shields_v6_none)
                    else -> v6.joinToString()
                }))
            DescriptionText(stringResource(R.string.shields_config_only))
        }
        SurfaceRow(title = stringResource(R.string.shields_recovery),
            description = { DescriptionText(stringResource(R.string.shields_recovery_help)) },
            onClick = {
                scope.launch {
                    if (activity != null && authenticate(activity, R.string.shields_recovery)) backup = true
                    else toast(context.getString(R.string.admin_cancelled))
                }
            })
        // Phase 38: only for clients the hub marks admin (directory self.admin)
        if (dir?.selfAdmin == true) {
            SurfaceRow(
                leading = { Icon(Icons.Outlined.AdminPanelSettings, contentDescription = null) },
                title = stringResource(R.string.admin_title),
                description = { DescriptionText(stringResource(R.string.admin_desc)) },
                onClick = { navController.push(Route.MeshAdmin(tunnel.id)) },
            )
        }
        SurfaceRow(
            leading = { Icon(Icons.Outlined.Map, contentDescription = null) },
            title = stringResource(R.string.map_title),
            description = { DescriptionText(stringResource(R.string.map_desc)) },
            onClick = { navController.push(Route.MeshMap(tunnel.id)) },
        )
        if (dir != null) {
            // Overlay addresses can repeat across hubs; bind preferences to the hub key/CA too.
            val identity = profile?.caPem ?: config?.peers?.firstOrNull()?.publicKey ?: tunnel.id.toString()
            key(identity, fresh) {
                if (uiState.isRunning) EngineeringPanel(hub, dir)
                BridgePanel(hub, identity, fresh)
            }
        }
        fresh.value?.takeIf { it.selfLan }?.wol?.takeIf { it.isNotEmpty() }?.let { machines ->
            Column {
                GroupLabel(stringResource(R.string.mesh_wol), modifier = Modifier.padding(horizontal = 16.dp))
                machines.forEach { w ->
                    SurfaceRow(
                        leading = { Icon(Icons.Outlined.PowerSettingsNew, contentDescription = null) },
                        title = stringResource(R.string.mesh_wake, w.name),
                        onClick = {
                            scope.launch {
                                val r = withContext(Dispatchers.IO) { runCatching {
                                    val latest = MeshDirectory.fetch(hub)
                                    check(latest.selfLan && w in latest.wol) { context.getString(R.string.shields_unavailable) }
                                    MeshDirectory.wake(hub, w)
                                } }
                                toast(r.fold({ context.getString(R.string.mesh_wake_sent, w.name) },
                                    { context.getString(R.string.mesh_failed, it.message.orEmpty()) }))
                            }
                        },
                    )
                }
            }
        }
        Column {
            GroupLabel(stringResource(R.string.mesh_speed_test), modifier = Modifier.padding(horizontal = 16.dp))
            var result by remember { mutableStateOf<String?>(null) }
            var warpMbps by remember { mutableStateOf<Double?>(null) }
            WarpGauge(warpMbps)
            SurfaceRow(
                leading = { Icon(Icons.Outlined.NetworkCheck, contentDescription = null) },
                title = stringResource(R.string.mesh_speed_run),
                description = { result?.let { DescriptionText(it) } },
                onClick = {
                    result = context.getString(R.string.mesh_speed_running)
                    scope.launch {
                        result = withContext(Dispatchers.IO) {
                            runCatching {
                                val down = MeshDirectory.speed(hub, up = false).also { warpMbps = it }
                                val up = MeshDirectory.speed(hub, up = true)
                                context.getString(R.string.mesh_speed_result, down, up)
                            }.getOrElse {
                                if (it.message?.contains("429") == true) context.getString(R.string.mesh_rate_limited)
                                else context.getString(R.string.mesh_failed, it.message.orEmpty())
                            }
                        }
                    }
                },
            )
        }
        dir?.let { d ->
            Column {
                GroupLabel(stringResource(R.string.mesh_paths), modifier = Modifier.padding(horizontal = 16.dp))
                val names = d.devices.associate { it.meshIp to it.name } + profile?.lighthouses.orEmpty().associate { it.ip to it.name }
                val lighthouses = profile?.lighthouses.orEmpty().map { it.ip }.toSet() + hub
                val peers = uiState.activeConfig?.peers.orEmpty()
                val onlineDevices = remember(d) { d.devices.filter { it.meshIp != d.selfIp && it.online } }
                val targets = remember(onlineDevices) { onlineDevices.map { it.reachable }.distinct() }
                // one sequential ping loop instead of N parallel loops piling onto the single-thread Nebula.dispatcher
                val rtts by produceState(emptyMap<String, Double?>(), targets, profile != null, active?.mode) {
                    val acc = mutableMapOf<String, Double?>()
                    while (true) {
                        for (ip in targets) {
                            acc[ip] = if (profile != null) // the app's sockets bypass the engine's ping path
                                withContext(Nebula.dispatcher) {
                                    runCatching { Nebmobile.ping(ip, Nebula.PING_TIMEOUT_MS).toDouble() }.getOrNull()
                                }?.takeIf { it >= 0 }
                            else runCatching { networkUtils.pingWithStats(ip, 1) }.getOrNull()?.takeIf { it.isReachable }?.rttAvg
                            value = acc.toMap()
                        }
                        delay(if (active?.mode == Mode.BATTERY) 60.seconds else 10.seconds)
                    }
                }
                val fresh = uiState.isRunning && System.currentTimeMillis() - uiState.lastStatsAtMs in 0L..20_000L
                val homeLan = coordinator.routing.homeLan(tunnel.id)
                onlineDevices.forEach { dev ->
                    val endpoint = when {
                        profile != null -> peers.firstOrNull { p ->
                            p.publicKey == dev.name || p.allowedIPs.orEmpty().split(',').any { a ->
                                a.trim().substringBefore('/') in dev.addresses
                            }
                        }?.endpoint
                        dev.publicKey in direct -> dev.endpoint
                        else -> "relay $hub"
                    }
                    val (kind, via) = MeshDirectory.pathOf(endpoint, profile == null && (dev.meshIp in lighthouses || dev.kind == "node"), names)
                    val path = if (profile != null) {
                        val observed = Astrometrics.path(fresh, endpoint, true, null, homeLan)
                        if (kind == PathKind.RELAYED && observed != "unknown") stringResource(R.string.mesh_path_relayed, via.orEmpty())
                        else observed
                    } else when (kind) {
                        PathKind.DIRECT -> stringResource(R.string.mesh_path_direct)
                        PathKind.RELAYED -> stringResource(R.string.mesh_path_relayed, via.orEmpty())
                        PathKind.LIGHTHOUSE -> stringResource(R.string.mesh_path_lighthouse)
                        PathKind.UNKNOWN -> stringResource(R.string.mesh_path_unknown)
                    }
                    val rtt = rtts[dev.reachable]
                    SurfaceRow(
                        leading = { Icon(Icons.Outlined.Route, contentDescription = null) },
                        title = "${dev.name} · ${dev.reachable}",
                        description = {
                            DescriptionText("$path · " + stringResource(R.string.rtt_template,
                                rtt?.let { "${it.toInt()} ms" } ?: stringResource(R.string.ping_unreachable)))
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun AdaptivePanel(first: TunnelConfig, coordinator: TunnelCoordinator, running: Boolean) {
    var expanded by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    SurfaceRow(title = "Adaptive start · ${first.name} first",
        description = { DescriptionText(message.ifEmpty { "Run an adaptive check on each Away profile, then disconnect. Use Tunnels for manual start." }) },
        enabled = !busy && !running, onClick = { expanded = !expanded })
    if (!expanded || running) return
    val repository = koinInject<TunnelRepository>()
    val profiles by repository.userTunnelsFlow.collectAsState(initial = emptyList())
    val network by coordinator.routing.network.collectAsState(initial = coordinator.routing.current)
    var other by remember(profiles, network) { mutableStateOf<TunnelConfig?>(null) }
    var workload by remember { mutableStateOf<Workload?>(null) }
    Column(Modifier.padding(horizontal = 16.dp)) {
        DescriptionText("Common hub services only. WireGuard and Nebula peers differ. Last winner stays unless beaten by 20% and 5 ms or 5 Mbps.")
        val alternatives = remember(profiles) { profiles.filter { it.isNebula != first.isNebula && MeshEnroll.header(it.quickConfig, "Name") != null } }
        if (alternatives.isEmpty()) DescriptionText("Enroll the other protocol first.")
        for (t in alternatives) SurfaceRow(title = "${if (t.isNebula) "Nebula" else "WireGuard"} · ${t.name}",
            enabled = !busy, selected = t == other, onClick = { other = t; message = "" })
        for (w in Workload.entries) SurfaceRow(title = if (w == Workload.Interactive) "Interactive / gaming" else w.name,
            enabled = !busy, selected = w == workload, onClick = { workload = w; message = "" })
        val second = other ?: return@Column
        val work = workload ?: return@Column
        fun label(t: TunnelConfig) = runCatching { "${t.name} · ${Selection.identityOf(t).take(12)}" }.getOrNull()
        val pair = remember(second) { listOfNotNull(label(first), label(second)) }
        if (pair.size != 2) return@Column
        SurfaceRow(title = if (busy) "Starting…" else "Confirm same trusted cluster and start",
            description = { DescriptionText(pair.joinToString("\n") + "\nConfirm only if you verified both enrollments. One start; no automatic switching.") },
            enabled = !busy && network != null, onClick = {
                if (busy) return@SurfaceRow
                busy = true
                scope.launch {
                    try { message = coordinator.startAdaptive(first, second, work) }
                    finally { busy = false; other = null }
                }
            })
    }
}

@Composable
private fun SmartRoutingPanel(t: TunnelConfig, coordinator: TunnelCoordinator, active: SmartPlan?, dir: MeshDirectory.Directory?) {
    val routing = coordinator.routing
    val saved by remember(t.id) { routing.choice(t.id) }.collectAsState(initial = null)
    val network by routing.network.collectAsState(initial = routing.current)
    val status by routing.gatewayStatus.collectAsState()
    var sites by remember(t, active?.sites) { mutableStateOf(active?.sites.orEmpty()) }
    var failover by remember(t.id) { mutableStateOf(false) }
    var expanded by remember(t.id) { mutableStateOf(false) }
    var mode by remember(t.id) { mutableStateOf<Mode?>(null) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    SurfaceRow(title = "Smart Routing · ${active?.mode?.label ?: saved?.mode?.label ?: "Original"}",
        description = { DescriptionText(when {
            saved?.at == 0L -> "Grants changed. Existing VPN routes retained; revert and reconnect to refresh."
            active != null -> "${active.routes.joinToString()} · VPN DNS ${active.dns}" +
                if (active.sites.isEmpty()) "" else " · Sites this session: ${active.sites.joinToString { it.name }}"
            saved != null -> "Saved for next connection. If grants expire, revert and reconnect to refresh."
            else -> "Preview a mode or keep the original tunnel settings."
        }) }, onClick = { expanded = !expanded; mode = saved?.mode; failover = saved?.failover == true; message = "" })
    if (active?.gateway != null) DescriptionText(status.ifEmpty { "Checking LAN gateways…" })
    if (!dir?.sites.isNullOrEmpty()) DescriptionText("${dir?.sites?.size} private sites · Smart Routing → Away")
    if (!expanded) return
    Column(Modifier.padding(horizontal = 16.dp)) {
        DescriptionText("Applying restarts this VPN and uses the displayed DNS instead of app overrides. For protection during restarts, enable Android’s Block connections without VPN.")
        (listOf(null) + Mode.entries).forEach { item ->
            SurfaceRow(title = item?.label ?: "Original · turn off Smart Routing", selected = mode == item,
                enabled = !busy, onClick = { mode = item; message = "" })
        }
        val selected = mode
        if (selected == Mode.AWAY) {
            SurfaceRow(title = "Automatic LAN failover · ${if (failover) "On" else "Off"}", selected = failover,
                description = { DescriptionText("Full LAN grant and enrolled standby required. Direct LAN IPs only; DNS stays on primary.") },
                enabled = !busy, onClick = { failover = !failover; message = "" })
        }
        if (selected == Mode.AWAY && dir != null && (dir.sites.isNotEmpty() || sites.isNotEmpty())) {
            GroupLabel("Private sites · this connection only")
            DescriptionText("Select sites and apply. Reconnects use ordinary Away. Loss of site approval stops this VPN. Mesh and home.arpa DNS go through the primary hub. RX/TX cover the entire router peer, measured at the hub.")
            val warnings = remember(t, dir, network) { runCatching { dir.siteWarnings(t, routing.visited()) } }
            for (site in dir.sites) {
                val choice = site.approval
                val chosen = choice in sites
                val warning = warnings.fold({ it[site.name] }, { "Cannot check local routes." })
                val rates = dir.siteRates[site.name]
                val health = when (site.online) { true -> "Online"; false -> "Offline"; null -> "Health unknown" }
                SurfaceRow(title = "${site.name} · ${site.cidr} · ${if (chosen) "On" else "Off"}", selected = chosen,
                    enabled = !busy && (chosen || !failover && warning == null),
                    description = {
                        DescriptionText("${site.router} · $health\n" +
                            "RX ${site.rx ?: "—"} B (${rates?.first ?: "—"} B/s) · TX ${site.tx ?: "—"} B (${rates?.second ?: "—"} B/s)")
                        if (site.domain != null) DescriptionText("${site.domain} → hub → ${site.dns}")
                        if (warning != null) DescriptionText(warning)
                    }, onClick = { sites = if (chosen) sites - choice else sites + choice; message = "" })
            }
            if (sites.any { chosen -> dir.sites.none { it.approval == chosen } })
                SurfaceRow(title = "Approvals changed · clear site selections", enabled = !busy, onClick = { sites = emptyList() })
        }
        if (dir?.selfExit == true) DescriptionText(if (t.isNebula) "Choose an approved exit in Nebula settings, then Full Warp."
            else "Full Warp uses your authorized home exit. Away uses local internet. Sites are not exits.")
        val preview = remember(t, selected, dir, network, failover, sites) {
            runCatching {
                if (selected == null) null else {
                    requireNotNull(dir) { "Connect and wait for the mesh directory first." }
                    require(selected != Mode.HOME || network != null) { "Connect to the trusted network first." }
                    routing.plan(t, Selection.from(t, selected, dir).copy(failover = selected == Mode.AWAY && failover), home = selected == Mode.HOME,
                        sites = if (selected == Mode.AWAY) sites else emptyList(), approval = dir)
                }
            }
        }
        DescriptionText(preview.fold({ plan ->
            if (plan == null) "Restore the original configuration, including the previous Full Warp switch." else
                "${plan.routes.joinToString()} · VPN DNS ${plan.dns}\n" + when (plan.mode) {
                    Mode.HOME -> "Trust this network session only. Local LAN goes direct. Automatically switch to Away on network change or app restart."
                    Mode.AWAY -> "Overlay and authorized routes only; public internet goes direct."
                    Mode.HOTEL -> "No overlap detected. Recheck when changing networks."
                    Mode.BATTERY -> "Split routes with slower statistics polling. Keepalives and grant checks stay on."
                    Mode.GAMING -> "Split routes. Prefer authorized direct peers when available; WireGuard needs statistics and UDP."
                    Mode.EMERGENCY -> "Use designated alternate exit ${plan.nebula?.exitIp}."
                    Mode.PRIVACY -> "Full tunnel with operator-filtered DNS only. Apps with their own DNS can bypass Android DNS."
                    Mode.FULL -> "All traffic via the authorized exit. Unsupported IPv6 is captured and dropped."
                }
        }, { it.message?.takeIf { text -> text.endsWith('.') && text != "Failed requirement." } ?: "Invalid routes. Refresh the enrollment." }))
        if (message.isNotEmpty()) DescriptionText(message)
        SurfaceRow(title = if (busy) "Applying…" else if (selected == Mode.HOME) "Trust this network and apply" else "Apply",
            enabled = !busy && preview.isSuccess && (selected != null || saved != null), onClick = {
                busy = true
                scope.launch {
                    try { message = coordinator.selectRouting(t, selected, network, preview.getOrNull()) ?: "Routing saved." }
                    finally { busy = false }
                }
            })
    }
}
