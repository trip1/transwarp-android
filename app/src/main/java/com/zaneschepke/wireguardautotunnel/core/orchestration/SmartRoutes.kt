package com.zaneschepke.wireguardautotunnel.core.orchestration

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings
import android.os.SystemClock
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import com.zaneschepke.wireguardautotunnel.data.DataStoreManager
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.util.network.Adaptive
import com.zaneschepke.wireguardautotunnel.util.network.Beam
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import com.zaneschepke.wireguardautotunnel.util.network.Mode
import com.zaneschepke.wireguardautotunnel.util.network.Selection
import com.zaneschepke.wireguardautotunnel.util.network.SmartPlan
import com.zaneschepke.networkmonitor.NetworkMonitor
import java.net.InetAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json

class SmartRoutes(private val context: Context, store: DataStoreManager, private val monitor: NetworkMonitor) {
    private val cm by lazy { requireNotNull(context.getSystemService(ConnectivityManager::class.java)) }
    private val prefs = store.dataStore
    private fun key(id: Int) = stringPreferencesKey("smartRouting.$id")
    fun choice(id: Int) = prefs.data.map { it[key(id)]?.let { value -> Json.decodeFromString<Selection>(value) } }.distinctUntilChanged()
    suspend fun save(id: Int, value: Selection?) = prefs.edit {
        adaptive?.invalidate(id)
        if (value == null) it.remove(key(id)) else it[key(id)] = Json.encodeToString(value)
    }

    // One VPN. Trust is a user confirmation for this Android Network instance only, never a name or subnet.
    val network = monitor.connectivityStateFlow.map { it?.activeNetwork?.network }.distinctUntilChanged()
    val current get() = monitor.connectivityStateFlow.value?.activeNetwork?.network
    @Volatile private var epoch: Pair<android.net.Network, Adaptive>? = null
    internal val adaptive get() = epoch?.takeIf { it.first == current }?.second
    internal fun underlayChanged(net: android.net.Network?) {
        epoch?.second?.clear()
        epoch = net?.let { it to Adaptive() }
    }

    @Suppress("DEPRECATION")
    internal fun disconnected() = current != null && current == cm.activeNetwork &&
        cm.allNetworks.all { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false }

    @Volatile var trusted: Pair<Int, android.net.Network>? = null
    @Volatile internal var cargoSession: Pair<Int, String>? = null
    val gatewayStatus = MutableStateFlow("")
    val active = MutableStateFlow<Pair<Int, SmartPlan>?>(null)

    fun isHome(id: Int) = trusted == (id to current)
    fun homeLan(id: Int) = active.value?.takeIf { it.first == id && isHome(id) }
        ?.second?.nebula?.homeLan.orEmpty()

    @Suppress("DEPRECATION")
    internal fun visited(): List<String> = cm.allNetworks.filter {
        cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
    }.flatMap { net ->
        requireNotNull(cm.getLinkProperties(net)) { "Network changed; check again." }.routes
            .filterNot { it.isDefaultRoute || it.destination.address.isLinkLocalAddress }
            .map { it.destination.toString() }
    }.distinct()

    fun plan(t: TunnelConfig, selection: Selection, home: Boolean = isHome(t.id),
        sites: List<MeshDirectory.Site> = emptyList(), approval: MeshDirectory.Directory? = null): SmartPlan {
        if ((selection.mode == Mode.PRIVACY || sites.isNotEmpty()) && android.os.Build.VERSION.SDK_INT >= 28) {
            require(Settings.Global.getString(context.contentResolver, "private_dns_mode") == "off") {
                "Turn Android Private DNS off first; it can override VPN DNS."
            }
        }
        if (sites.isNotEmpty()) require(approval != null && approval.sampledAt > 0 &&
            SystemClock.elapsedRealtime() - approval.sampledAt in 0..60_000) { "Refresh the site directory." }
        val local = if (selection.mode == Mode.HOTEL || sites.isNotEmpty()) visited() else emptyList()
        return selection.plan(t, home, local, sites = sites, approval = approval)
    }

    /** The directory uses source IP auth. Never use an underlay HTTP response as a routing grant. */
    internal fun vpnFor(t: TunnelConfig, hub: String): android.net.Network {
        require(android.util.Patterns.IP_ADDRESS.matcher(hub).matches())
        val vpn = requireNotNull(cm.activeNetwork)
        require(cm.getNetworkCapabilities(vpn)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
        val links = requireNotNull(cm.getLinkProperties(vpn))
        val local = Beam.interfaceAddresses(t.getConfig().`interface`.address)
        require(links.linkAddresses.any { it.address.hostAddress in local } && links.routes.any { it.matches(InetAddress.getByName(hub)) })
        return vpn
    }

    suspend fun directory(t: TunnelConfig) = withContext(Dispatchers.IO) {
        val hub = requireNotNull(DirectPaths.hubOf(t))
        val vpn = vpnFor(t, hub)
        val body = MeshDirectory.request(hub, "GET", "/v1/mesh/directory", socket = vpn.socketFactory.createSocket(),
            timeout = 5000, limit = 1_048_576, deadline = SystemClock.elapsedRealtime() + 8000)
        check(cm.activeNetwork == vpn)
        val dir = MeshDirectory.parse(body)
        if (t.isNebula || dir.sites.isEmpty()) dir.copy(sites = emptyList())
        else dir.copy(sampledAt = SystemClock.elapsedRealtime())
    }

    fun probe(t: TunnelConfig, ip: String): String {
        val vpn = vpnFor(t, ip)
        return try {
            MeshDirectory.request(ip, "GET", "/v1/mesh/gateway", socket = vpn.socketFactory.createSocket(),
                timeout = 2000, limit = 32768, deadline = android.os.SystemClock.elapsedRealtime() + 3000)
        } finally {
            check(cm.activeNetwork == vpn)
        }
    }

    suspend fun refresh(t: TunnelConfig, dir: MeshDirectory.Directory?, run: SmartPlan) {
        val old = choice(t.id).first() ?: run {
            require(run.sites.isEmpty()) { "Site selection removed." }
            return
        }
        val fresh = dir?.let { Selection.from(t, old.mode, it).copy(failover = old.failover) } ?: old
        val changed = dir == null || old.failover && old.at == 0L || fresh.copy(at = old.at) != old ||
            run.sites.isNotEmpty() && runCatching { plan(t, old, sites = run.sites, approval = dir) != run }.getOrDefault(true)
        if (dir?.ordinary() != true || changed) adaptive?.invalidate(t.id)
        if (active.value?.second === run && (changed || fresh.at - old.at >= 120_000)) {
            // Invalidate rather than silently accepting a changed grant (especially filtered DNS).
            val next = if (changed) old.copy(at = 0) else fresh
            prefs.edit { if (it[key(t.id)] == Json.encodeToString(old)) it[key(t.id)] = Json.encodeToString(next) }
        }
        require(!changed) { "Routing grants changed. Review Smart Routing." }
    }
}
