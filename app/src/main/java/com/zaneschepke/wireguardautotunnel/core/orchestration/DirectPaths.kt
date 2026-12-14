package com.zaneschepke.wireguardautotunnel.core.orchestration

import com.zaneschepke.wireguardautotunnel.util.network.Selection
import com.zaneschepke.wireguardautotunnel.util.network.Mode
import com.zaneschepke.wireguardautotunnel.util.network.SmartPlan
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import com.wgtunnel.backend.state.BackendStatus
import com.wgtunnel.parser.PeerSection
import com.zaneschepke.wireguardautotunnel.core.tunnel.TunnelProvider
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import com.zaneschepke.wireguardautotunnel.util.network.MeshEnroll
import com.zaneschepke.wireguardautotunnel.util.network.Nebula
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber

/**
 * Mesh directory poller + direct client-to-client paths (contract section 6), for tunnels enrolled with a
 * `# Transwarp-Name`. Direct peers are pushed live into the running device ([TunnelProvider.updatePeers]), no restart.
 * ponytail: peers are replaced against the start-time run config; if the backend's own recovery replaces peers, the
 * direct ones come back at the next directory change rather than the next poll.
 */
class DirectPaths(
    private val scope: CoroutineScope,
    private val status: StateFlow<BackendStatus>,
    private val provider: TunnelProvider,
    private val routing: SmartRoutes,
    private val watchGateway: suspend (TunnelConfig, SmartPlan) -> Unit,
    private val revokeSites: suspend (Int, SmartPlan) -> Unit,
) {
    private val jobs = ConcurrentHashMap<Int, Job>()

    fun start(tunnel: TunnelConfig, liveStats: Boolean, plan: SmartPlan?) {
        stop(tunnel.id)
        val hub = hubOf(tunnel) ?: return
        // Nebula: directory only (Beam picker, Sensor Array); Nebula finds direct paths itself
        routing.active.value = plan?.let { tunnel.id to it }
        routing.cargoSession = tunnel.id to Selection.identityOf(tunnel)
        jobs[tunnel.id] = scope.launch {
            if (plan?.gateway != null) launch(Dispatchers.IO) { watchGateway(tunnel, plan) }
            poll(tunnel, hub, liveStats && !tunnel.isNebula && plan?.mode != Mode.AWAY, plan)
        }
    }

    fun stop(id: Int) {
        jobs.remove(id)?.cancel()
        if (routing.cargoSession?.first == id) routing.cargoSession = null
        if (routing.active.value?.first == id) routing.gatewayStatus.value = ""
        routing.active.update { it?.takeUnless { pair -> pair.first == id } }
        _directories.update { it - id }
        _direct.update { it - id }
    }

    private suspend fun poll(tunnel: TunnelConfig, hub: String, liveStats: Boolean, plan: SmartPlan?) {
        val id = tunnel.id
        val enrolled = if (liveStats) tunnel.getConfig().peers.map { it.publicKey }.toSet() else emptySet()
        val failed = mutableMapOf<String, Pair<String, Long>>()
        var applied = emptyList<PeerSection>()
        // The new VPN needs to become Android's default before binding the first refresh.
        if (!plan?.sites.isNullOrEmpty()) delay(3.seconds)
        while (scope.isActive) {
            val network = routing.current
            val dir = runCatching {
                if (plan == null) {
                    // Legacy proxy tunnels may still show devices, never site approvals from an unbound socket.
                    runCatching { routing.directory(tunnel) }.getOrElse {
                        withContext(Dispatchers.IO) { MeshDirectory.fetch(hub).copy(sites = emptyList()) }
                    }
                } else try {
                    routing.directory(tunnel).also { routing.refresh(tunnel, it, plan) }
                } catch (e: MeshDirectory.HttpError) {
                    if (plan.gateway != null && e.code in listOf(401, 403)) routing.refresh(tunnel, null, plan)
                    throw e
                }
            }.getOrNull()
            currentCoroutineContext().ensureActive()
            if (dir == null) {
                _directories.update { it - id }
                if (plan != null && plan.sites.isNotEmpty()) {
                    revokeSites(id, plan)
                    return
                }
            } else _directories.update { previous ->
                val rates = dir.sites.associate { it.name to dir.rates(previous[id], it) }
                previous + (id to dir.copy(siteRates = rates))
            }
            // no live stats = no handshake check, so no direct peers (traffic stays via the hub)
            if (liveStats && (dir != null || plan != null)) {
                val onRelay = EndpointLadder.routes.value[id] == "HTTPS"
                val want = if (dir == null) emptyList() else
                    MeshDirectory.directPeers(dir, onRelay, failed, System.currentTimeMillis(), hub, enrolled).filter { peer ->
                        plan == null || plan.allowsDirect(peer.allowedIPs.orEmpty().substringBefore('/'))
                    }
                val fresh = want - applied.toSet()
                if (want != applied && apply(id, want)) {
                    applied = want
                    if (fresh.isNotEmpty()) {
                        delay(HANDSHAKE_TIMEOUT)
                        val peers = status.value.activeTunnels[id]?.activeConfig?.peers.orEmpty()
                        val dead = fresh.filter { f -> peers.none { it.publicKey == f.publicKey && (it.lastHandshakeSeconds ?: 0) > 0 } }
                        dead.forEach { failed[it.publicKey] = (it.endpoint.orEmpty()) to System.currentTimeMillis() }
                        if (dead.isNotEmpty() && apply(id, applied - dead.toSet())) applied = applied - dead.toSet()
                    }
                }
            }
            if (plan?.sites.isNullOrEmpty()) delay(POLL)
            else withTimeoutOrNull(POLL) { routing.network.first { it != network } }
        }
    }

    private suspend fun apply(id: Int, direct: List<PeerSection>): Boolean {
        val base = status.value.activeTunnels[id]?.mode?.config?.peers ?: return false
        val keys = direct.map { it.publicKey }.toSet()
        return provider.updatePeers(id, base.filter { it.publicKey !in keys } + direct)
            .onFailure { Timber.w(it, "Direct paths: peer update failed") }
            .onSuccess {
                Timber.i("Direct paths $id: ${direct.map { it.allowedIPs }}")
                _direct.update { m -> m + (id to keys) }
            }
            .isSuccess
    }

    companion object {
        /** The hub's mesh IP (directory, WoL, speed test) = the tunnel's first DNS server; null for non-mesh tunnels. */
        fun hubOf(tunnel: TunnelConfig): String? {
            if (MeshEnroll.header(tunnel.quickConfig, "Name") == null) return null
            val dns = if (tunnel.isNebula) Nebula.parse(tunnel.nebulaProfile).dns
                else runCatching { tunnel.getConfig().`interface`.dns }.getOrNull()
            return dns?.split(',')?.firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        }

        val POLL = 30.seconds
        val HANDSHAKE_TIMEOUT = 10.seconds
        private val _directories = MutableStateFlow<Map<Int, MeshDirectory.Directory>>(emptyMap())
        /** Latest directory per mesh tunnel id (Beam picker, Sensor Array). */
        val directories: StateFlow<Map<Int, MeshDirectory.Directory>> = _directories
        private val _direct = MutableStateFlow<Map<Int, Set<String>>>(emptyMap())
        /** Public keys currently reached over a direct path, per tunnel id. */
        val direct: StateFlow<Map<Int, Set<String>>> = _direct
    }
}
