package com.zaneschepke.wireguardautotunnel.core.orchestration

import android.os.SystemClock
import com.zaneschepke.wireguardautotunnel.util.network.GatewayWatch
import com.zaneschepke.wireguardautotunnel.util.network.Mode
import com.zaneschepke.wireguardautotunnel.util.network.Workload
import com.zaneschepke.wireguardautotunnel.domain.enums.TunnelDnsMode
import com.zaneschepke.wireguardautotunnel.service.autotunnel.AutoTunnelStateHolder
import com.zaneschepke.wireguardautotunnel.util.network.Selection
import com.zaneschepke.wireguardautotunnel.util.network.SmartPlan
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.onEach
import com.dokar.sonner.ToastType
import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.backend.state.ActiveTunnel
import com.wgtunnel.backend.state.BackendStatus
import com.wgtunnel.parser.AmneziaConfigNormalizer
import com.wgtunnel.parser.Config
import com.wgtunnel.parser.ConfigReconciler
import com.zaneschepke.networkmonitor.NetworkMonitor
import com.zaneschepke.wireguardautotunnel.R
import com.zaneschepke.wireguardautotunnel.core.event.TunnelErrorEvent
import com.zaneschepke.wireguardautotunnel.core.tunnel.TunnelProvider
import com.zaneschepke.wireguardautotunnel.data.repository.RoomDnsSettingsRepository
import com.zaneschepke.wireguardautotunnel.domain.enums.TunnelActionSource
import com.zaneschepke.wireguardautotunnel.domain.enums.TunnelMode
import com.zaneschepke.wireguardautotunnel.domain.events.TunnelActionEvent
import com.zaneschepke.wireguardautotunnel.domain.model.DnsSettings
import com.zaneschepke.wireguardautotunnel.domain.model.GeneralSettings
import com.zaneschepke.wireguardautotunnel.domain.model.LockdownSettings
import com.zaneschepke.wireguardautotunnel.domain.model.MonitoringSettings
import com.zaneschepke.wireguardautotunnel.domain.model.ProxySettings
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.domain.repository.AppStateRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.GeneralSettingRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.GlobalEffectRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.LockdownSettingsRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.MonitoringSettingsRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.ProxySettingsRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.TunnelRepository
import com.zaneschepke.wireguardautotunnel.domain.sideeffect.GlobalSideEffect
import com.zaneschepke.wireguardautotunnel.service.NebulaVpnService
import com.zaneschepke.wireguardautotunnel.service.ServiceManager
import com.zaneschepke.wireguardautotunnel.util.StringValue
import com.zaneschepke.wireguardautotunnel.util.extensions.toTunnelDnsConfigOrNull
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.NonCancellable
import kotlin.time.Duration.Companion.minutes
import com.zaneschepke.wireguardautotunnel.util.network.MeshEnroll
import com.zaneschepke.wireguardautotunnel.util.network.withSplitOf
import kotlinx.coroutines.flow.distinctUntilChangedBy
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.firstOrNull
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import timber.log.Timber
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import com.zaneschepke.wireguardautotunnel.util.network.Nebula
import com.wgtunnel.parser.ActiveConfig
import chat.warpsignal.nebmobile.Nebmobile

@OptIn(ExperimentalCoroutinesApi::class)
class TunnelCoordinator(
    private val tunnelProvider: TunnelProvider,
    private val serviceManager: ServiceManager,
    private val bootstrapCoordinator: AppBoostrapCoordinator,
    settingsRepository: GeneralSettingRepository,
    private val tunnelRepository: TunnelRepository,
    dnsSettingsRepository: RoomDnsSettingsRepository,
    monitoringSettingsRepository: MonitoringSettingsRepository,
    globalEffectRepository: GlobalEffectRepository,
    proxyRepository: ProxySettingsRepository,
    lockdownModeRepository: LockdownSettingsRepository,
    private val appStateRepository: AppStateRepository,
    networkMonitor: NetworkMonitor,
    scope: CoroutineScope,
    val routing: SmartRoutes,
    private val auto: AutoTunnelCoordinator,
    private val autoState: AutoTunnelStateHolder,
) {

    // Invoked synchronously inside the user action's lock, so an auto tunnel action queued behind
    // it already sees the override when it checks its guard
    @Volatile var userOverrideListener: (() -> Unit)? = null

    private fun markUserOverride() {
        userOverrideListener?.invoke()
    }

    data class RuntimeSettingsSnapshot(
        val general: GeneralSettings,
        val dns: DnsSettings,
        val monitoring: MonitoringSettings,
        val proxy: ProxySettings,
        val lockdown: LockdownSettings,
    )

    private val runtimeSettingsSnapshot =
        combine(
            settingsRepository.flow,
            dnsSettingsRepository.flow,
            monitoringSettingsRepository.flow,
            proxyRepository.flow,
            lockdownModeRepository.flow,
        ) { general, dns, monitoring, proxy, lockdown ->
            RuntimeSettingsSnapshot(
                general = general,
                dns = dns,
                monitoring = monitoring,
                proxy = proxy,
                lockdown = lockdown,
            )
        }

    private val _actions = MutableSharedFlow<TunnelActionEvent>(extraBufferCapacity = 8)
    val actions = _actions.asSharedFlow()

    private val runtimeSettingsSnapshotState =
        runtimeSettingsSnapshot.stateIn(
            scope = scope,
            started = SharingStarted.Eagerly,
            initialValue = null,
        )

    private val _nebulaStatusJson = kotlinx.coroutines.flow.MutableStateFlow<String?>(null)
    /** Latest raw Nebmobile.status() JSON shared with UI screens so they don't run a second poll loop. */
    val nebulaStatusJson: StateFlow<String?> = _nebulaStatusJson

    /** Nebula Status() as an ActiveConfig, polled at the monitoring interval while a Nebula tunnel runs. */
    private val nebulaStats: Flow<ActiveConfig?> =
        combine(NebulaVpnService.active, runtimeSettingsSnapshotState) { neb, snap -> neb to snap?.monitoring }
            .flatMapLatest { (neb, mon) ->
                flow {
                    emit(null)
                    if (neb == null) {
                        _nebulaStatusJson.value = null
                        return@flow
                    }
                    val ip = tunnelRepository.getById(neb.first)?.takeIf { it.isNebula }
                        ?.let { Nebula.parse(it.nebulaProfile).addresses } ?: return@flow
                    val pollSec = (mon?.tunnelStatisticsPollInterval ?: 3).coerceAtLeast(1)
                    while (true) {
                        val st = withContext(Nebula.dispatcher) { runCatching { Nebmobile.status() }.getOrNull() }
                        _nebulaStatusJson.value = st
                        emit(
                            if (mon?.tunnelStatisticsEnabled == true)
                                st?.let { runCatching { Nebula.activeConfig(it, ip, System.currentTimeMillis() / 1000) }.getOrNull() }
                            else null
                        )
                        delay(if (routing.active.value?.second?.mode == Mode.BATTERY) pollSec.coerceAtLeast(15).seconds
                            else if (mon?.tunnelStatisticsEnabled == true) pollSec.seconds else 3.seconds)
                    }
                }.flowOn(Dispatchers.IO)
            }

    /** WireGuard backend status plus the running Nebula tunnel, its hosts as peers. */
    val backendStatus: StateFlow<BackendStatus> =
        combine(tunnelProvider.backendStatus, NebulaVpnService.active, nebulaStats) { s, neb, stats ->
                if (neb == null) s
                else s.copy(activeTunnels = s.activeTunnels + (neb.first to
                    ActiveTunnel(transportState = Tunnel.State.Up.Healthy, uptime = neb.second, activeConfig = stats,
                        lastStatsAtMs = if (stats != null) System.currentTimeMillis() else 0L)))
            }
            .stateIn(scope, SharingStarted.Eagerly, tunnelProvider.backendStatus.value)

    /** Running tunnel ids without [backendStatus]'s stateIn lag, for decisions under [tunnelMutex]. */
    private fun activeIds(): Set<Int> =
        tunnelProvider.backendStatus.value.activeTunnels.keys + listOfNotNull(NebulaVpnService.active.value?.first)

    private val tunnelMutex = Mutex()
    // Last successfully applied Home profile, including in-place renewals. No private key.
    private var rankedHome: Nebula.Profile? = null
    private val ladder =
        EndpointLadder(scope, backendStatus) {
            networkMonitor.connectivityStateFlow.value?.activeNetwork?.network
        }

    private val directPaths = DirectPaths(scope, backendStatus, tunnelProvider, routing, ::watchGateway) { id, plan ->
        tunnelMutex.withLock {
            if (routing.active.value?.second === plan) withContext(NonCancellable) {
                stopTunnelInternal(id, TunnelActionSource.USER)
                _errors.emit(TunnelErrorEvent.InternalFailure(id, "Site approval unavailable or routes changed. Reconnect and review Away sites."))
            }
        }
    }

    private suspend fun watchGateway(t: TunnelConfig, plan: SmartPlan) {
        val gateway = requireNotNull(plan.gateway)
        val watch = GatewayWatch(gateway)
        val id = t.id
        var applied: String? = null
        suspend fun apply(host: String?) {
            if (plan.nebula != null) {
                val yaml = t.nebulaYaml(gateway.profile(plan.nebula, host))
                withContext(Nebula.dispatcher) { Nebmobile.reload(yaml) }
            } else {
                val base = requireNotNull(tunnelProvider.backendStatus.value.activeTunnels[id]?.mode?.config)
                tunnelProvider.updatePeers(id, gateway.peers(base.peers, host), verify = true).getOrThrow()
            }
        }
        while (true) {
            val start = SystemClock.elapsedRealtime()
            val context = currentCoroutineContext()
            watch.poll(start) { ip ->
                context.ensureActive()
                routing.probe(t, ip)
            }
            tunnelMutex.withLock {
                if (routing.active.value?.second !== plan || id !in activeIds()) return
                val valid = runCatching {
                    tunnelRepository.getById(id) == t && checkedPlan(t, routing.choice(id).first()) == plan
                }.getOrDefault(false)
                currentCoroutineContext().ensureActive()
                if (!valid || SystemClock.elapsedRealtime() - start > 8000) watch.reset()
                // A recovery bounce can reinstall the original WG peers. Verify standby ownership every tick.
                if (applied != watch.standby || applied != null && !t.isNebula) withContext(NonCancellable) {
                    try {
                        apply(watch.standby)
                        applied = watch.standby
                    } catch (e: Exception) {
                        Timber.w(e, "Gateway change failed; restoring primary")
                        watch.reset()
                        try {
                            apply(null)
                            applied = null
                        } catch (_: Exception) {
                            // Never leave a partially applied or revoked standby running.
                            stopTunnelInternal(id, TunnelActionSource.USER)
                            if (valid) startTunnelInternal(t, TunnelActionSource.USER)
                        }
                    }
                }
                if (routing.active.value?.second !== plan) return
                routing.gatewayStatus.value = if (valid) watch.status else "LAN failover disarmed · refresh enrollment or grants"
                if (!valid) return
            }
            delay((10_000L - (SystemClock.elapsedRealtime() - start)).coerceAtLeast(3000L))
        }
    }

    /**
     * Nebula auto-renew (Phase 34): the running Nebula tunnel calls the hub's renew route on start and every 6 h (half
     * the TTL when shorter). The hub decides: before half-life it is a refresh (rules, exits, lighthouses), past it a new
     * cert. A failure retries in 15 min. Expired certs can't connect, so they still need a QR renew.
     */
    private fun nebulaRenewLoop(scope: CoroutineScope) = scope.launch {
        NebulaVpnService.active.map { it?.first }.distinctUntilChanged().collectLatest { id ->
            id ?: return@collectLatest
            delay(10.seconds) // let the first handshake to the hub finish
            while (true) {
                val t = tunnelRepository.getById(id)?.takeIf { it.isNebula } ?: return@collectLatest
                val wait = runCatching { renewNebula(t) }
                    .onFailure { Timber.w(it, "Nebula renew failed") }
                    .map { Nebula.renewDueAt(System.currentTimeMillis(), it) - System.currentTimeMillis() }
                    .getOrDefault(15.minutes.inWholeMilliseconds)
                delay(wait)
            }
        }
    }

    /**
     * Saves the renewed profile in place (only when it changed) and reloads Nebula when the VPN interface is
     * unchanged, else restarts the tunnel. Returns the cert's expiry (epoch ms) or null.
     */
    private suspend fun renewNebula(t: TunnelConfig): Long? {
        val old = Nebula.parse(t.nebulaProfile)
        val key = t.getConfig().`interface`.privateKey
        val (json, expires) = withContext(Dispatchers.IO) { MeshEnroll.renewNebula(old.dns, Config.generatePublicKeyFromPrivateKey(key)) }
        val expiresMs = expires?.let { runCatching { java.time.OffsetDateTime.parse(it).toInstant().toEpochMilli() }.getOrNull() }
        val fresh = Nebula.parse(json).withChoicesOf(old)
        val quick = Config.parseQuickString(
            MeshEnroll.nebulaPlaceholder(key, fresh.ip, MeshEnroll.header(t.quickConfig, "Name"), expires)).withSplitOf(t.getConfig()).asQuickString()
        if (fresh == old && quick == t.quickConfig) return expiresMs
        val updated = t.copy(
            quickConfig = quick,
            nebulaProfile = Nebula.encode(fresh),
            // like a QR renew: a newly granted exit turns Full Warp on, a dropped one off
            isExitNode = if (fresh.hasExit != old.hasExit) fresh.hasExit else t.isExitNode,
        )
        if (tunnelRepository.getById(t.id) != t) return expiresMs
        tunnelRepository.save(updated)
        Timber.i("Nebula ${t.name} profile renewed, expires $expires")
        tunnelMutex.withLock {
            if (NebulaVpnService.active.value?.first != t.id || tunnelRepository.getById(t.id) != updated) return expiresMs
            val active = routing.active.value?.takeIf { it.first == t.id }?.second?.nebula ?: t.nebulaRunProfile()
            val next = checkedPlan(updated, routing.choice(t.id).first())?.nebula ?: updated.nebulaRunProfile()
            // A changed enrollment invalidates both the running gateway pins and any in-flight probe.
            if (next.sameVpn(active) && routing.active.value?.second?.gateway == null) {
                if (reloadNebula(updated, next)) return expiresMs.also { Timber.i("Nebula ${t.name} reloaded in place") }
                Timber.i("Nebula reload refused, restarting")
            }
        }
        // the stop clears NebulaVpnService.active, which cancels this renew loop (collectLatest) before the start
        withContext(NonCancellable) {
            stopTunnel(t.id)
            startTunnel(updated)
        }
        return expiresMs
    }

    private suspend fun reloadNebula(t: TunnelConfig, profile: Nebula.Profile): Boolean {
        val run = profile.forNetwork(routing.isHome(t.id))
        val yaml = t.nebulaYaml(run)
        return withContext(Nebula.dispatcher) {
            runCatching { Nebmobile.reload(yaml) }
                .onSuccess { rankedHome = run.takeIf { it.homeLan.isNotEmpty() } }
                .onFailure { Timber.w(it, "Nebula reload failed") }.isSuccess
        }
    }

    init {
        nebulaRenewLoop(scope)
        scope.launch {
            // Revoke trust immediately, coalesce flaps before restarting. Never promote back to Home automatically.
            val networks = routing.network.onEach { net ->
                routing.underlayChanged(net)
                if (routing.trusted?.second != net) routing.trusted = null
            }
            Nebula.underlayChanges(networks)
                .collectLatest { net ->
                    tunnelMutex.withLock {
                        if (net != routing.current) return@withLock
                        // Clear ranking even if an expired grant prevents the existing Home → Away restart.
                        val nebula = NebulaVpnService.active.value?.first
                        val ranked = rankedHome
                        if (nebula != null && ranked != null && !routing.isHome(nebula)) {
                            try {
                                tunnelRepository.getById(nebula)?.let { reloadNebula(it, ranked) }
                            } catch (e: CancellationException) { throw e }
                            catch (e: Exception) { Timber.w(e, "Could not clear Nebula Home ranking") }
                        }
                        serviceManager.rebindNebula()
                        val (id, plan) = routing.active.value ?: return@withLock
                        if (id !in activeIds() || plan.mode !in listOf(Mode.HOME, Mode.HOTEL)) return@withLock
                        val t = tunnelRepository.getById(id) ?: return@withLock
                        try {
                            val next = checkedPlan(t, routing.choice(id).first()) ?: return@withLock
                            if (next.mode != plan.mode) withContext(NonCancellable) {
                                stopTunnelInternal(id, TunnelActionSource.USER)
                                startTunnelInternal(t, TunnelActionSource.USER)
                            }
                        } catch (e: CancellationException) { throw e }
                        catch (e: Exception) {
                            // Keep existing VPN destinations pinned rather than exposing them to a visited LAN.
                            _errors.emit(TunnelErrorEvent.InternalFailure(id, routingMessage(e)))
                        }
                    }
                }
        }
        // new network: whatever blocked UDP may be gone, so fallen-back tunnels climb back to entry 0
        scope.launch {
            networkMonitor.connectivityStateFlow
                .filterNotNull()
                .map { it.activeNetwork.key() }
                .distinctUntilChanged()
                // stepping down with no network at all would only climb back down the ladder
                .filter { it != "none" }
                .drop(1)
                .collect {
                    ladder.steppedDown().forEach { restartOnLadder(it, 0, TunnelActionSource.USER) }
                }
        }
        scope.launch {
            combine(
                    runtimeSettingsSnapshot,
                    tunnelRepository.userTunnelsFlow,
                    backendStatus,
                ) { snapshot, tunnels, status ->
                    val activeIds = status.activeTunnels.keys
                    LiveTunnelFeatureKey(
                        statsEnabled = snapshot.monitoring.tunnelStatisticsEnabled,
                        statsInterval = snapshot.monitoring.tunnelStatisticsPollInterval,
                        seamlessRecovery = snapshot.general.seamlessRecoveryEnabled,
                        bounceDelaySec = snapshot.general.seamlessRecoveryBounceDelaySec,
                        perTunnel =
                            tunnels.associate { tun ->
                                tun.id to
                                    Triple(
                                        tun.isDDNSTunnel,
                                        tun.isIpv6Preferred,
                                        tun.ipv6RestoreEnabled,
                                    )
                            },
                    ) to
                        LiveTunnelFeaturePayload(
                            general = snapshot.general,
                            monitoring = snapshot.monitoring,
                            tunnels = tunnels.filter { it.id in activeIds && !it.isNebula },
                        )
                }
                .distinctUntilChangedBy { it.first }
                .drop(1)
                .collect { (_, payload) ->
                    payload.tunnels.forEach { config ->
                        tunnelProvider
                            .updateTunnel(
                                config.toBackendTunnel(
                                    payload.monitoring.forMode(routing.active.value?.second?.mode),
                                    payload.general.tunnelScriptingEnabled,
                                    payload.general,
                                )
                            )
                            .onFailure {
                                Timber.e(
                                    it,
                                    "Failed to apply live tunnel features to tunnel ${config.id}",
                                )
                            }
                            .onSuccess {
                                globalEffectRepository.post(
                                    GlobalSideEffect.Snackbar(
                                        message =
                                            StringValue.StringResource(
                                                R.string.active_tunnel_updated
                                            ),
                                        ToastType.Success,
                                    )
                                )
                            }
                    }
                }
        }
    }

    private data class LiveTunnelFeatureKey(
        val statsEnabled: Boolean,
        val statsInterval: Int,
        val seamlessRecovery: Boolean,
        val bounceDelaySec: Int,
        val perTunnel: Map<Int, Triple<Boolean, Boolean, Boolean>>,
    )

    private data class LiveTunnelFeaturePayload(
        val general: GeneralSettings,
        val monitoring: MonitoringSettings,
        val tunnels: List<TunnelConfig>,
    )

    private suspend fun getSnapshot(): RuntimeSettingsSnapshot {
        return runtimeSettingsSnapshotState.filterNotNull().first()
    }

    private var lastActiveTunnels: List<Int> = emptyList()
    private val _errors = MutableSharedFlow<TunnelErrorEvent>()
    val errors = _errors.asSharedFlow()

    suspend fun awaitReady() {
        bootstrapCoordinator.isReady.first { it }
    }

    internal suspend fun startAdaptive(first: TunnelConfig, second: TunnelConfig, work: Workload): String {
        val session = routing.adaptive ?: return "Unknown network. Run checks again or start manually."
        suspend fun idle(): Boolean {
            if (!bootstrapCoordinator.isReady.value || auto.isEnabled() || autoState.active.value) return false
            val s = getSnapshot()
            return s.general.run { tunnelMode == TunnelMode.VPN && !isGlobalSplitTunnelEnabled && !isAlwaysOnVpnEnabled &&
                !isMultiTunnelEnabled && !isGlobalAmneziaEnabled && !tunnelScriptingEnabled } &&
                !s.dns.isGlobalTunnelConfigDnsEnabled && s.dns.tunnelDnsMode == TunnelDnsMode.Off &&
                serviceManager.hasVpnPermission() && (serviceManager.hasNotificationPermission() || appStateRepository.isNotificationPermissionRequested()) &&
                routing.trusted == null && routing.active.value == null && routing.cargoSession == null &&
                session === routing.adaptive && routing.disconnected() && activeIds().isEmpty()
        }
        return session.start(tunnelMutex, first, second, work, ::idle, { t ->
            require(tunnelRepository.getById(t.id) == t)
            routing.choice(t.id).first()
        }, SystemClock::elapsedRealtime) { chosen, plan ->
            currentCoroutineContext().ensureActive()
            // Keep the lock until the service completes, even if the user leaves Mesh.
            withContext(NonCancellable) {
                startTunnelInternal(chosen, TunnelActionSource.USER, adaptivePlan = plan) {
                    check(tunnelRepository.getById(first.id) == first && tunnelRepository.getById(second.id) == second && idle())
                    markUserOverride()
                }
            }
        }
    }

    suspend fun startTunnel(
        config: TunnelConfig,
        source: TunnelActionSource = TunnelActionSource.USER,
    ) = tunnelMutex.withLock {
        // wait for app to be bootstrapped
        bootstrapCoordinator.isReady.first { it }

        if (source == TunnelActionSource.USER) {
            markUserOverride()
        }

        startExclusive(config, source)
    }

    // enforce single tunnel, for now. We do not clear the last active here as start success
    // replaces it
    private suspend fun startExclusive(config: TunnelConfig, source: TunnelActionSource) {
        startTunnelInternal(config, source) {
            if (activeIds().isNotEmpty()) stopActiveTunnelsInternal(source, persistLastActive = false)
        }
    }

    suspend fun stopTunnel(id: Int, source: TunnelActionSource = TunnelActionSource.USER) =
        tunnelMutex.withLock {
            if (source == TunnelActionSource.USER) {
                markUserOverride()
            }
            stopTunnelInternal(id, source)
        }

    /** Start/stop without taking [tunnelMutex], only reachable through [exclusively]. */
    inner class Exclusive internal constructor() {
        suspend fun start(config: TunnelConfig, source: TunnelActionSource) =
            startExclusive(config, source)

        suspend fun stop(id: Int, source: TunnelActionSource) = stopTunnelInternal(id, source)
    }

    private val exclusive = Exclusive()

    /**
     * Runs [block] holding the lock every start/stop holds, so a caller can decide and act without
     * anything changing in between.
     */
    suspend fun <T> exclusively(block: suspend (Exclusive) -> T): T = tunnelMutex.withLock {
        block(exclusive)
    }

    suspend fun stopActiveTunnels(source: TunnelActionSource = TunnelActionSource.USER) =
        tunnelMutex.withLock {
            if (source == TunnelActionSource.USER) {
                markUserOverride()
            }
            stopActiveTunnelsInternal(source, persistLastActive = true)
        }

    private suspend fun restartOnLadder(id: Int, step: Int, source: TunnelActionSource) =
        tunnelMutex.withLock {
            if (id !in activeIds()) return@withLock
            val config = tunnelRepository.getById(id) ?: return@withLock
            startTunnelInternal(config, source, step) { stopTunnelInternal(id, source) }
        }

    private fun routingMessage(e: Exception) = if (e is IllegalArgumentException && e.message?.endsWith('.') == true)
        e.message!! else "Cannot verify routing. Check this VPN, refresh the directory or revert in Mesh."

    suspend fun selectRouting(t: TunnelConfig, mode: Mode?, network: android.net.Network?, preview: SmartPlan?): String? =
        tunnelMutex.withLock {
            try {
                require(tunnelRepository.getById(t.id) == t) { "Enrollment changed. Reopen Mesh." }
                val running = t.id in activeIds()
                val old = routing.choice(t.id).first()
                val oldTrust = routing.trusted
                // Site approval is one-use. Only ordinary Away survives a restart.
                val sites = preview?.sites.orEmpty()
                val approval = if (sites.isNotEmpty() && running) routing.directory(t) else null
                val next = mode?.let {
                    require(running) { "Connect this tunnel first to verify its grants." }
                    val fresh = Selection.from(t, it, approval ?: routing.directory(t)).copy(failover = preview?.gateway != null)
                    require(network == routing.current && (mode != Mode.HOME || network != null)) { "Network changed. Check again." }
                    require(checkedPlan(t, fresh, mode == Mode.HOME, sites, approval) == preview) { "Routes changed. Review the new preview before applying." }
                    fresh
                }
                currentCoroutineContext().ensureActive()
                withContext(NonCancellable) {
                    routing.save(t.id, next)
                    if (running || routing.trusted?.first == t.id) {
                        routing.trusted = if (mode == Mode.HOME && network != null) t.id to network else null
                    }
                    if (running) {
                        markUserOverride()
                        try {
                            stopTunnelInternal(t.id, TunnelActionSource.USER)
                            check(startTunnelInternal(t, TunnelActionSource.USER, sites = sites, approval = approval))
                        } catch (e: Exception) {
                            routing.save(t.id, old)
                            routing.trusted = oldTrust?.takeIf { it.second == routing.current }
                            if (sites.isNotEmpty()) return@withContext "Sites not activated. Reconnect and review Away sites."
                            if (!startTunnelInternal(t, TunnelActionSource.USER)) return@withContext "Restore failed. Check VPN settings and reconnect."
                            return@withContext "Change failed. Previous routing restored."
                        }
                    }
                    null
                }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { routingMessage(e) }
        }

    private fun MonitoringSettings.forMode(mode: Mode?) = if (mode == Mode.BATTERY)
        copy(tunnelStatisticsPollInterval = tunnelStatisticsPollInterval.coerceAtLeast(15)) else this

    private suspend fun checkedPlan(t: TunnelConfig, selection: Selection?,
        home: Boolean = routing.isHome(t.id), sites: List<MeshDirectory.Site> = emptyList(),
        approval: MeshDirectory.Directory? = null): SmartPlan? {
        if (selection == null) {
            require(sites.isEmpty())
            return null
        }
        val settings = getSnapshot().general
        require(settings.tunnelMode == TunnelMode.VPN && !settings.isGlobalSplitTunnelEnabled) {
            "Select VPN mode and disable global app splitting before using Smart Routing."
        }
        return routing.plan(t, selection, home, sites, approval)
    }

    private suspend fun startTunnelInternal(
        tunnelConfig: TunnelConfig,
        source: TunnelActionSource,
        ladderStep: Int = 0,
        sites: List<MeshDirectory.Site> = emptyList(),
        approval: MeshDirectory.Directory? = null,
        adaptivePlan: SmartPlan? = null,
        beforeStart: suspend () -> Unit = {},
    ): Boolean {
        val plan = try {
            checkedPlan(tunnelConfig, routing.choice(tunnelConfig.id).first(), sites = sites, approval = approval)
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) {
            _errors.emit(TunnelErrorEvent.InternalFailure(tunnelConfig.id, routingMessage(e)))
            return false
        }
        // Validate consent, grants, and visited routes before tearing down a working VPN.
        if (adaptivePlan != null && plan != adaptivePlan) return false
        beforeStart()
        if (tunnelConfig.isNebula) return startNebula(tunnelConfig, source, plan, adaptivePlan != null)
        // one VPN at a time
        NebulaVpnService.active.value?.let {
            if (adaptivePlan != null) return false
            stopTunnelInternal(it.first, source)
        }

        val snapshot = getSnapshot()
        val settings = snapshot.general
        val dnsSettings = snapshot.dns
        val proxySettings = snapshot.proxy
        val monitoringSettings = snapshot.monitoring.forMode(plan?.mode)
        val lockdownSettings = snapshot.lockdown

        // cloaking device: pin the wss:// relay rung, whatever step was asked for
        val cloakStep = tunnelConfig.cloakStep()?.takeIf { tunnelConfig.isCloaked }
        var config = tunnelConfig.getRunConfig(ladder.prepare(tunnelConfig, cloakStep ?: ladderStep))

        // makes sure Amnezia configs are 2.0 compatible
        config = AmneziaConfigNormalizer.ensureAmneziaCompatibility(config)

        val policy =
            ConfigReconciler.ConfigReconcilePolicy(
                dnsSettings.isGlobalTunnelConfigDnsEnabled,
                settings.isGlobalSplitTunnelEnabled,
                settings.isGlobalAmneziaEnabled,
            )

        val globalConfig =
            if (policy.hasAnyOverrides) {
                tunnelRepository.globalTunnelFlow.firstOrNull()?.getConfig()
            } else {
                null
            }

        val reconciled =
            if (policy.hasAnyOverrides) {
                ConfigReconciler.reconcileConfig(config, globalConfig, policy)
            } else config

        val runConfig = plan?.wireGuard(reconciled) ?: reconciled
        val tunnelDnsConfig = when {
            plan == null -> dnsSettings.toTunnelDnsConfigOrNull(runConfig)
            plan.sites.isNotEmpty() -> DnsSettings().meshPreset().toTunnelDnsConfigOrNull(runConfig)
            else -> null
        }
        val outerConfig = resolveOuterConfig(tunnelConfig, globalConfig, policy)

        val backendMode =
            when (settings.tunnelMode) {
                TunnelMode.VPN -> {

                    if (!serviceManager.hasVpnPermission()) {
                        ladder.stop(tunnelConfig.id)
                        _errors.emit(TunnelErrorEvent.VpnPermissionDenied(tunnelConfig.id))
                        return false
                    }

                    BackendMode.Vpn(runConfig)
                }

                TunnelMode.PROXY -> {
                    BackendMode.Proxy.Standard(
                        config = runConfig,
                        proxyConfig = proxySettings.toProxyConfig(),
                    )
                }

                TunnelMode.LOCK_DOWN -> {
                    BackendMode.Proxy.KillSwitchPrimary(
                        runConfig,
                        lockdownSettings.toKillSwitchConfig(),
                    )
                }
            }

        return tunnelProvider
            .startTunnel(
                tunnel =
                    tunnelConfig.toBackendTunnel(
                        monitoringSettings,
                        settings.tunnelScriptingEnabled,
                        settings,
                    ),
                mode = backendMode,
                tunnelDnsConfig = tunnelDnsConfig,
                outerConfig = outerConfig,
            )
            .onSuccess {
                _actions.emit(
                    TunnelActionEvent.Started(tunnelId = tunnelConfig.id, source = source)
                )
                replaceLastActiveTunnelIds(
                    tunnelProvider.backendStatus.value.activeTunnels.keys + tunnelConfig.id
                )
                // the handshake check reads live stats; without them the ladder stays on its entry
                if (monitoringSettings.tunnelStatisticsEnabled && cloakStep == null) {
                    ladder.watch(tunnelConfig, monitoringSettings.tunnelStatisticsPollInterval) {
                        restartOnLadder(tunnelConfig.id, it, source)
                    }
                }
                directPaths.start(tunnelConfig, monitoringSettings.tunnelStatisticsEnabled, plan)
            }
            .onFailure {
                ladder.stop(tunnelConfig.id)
                Timber.e(it)
                _errors.emit(TunnelErrorEvent.from(it, tunnelConfig.id))
            }.isSuccess
    }

    // ponytail: Nebula ignores the tunnel mode (always VpnService), lockdown, the ladder and live stats
    private suspend fun startNebula(tunnelConfig: TunnelConfig, source: TunnelActionSource, plan: SmartPlan?, adaptive: Boolean): Boolean {
        if (!serviceManager.hasVpnPermission()) {
            _errors.emit(TunnelErrorEvent.VpnPermissionDenied(tunnelConfig.id))
            return false
        }
        // one VPN at a time
        if (tunnelProvider.backendStatus.value.activeTunnels.isNotEmpty()) {
            if (adaptive) return false
            stopActiveTunnelsInternal(source, persistLastActive = false)
        }
        // split tunneling: the same per-app lists as WireGuard (the tunnel's own, or the global tunnel's when enabled)
        val splitSource = if (getSnapshot().general.isGlobalSplitTunnelEnabled) tunnelRepository.globalTunnelFlow.firstOrNull() ?: tunnelConfig else tunnelConfig
        val iface = runCatching { splitSource.getConfig().`interface` }.getOrNull()
        val profile = plan?.nebula?.forNetwork(routing.isHome(tunnelConfig.id)) ?: tunnelConfig.nebulaRunProfile()
        return runCatching { tunnelConfig.nebulaYaml(profile) }
            .mapCatching {
                serviceManager.startNebula(tunnelConfig.id, tunnelConfig.name, Nebula.encode(profile), it,
                    iface?.allIncludedApps.orEmpty(), iface?.allExcludedApps.orEmpty()).getOrThrow()
            }
            .onSuccess {
                _actions.emit(TunnelActionEvent.Started(tunnelId = tunnelConfig.id, source = source))
                replaceLastActiveTunnelIds(setOf(tunnelConfig.id))
                rankedHome = profile.takeIf { it.homeLan.isNotEmpty() }
                directPaths.start(tunnelConfig, liveStats = false, plan = plan)
            }
            .onFailure {
                Timber.e(it, "Nebula start failed")
                _errors.emit(TunnelErrorEvent.InternalFailure(tunnelConfig.id, it.message ?: "Nebula start failed"))
            }.isSuccess
    }

    private suspend fun resolveOuterConfig(
        exit: TunnelConfig,
        globalConfig: Config?,
        policy: ConfigReconciler.ConfigReconcilePolicy,
    ): Config? {
        val entryId = exit.entryTunnelId ?: return null
        if (entryId == exit.id) {
            Timber.w("Ignoring self-referential entry tunnel on ${exit.name}")
            return null
        }
        val entry = tunnelRepository.getById(entryId)
        if (entry == null) {
            Timber.w("Entry tunnel id=$entryId missing for ${exit.name}; starting one-hop")
            return null
        }
        return runCatching {
            var outer = AmneziaConfigNormalizer.ensureAmneziaCompatibility(entry.getConfig())
            if (policy.amnezia) {
                outer =
                    ConfigReconciler.reconcileConfig(
                        outer,
                        globalConfig,
                        ConfigReconciler.ConfigReconcilePolicy(
                            dns = false,
                            splitTunnel = false,
                            amnezia = true,
                        ),
                    )
            }
            outer
        }
            .onFailure {
                Timber.e(it, "Failed to load entry tunnel ${entry.name} for ${exit.name}")
            }
            .getOrNull()
    }

    /** Persists Full Warp and restarts the tunnel if it's running so the new routes apply. */
    suspend fun setExitNode(tunnel: TunnelConfig, to: Boolean) {
        if (routing.choice(tunnel.id).first() != null) {
            _errors.emit(TunnelErrorEvent.InternalFailure(tunnel.id, "Use Mesh → Smart Routing to change routes or revert first."))
        } else saveAndRestart(tunnel.copy(isExitNode = to))
    }

    /** Cloaking device on/off: restarts a running tunnel on the relay rung (or back on entry 0). */
    suspend fun setCloaked(tunnel: TunnelConfig, to: Boolean) = saveAndRestart(tunnel.copy(isCloaked = to))

    private suspend fun saveAndRestart(updated: TunnelConfig) {
        tunnelRepository.save(updated)
        if (backendStatus.value.activeTunnels.containsKey(updated.id)) {
            stopTunnel(updated.id)
            startTunnel(updated)
        }
    }

    suspend fun startDefault() {
        tunnelRepository.getDefaultTunnel()?.let { tunnel -> startTunnel(tunnel) }
    }

    suspend fun restartActiveTunnels() = tunnelMutex.withLock {
        val configs = activeIds().mapNotNull { tunnelRepository.getById(it) }
        if (configs.isEmpty()) return@withLock
        configs.forEachIndexed { index, config ->
            startTunnelInternal(config, TunnelActionSource.USER) {
                if (index == 0) stopActiveTunnelsInternal(TunnelActionSource.USER, persistLastActive = true)
            }
        }
    }

    /**
     * Rebuild the kill-switch TUN in place. HEV is rebound to the new fd by VpnService using the
     * still-running SOCKS listener
     */
    suspend fun applyLockdownSettings(settings: LockdownSettings) = tunnelMutex.withLock {
        tunnelProvider
            .setLockDown(settings)
            .onFailure { Timber.e(it, "Failed to apply lockdown/kill-switch settings") }
            .getOrThrow()
    }

    suspend fun toggleTunnel(
        tunnelConfig: TunnelConfig,
        source: TunnelActionSource = TunnelActionSource.USER,
    ) = tunnelMutex.withLock {
        if (source == TunnelActionSource.USER) {
            markUserOverride()
        }

        val isActive = tunnelConfig.id in activeIds()
        if (isActive) {
            stopTunnelInternal(tunnelConfig.id, source)
            return@withLock
        }
        startTunnelInternal(tunnelConfig, source)
    }

    // for quick settings tile
    suspend fun toggleActiveTunnels(source: TunnelActionSource = TunnelActionSource.USER) =
        tunnelMutex.withLock {
            if (source == TunnelActionSource.USER) {
                markUserOverride()
            }

            val active = activeIds()
            if (active.isNotEmpty()) {
                lastActiveTunnels = active.toList()
                stopActiveTunnelsInternal(source, persistLastActive = true)
                return@withLock
            }

            val tunnelsToStart =
                when {
                    lastActiveTunnels.isNotEmpty() -> {
                        lastActiveTunnels.mapNotNull { tunnelRepository.getById(it) }
                    }

                    else -> {
                        tunnelRepository.getDefaultTunnel()?.let(::listOf) ?: emptyList()
                    }
                }

            tunnelsToStart.forEach { startTunnelInternal(it, source) }
        }

    private suspend fun stopTunnelInternal(id: Int, source: TunnelActionSource) {
        if (id == NebulaVpnService.active.value?.first) {
            directPaths.stop(id)
            rankedHome = null
            serviceManager.stopNebula()
            _actions.emit(TunnelActionEvent.Stopped(tunnelId = id, source = source))
            replaceLastActiveTunnelIds(tunnelProvider.backendStatus.value.activeTunnels.keys)
            return
        }
        ladder.stop(id)
        directPaths.stop(id)
        tunnelProvider
            .stopTunnel(id)
            .onSuccess {
                _actions.emit(TunnelActionEvent.Stopped(tunnelId = id, source = source))
                replaceLastActiveTunnelIds(
                    tunnelProvider.backendStatus.value.activeTunnels.keys - id
                )
            }
            .onFailure { _errors.emit(TunnelErrorEvent.from(it, id)) }
    }

    private suspend fun stopActiveTunnelsInternal(
        source: TunnelActionSource = TunnelActionSource.USER,
        persistLastActive: Boolean,
    ) {
        val active = tunnelProvider.backendStatus.value.activeTunnels

        active.keys.forEach { id ->
            ladder.stop(id)
            directPaths.stop(id)
            _actions.emit(TunnelActionEvent.Stopped(tunnelId = id, source = source))
        }
        NebulaVpnService.active.value?.let {
            directPaths.stop(it.first)
            rankedHome = null
            serviceManager.stopNebula()
            _actions.emit(TunnelActionEvent.Stopped(tunnelId = it.first, source = source))
        }

        tunnelProvider.stopActiveTunnels()
        if (persistLastActive) {
            replaceLastActiveTunnelIds(emptySet())
        }
    }

    private suspend fun replaceLastActiveTunnelIds(ids: Set<Int>) {
        if (ids.isEmpty()) {
            appStateRepository.clearLastActiveTunnelIds()
        } else {
            appStateRepository.setLastActiveTunnelIds(ids.toList())
        }
    }
}
