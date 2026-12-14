package com.zaneschepke.wireguardautotunnel.ui.screens.tunnels.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.produceState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import chat.warpsignal.nebmobile.Nebmobile
import com.zaneschepke.wireguardautotunnel.util.network.Nebula
import com.zaneschepke.wireguardautotunnel.util.network.NetworkUtils
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.koin.compose.koinInject

@Composable
internal fun liveClock(): Long {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    return produceState(System.currentTimeMillis(), lifecycle) {
        lifecycle.pollClock { value = System.currentTimeMillis() }
    }.value
}

internal suspend fun Lifecycle.pollClock(tick: () -> Unit) = repeatOnLifecycle(Lifecycle.State.RESUMED) {
    while (true) {
        tick()
        delay(1.seconds)
    }
}

@Composable
internal fun peerRtts(hosts: List<String>, nebula: Boolean, battery: Boolean = false): Map<String, Double?> {
    if (hosts.isEmpty()) return emptyMap()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val networkUtils: NetworkUtils = koinInject()
    return produceState(emptyMap<String, Double?>(), lifecycle, hosts, nebula, battery) {
        lifecycle.pollPeers(hosts, battery, ping = { host ->
            if (nebula) { // The app bypasses its own VPN; use the engine.
                withContext(Nebula.dispatcher) {
                    runCatching { Nebmobile.ping(host, Nebula.PING_TIMEOUT_MS).toDouble() }.getOrNull()
                }?.takeIf { it >= 0 }
            } else runCatching { networkUtils.pingWithStats(host, 1) }.getOrNull()?.takeIf { it.isReachable }?.rttAvg
        }) { value = it }
    }.value
}

internal suspend fun Lifecycle.pollPeers(
    hosts: List<String>, battery: Boolean, ping: suspend (String) -> Double?, publish: (Map<String, Double?>) -> Unit,
) = repeatOnLifecycle(Lifecycle.State.RESUMED) {
    val samples = mutableMapOf<String, Double?>()
    publish(emptyMap())
    while (true) {
        for (host in hosts) {
            samples[host] = ping(host)
            ensureActive() // A failed or cancelled ICMP probe can return null.
            publish(samples.toMap())
        }
        delay(if (battery) 60.seconds else 10.seconds)
    }
}
