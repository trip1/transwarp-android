package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.util.network.Astrometrics.Burst
import com.zaneschepke.wireguardautotunnel.util.network.Astrometrics
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

class AstrometricsTest {
    @Test fun lanNeedsConfirmedPrefixAndFreshRemote() {
        val lan = listOf("10.0.0.0/24", "fd00::/64")
        assertEquals("direct LAN · UDP", Astrometrics.path(true, "10.0.0.5:4242", true, null, lan))
        assertEquals("direct LAN · UDP", Astrometrics.path(true, "[fd00::2]:4242", true, null, lan))
        assertEquals("unknown", Astrometrics.path(true, "10.0.1.5:4242", true, null, lan))
        assertEquals("unknown", Astrometrics.path(false, "10.0.0.5:4242", true, null, lan))
    }

    @Test fun nebulaNeedsAnObservedPath() {
        fun path(endpoint: String) = Astrometrics.path(true, endpoint, true, null)
        assertEquals("direct WAN · UDP", path("8.8.8.8:4242"))
        assertEquals("direct WAN · UDP", path("[2606:4700:4700::1111]:4242"))
        for (value in listOf("10.0.0.5:4242", "100.64.1.2:4242", "host:1234", "8.8.8.8:8/foo", "relay invalid", "[fe80::1]:4242"))
            assertEquals("unknown", path(value))
    }

    @Test fun pathNeedsFreshEvidence() {
        val peer = "192.0.2.1:443"
        assertEquals("unknown", Astrometrics.path(false, peer, false, "HTTPS"))
        assertEquals("unknown", Astrometrics.path(true, null, true, null))
        assertEquals("relay · UDP", Astrometrics.path(true, "relay 192.0.2.1", true, null))
        assertEquals("direct · UDP", Astrometrics.path(true, peer, false, null))
        assertEquals("unknown", Astrometrics.path(true, "(none)", false, null))
        assertEquals("unknown", Astrometrics.path(true, "relay ", true, null))
        assertEquals("unknown", Astrometrics.path(true, "[::1]:443", false, null))
        assertEquals("relay · WebSocket", Astrometrics.path(true, "127.0.0.1:12345", false, "HTTPS"))
        assertEquals("unknown", Astrometrics.path(true, "127.0.0.1:12345", false, null))
    }

    @Test fun recoveryRequiresObservedTransitionsAndNewTraffic() {
        val tracker = Astrometrics.Recovery()
        fun tick(ms: Long, net: String?, rx: Long?, running: Boolean = true) =
            tracker.observe(ms, running, net, if (rx == null) emptyMap() else mapOf("peer" to rx))
        assertEquals(null, tick(100, "wifi", 10))
        assertEquals(null, tick(200, "wifi", 20))
        assertEquals(null, tick(300, null, 20))
        assertEquals(null, tick(400, null, 30))
        assertEquals(null, tick(500, "cell", 40))
        assertEquals(null, tick(600, "cell", 40))
        assertEquals(null, tick(700, "cell", 1))
        assertEquals("Network change → RX: 500 ms", tick(800, "cell", 2))
        assertEquals(null, tick(900, "cell", 3))
        assertEquals(null, tick(1000, "cell", null, false))
        assertEquals(null, tick(1200, "cell", null, false))
        assertEquals("Tunnel down → running: 400 ms", tick(1400, "cell", null))
        assertEquals(null, tick(1500, "wifi", null))
        assertEquals(null, tick(1600, "wifi", 50))
        assertEquals("Network change → RX: 200 ms", tick(1700, "wifi", 60))
    }

    @Test fun burst() {
        val replies = listOf(10.0, null, 30.0, 20.0, 20.0)
        val icmp = Burst(true, replies)
        assertEquals(20, icmp.loss)
        assertEquals(10.0, icmp.jitter)
        assertEquals(20.0, icmp.spread)
        assertEquals(null, Burst(true, listOf(1.0, null)).spread)
        assertEquals(null, Burst(false, emptyList()).failurePercent)
        assertEquals(76, icmp.score)
        assertEquals(null, Burst(false, replies).loss)
        assertEquals(null, Burst(true, listOf(1.0, null, null, null, null)).score)
        assertEquals(0, Burst(false, List(5) { null }).score)
        assertEquals(null, Burst(false, emptyList()).score)
    }
    @Test fun hubChecks() = runBlocking {
        val paths = mutableListOf<String>()
        val result = Astrometrics.run(null) { path ->
            paths += path.substringAfterLast('/')
            when {
                path.endsWith("check=1") -> """{"dns":"down","wan":"up","dns_ms":-1,"exit":false,"lan":"true"}"""
                path.endsWith("pad=1") -> """{"dns":"unknown","wan":"unknown","padding":"${"x".repeat(1152)}"}"""
                path.endsWith("bridge") -> """{"services":[{"name":"hidden","state":"up"}]}"""
                path.endsWith("directory") -> """{"self":{"name":"me"}}"""
                paths.size == 3 -> throw java.net.SocketTimeoutException()
                else -> """{"dns":"unknown","wan":"unknown","lan":true,"exit":false}"""
            }
        }
        assertEquals(listOf("diagnostics?check=1") + List(5) { "diagnostics" } +
            listOf("diagnostics?pad=1", "directory", "bridge"), paths)
        assertEquals(1, result.burst.failures)
        assertEquals(20, result.burst.failurePercent)
        assertEquals(null, result.burst.loss)
        assertEquals(true, result.padded)
        assertEquals(false, result.exit)
        assertEquals(null, result.lan)
        assertEquals(null, result.dnsMs)
        assertEquals("down", result.dns)
        assertEquals(emptyList<String>(), result.services)
        val old = Astrometrics.run({ 7.0 }) { throw MeshDirectory.HttpError(404, "") }
        assertEquals(404, old.status)
        assertEquals(0, old.burst.loss)
        assertEquals(null, Astrometrics.run(null) { throw MeshDirectory.HttpError(403, "") }.burst.score)
    }

    @Test fun unavailableAndCancelled() = runBlocking {
        val unavailable = Astrometrics.run(null) { throw MeshDirectory.HttpError(429, "") }
        assertEquals(null, unavailable.burst.score)
        assertEquals(null, unavailable.padded)
        val unreachable = Astrometrics.run(null) { throw java.net.SocketTimeoutException() }
        assertEquals(0, unreachable.burst.score)
        assertEquals(null, unreachable.burst.loss)
        val malformed = Astrometrics.run(null) { """{"dns":false,"wan":false,"padding":"x"}""" }
        assertEquals(null, malformed.burst.mean)
        assertEquals(null, malformed.padded)
        val cancelled = runCatching { Astrometrics.run(null) { throw kotlinx.coroutines.CancellationException() } }
        assertEquals(true, cancelled.exceptionOrNull() is kotlinx.coroutines.CancellationException)
    }

    @Test fun traffic() {
        val base = Astrometrics.Counters(1000, 50, 10)
        assertEquals(50L to 20L, base.copy(time = 3000, rx = 150, tx = 50).rates(base, 3000))
        assertEquals(null, base.copy(time = 2000, tx = 0).rates(base, 2000))
        assertEquals(null, base.rates(base, 1500))
        assertEquals(null, base.copy(time = 3000).rates(base, 50000))
    }
}
