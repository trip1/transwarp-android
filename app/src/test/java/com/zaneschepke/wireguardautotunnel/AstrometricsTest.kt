package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.util.network.Astrometrics.Burst
import com.zaneschepke.wireguardautotunnel.util.network.Astrometrics
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

class AstrometricsTest {
    @Test fun burst() {
        val replies = listOf(10.0, null, 30.0, 20.0, 20.0)
        val icmp = Burst(true, replies)
        assertEquals(20, icmp.loss)
        assertEquals(10.0, icmp.jitter)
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
