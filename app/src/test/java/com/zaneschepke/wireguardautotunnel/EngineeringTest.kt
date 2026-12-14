package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.util.network.Engineering
import com.zaneschepke.wireguardautotunnel.util.network.MeshBridge
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Directory
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Service
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.Wol
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory.HttpError
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.*
import org.junit.Test

class EngineeringTest {
    private val desktop = Service("office pc", "https://pc.internal", "web")
    private val relay = Service("wall", "https://wall.internal:8443/", "viewscreen")
    private val host = Wol("desktop")
    private val dir = Directory("10.0.0.2", false, emptyList(), listOf(desktop, relay), listOf(host),
        selfName = "zz-phone", selfLan = true)
    private val id = "0123456789abcdef0123456789abcdef"
    private val pending = """{"id":"$id","actor":"zz-phone","host":"desktop","state":"pending","expires_at":"2099-01-01T00:00:00Z"}"""

    @Test fun viewscreenChecksDesktopAndRevalidatesBothEntries() = runBlocking {
        var current = dir
        var wakes = 0
        var after = dir
        var state = "up"
        val bridge = MeshBridge("fixture", fetch = { current }, wake = { _, target ->
            assertEquals(host, target); wakes++
        }, get = { path ->
            assertEquals("/v1/mesh/bridge?service=office+pc", path)
            current = after
            """{"services":[{"name":"office pc","state":"$state"}]}"""
        })
        val client = Engineering(bridge) { _, _, _ ->
            """{"systems":[],"requests":[${pending.replace("pending", "sent")}]}"""
        }
        val url = "https://wall.internal:8443/?role=control"
        assertEquals(url, client.handoff(dir, relay, desktop))
        assertEquals(0, wakes)
        assertEquals(url, client.handoff(dir, relay, desktop, host))
        assertEquals(url, client.handoff(dir, relay, desktop, host, client.load(dir).requests.single()))
        assertEquals(1, wakes)
        val stale = client.load(dir).requests.single().copy(id = "a".repeat(32))
        assertNull(client.handoff(dir, relay, desktop, host, stale))
        assertNull(client.handoff(dir, relay, desktop, host, stale.copy(state = "pending")))
        assertEquals(1, wakes)
        for (bad in listOf("http://host", "https://u@host", "https://host/%2f", "https://host?room=x",
            "https://host/#token", "https://host:0", "https://host/?server=x")) {
            assertNull(client.controlUrl(relay.copy(url = bad)))
        }
        assertNull(client.controlUrl(desktop))
        for (changed in listOf(dir.copy(selfLan = false), dir.copy(wol = emptyList()),
            dir.copy(services = listOf(relay.copy(url = "https://other"), desktop)),
            dir.copy(services = listOf(relay, desktop.copy(url = "https://other"))))) {
            current = dir
            after = changed
            assertNull(client.handoff(dir, relay, desktop, host))
        }
        current = dir
        after = dir
        state = "down"
        assertNull(client.handoff(dir, relay, desktop))
        assertNull(withTimeoutOrNull(100) { client.handoff(dir, relay, desktop, host) })
    }

    @Test fun oldHubAndMalformedRequestsFailClosed() = runBlocking {
        var reply: String? = null
        val client = Engineering(MeshBridge("fixture", fetch = { dir })) { _, _, _ ->
            reply ?: throw HttpError(404, "old hub")
        }
        val error = runCatching { client.load(dir) }.exceptionOrNull()
        assertEquals(404, (error as HttpError).code)
        for (invalid in listOf(pending.replace(id, "bad"), pending.replace("pending", "approved"),
            pending.replace("zz-phone", "zz-phone\\nApprove"))) {
            reply = """{"systems":[],"requests":[$invalid]}"""
            assertTrue(runCatching { client.load(dir) }.isFailure)
        }
    }

    @Test fun authenticatedRequestsAndDecisions() = runBlocking {
        var current = dir
        val client = Engineering(MeshBridge("fixture", fetch = { current })) { method, path, body ->
            when ("$method $path") {
                "GET /v1/mesh/engineering" -> {
                    assertNull(body)
                    """{"systems":[{"kind":"unifi","name":"site","state":"up","detail":"OK"}],"requests":[$pending]}"""
                }
                "POST /v1/mesh/engineering/wake" -> {
                    assertEquals("""{"host":"desktop"}""", body)
                    pending
                }
                "POST /v1/mesh/admin/engineering/decision" -> {
                    val approve = body!!.contains("true")
                    assertEquals("""{"id":"$id","approve":$approve}""", body)
                    pending.replace("pending", if (approve) "sent" else "denied")
                }
                else -> error(path)
            }
        }
        val request = client.request(dir, host)
        assertEquals(request, client.load(dir).requests.single())
        assertTrue(client.load(dir).systems.isEmpty())
        current = dir.copy(selfLan = false, selfAdmin = true)
        assertTrue(runCatching { client.request(dir, host) }.isFailure)
        assertTrue(runCatching { client.decide(current, request, true) }.isFailure)
        current = current.copy(selfName = "zz-owner")
        assertEquals("OK", client.load(current).systems.single().detail)
        assertEquals("sent", client.decide(current, request, true).state)
        assertEquals("denied", client.decide(current, request, false).state)
        val expired = request.copy(expires = "2000-01-01T00:00:00Z")
        assertTrue(runCatching { client.decide(current, expired, true) }.isFailure)
        val owner = current
        current = current.copy(selfAdmin = false)
        assertTrue(client.load(current).requests.isEmpty())
        assertTrue(runCatching { client.decide(owner, request, false) }.isFailure)
    }
}
