package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import com.zaneschepke.wireguardautotunnel.util.network.MeshBridge
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

class MeshDirectoryTest {
    private val json = """
        {"self":{"name":"zz-emu","mesh_ip":"10.89.200.5","expires_at":null,"peers":true,"exit":false,"lan":true},
         "devices":[
          {"name":"pi-5-1","mesh_ip":"10.89.0.1","kind":"node","online":true,"public_key":"N","endpoint":""},
          {"name":"zz-emu","mesh_ip":"10.89.200.5","kind":"client","online":true,"public_key":"S","endpoint":"1.1.1.1:5"},
          {"name":"laptop","mesh_ip":"10.89.200.6","kind":"client","online":true,"public_key":"L","endpoint":"2.2.2.2:51820"},
          {"name":"relay","mesh_ip":"10.89.200.7","kind":"client","online":true,"public_key":"R","endpoint":""},
          {"name":"off","mesh_ip":"10.89.200.8","kind":"client","online":false,"public_key":"O","endpoint":"3.3.3.3:1"}]}
    """

    @Test
    fun directPeersOnlyForOnlineClientsWithEndpoint() {
        val dir = MeshDirectory.parse(json)
        val peers = MeshDirectory.directPeers(dir, onRelay = false, failed = emptyMap(), now = 0)
        assertEquals(listOf("L"), peers.map { it.publicKey })
        assertEquals("10.89.200.6/32", peers[0].allowedIPs)
        assertEquals("2.2.2.2:51820", peers[0].endpoint)
        assertEquals("25", peers[0].persistentKeepalive)
        // never while on the WebSocket relay
        assertEquals(emptyList<String>(), MeshDirectory.directPeers(dir, true, emptyMap(), 0).map { it.publicKey })
        // failed endpoint: skipped for 5 min, retried after, or at once when the endpoint changes
        val failed = mapOf("L" to ("2.2.2.2:51820" to 1_000L))
        assertEquals(0, MeshDirectory.directPeers(dir, false, failed, 1_000L + MeshDirectory.RETRY_MS - 1).size)
        assertEquals(1, MeshDirectory.directPeers(dir, false, failed, 1_000L + MeshDirectory.RETRY_MS).size)
        assertEquals(1, MeshDirectory.directPeers(dir, false, mapOf("L" to ("9.9.9.9:1" to 1_000L)), 1_001L).size)
        // self not a peers client: nothing
        assertEquals(0, MeshDirectory.directPeers(dir.copy(selfPeers = false), false, emptyMap(), 0).size)
    }

    @Test
    fun parsesServicesWolAndAddresses() {
        val d = MeshDirectory.parse("""
            {"self":{"mesh_ip":"10.90.200.7","admin":true},
             "devices":[{"name":"ws","mesh_ip":"10.89.200.9","kind":"client","addresses":["fd00::9/128","10.89.200.9/32"]},
                        {"name":"neb","mesh_ip":"10.90.200.8","kind":"nebula","ip6":"fdee::8"}],
             "services":[{"name":"Grafana","url":"http://grafana.mesh:3000","kind":"app"},{"name":"bad","url":"javascript:x"}],
             "wol":[{"name":"nas"}]}
        """)
        assertEquals(listOf(MeshDirectory.Service("Grafana", "http://grafana.mesh:3000", "app")), d.services)
        assertEquals(listOf(MeshDirectory.Wol("nas")), d.wol)
        assertEquals(true, d.selfAdmin)
        assertEquals(false, MeshDirectory.parse(json).selfAdmin)
        // protocol-agnostic Beam target: v4 first, prefix stripped; old hubs fall back to mesh_ip + ip6
        assertEquals("10.89.200.9", d.devices[0].reachable)
        assertEquals(listOf("10.90.200.8", "fdee::8"), d.devices[1].addresses)
        assertEquals(0, MeshDirectory.parse(json).services.size)
    }

    @Test
    fun onlyWebLinksWithAnUnambiguousHostCanLaunch() {
        val links = listOf("https://nas.lan:8443/a?q=1", "httpx://nas", "http:opaque", "https:///missing",
            "https://user:pass@nas", "http://nas:0", "http://nas:65536", "intent://evil", "http://nas:")
        val entries = links.joinToString { """{"name":"nas","url":"$it"}""" }
        assertEquals(listOf(links.first()), MeshDirectory.parse("""{"services":[$entries]}""").services.map { it.url })
    }

    @Test
    fun bridgeOnlyReportsVisibleServicesAndAdminMetrics() {
        val dir = MeshDirectory.parse("""{"services":[{"name":"nas","url":"https://box.lan:8443/photos"}]}""")
        val body = """{"services":[{"name":"nas","state":"up","latency_ms":0},{"name":"hidden","state":"down"}],
            "host":{"cpu_percent":23.5,"mem_total_bytes":9000000000,"disk_used_bytes":-1}}"""
        val stats = MeshBridge.parse(body, dir)
        assertEquals(setOf("nas"), stats.services.keys)
        assertEquals("box.lan", dir.services.single().hostname)
        assertEquals(0L, stats.services["nas"]?.latency)
        assertEquals(null, stats.host)
        val host = MeshBridge.parse(body, dir.copy(selfAdmin = true)).host!!
        assertEquals(23.5, host.cpu)
        assertEquals(9000000000L, host.memTotal)
        assertEquals(null, host.memUsed)
        assertEquals(null, host.diskUsed)
    }

    @Test
    fun wakeRequiresLanAndFreshUnchangedRegistrationEvenAfterReadiness() = runBlocking {
        val dir = MeshDirectory.parse("""{"self":{"lan":true},"services":[{"name":"A&B","url":"https://nas"}],
            "wol":[{"name":"box"}]}""")
        val service = dir.services.single()
        val wol = dir.wol.single()
        var current = dir
        var wakes = 0
        var response = """{"services":[{"name":"A&B","state":"up"}]}"""
        var revoke = false
        val client = MeshBridge("fixture", fetch = { current }, wake = { _, w -> assertEquals(wol, w); wakes++ },
            get = { path ->
                assertEquals("/v1/mesh/bridge?service=A%26B", path)
                if (revoke) current = dir.copy(services = emptyList())
                response
            })
        assertEquals(true, client.ready(service, null) {}) // ordinary open never depends on Bridge
        assertEquals(0, wakes)
        for (denied in listOf(dir.copy(selfLan = false), dir.copy(wol = emptyList()), dir.copy(services = emptyList()))) {
            current = denied
            assertEquals(false, client.ready(service, wol) {})
        }
        assertEquals(0, wakes)
        current = dir
        assertEquals(true, client.ready(service, wol) {})
        assertEquals(1, wakes)
        revoke = true
        assertEquals(false, client.ready(service, wol) {})
        current = dir
        revoke = false
        response = """{"services":[{"name":"other","state":"up"}]}"""
        assertEquals(false, client.ready(service, wol) {})
        response = """{"services":[{"name":"A&B","state":"down"}]}"""
        assertEquals(null, kotlinx.coroutines.withTimeoutOrNull(100) { client.ready(service, wol) {} })
    }

    @Test
    fun localOptionsOnlyResolveAgainstVisibleNamesOnThisHub() {
        val dir = MeshDirectory.parse("""{"self":{"lan":true},"services":[{"name":"photos","url":"https://nas/?token=abc"}],
            "wol":[{"name":"server"}]}""")
        val options = MeshBridge.Options(true, "Media", MeshBridge.id("server"))
        val saved = mapOf(MeshBridge.id("photos") to options)
        val json = kotlinx.serialization.json.Json.encodeToString(saved)
        assertEquals(false, listOf("photos", "https", "token", "server").any { it in json })
        assertEquals(dir.wol.single(), options.host(dir))
        assertEquals(null, options.host(dir.copy(selfLan = false)))
        assertEquals(null, options.host(dir.copy(wol = emptyList())))
        assertEquals(false, MeshBridge.id("keyA") == MeshBridge.id("keyB"))
    }

    @Test
    fun olderHubStillOpensFreshLinksAndNeverWakesOnLoad() = runBlocking {
        val dir = MeshDirectory.parse("""{"services":[{"name":"media","url":"https://video.lan"}]}""")
        val client = MeshBridge("fixture", fetch = { dir }, wake = { _, _ -> error("unexpected wake") },
            get = { path -> assertEquals("/v1/mesh/bridge", path); error("HTTP 404") })
        val fresh = client.directory()
        assertEquals(null, client.dashboard(fresh))
        assertEquals(true, client.ready(fresh.services.single(), null) {})
        assertEquals(false, client.ready(fresh.services.single().copy(url = "https://old.lan"), null) {})
    }

    @Test
    fun pathClassification() {
        val names = mapOf("10.90.0.2" to "mini-1")
        assertEquals(MeshDirectory.PathKind.RELAYED to "mini-1", MeshDirectory.pathOf("relay 10.90.0.2", false, names))
        assertEquals(MeshDirectory.PathKind.RELAYED to "10.90.0.9", MeshDirectory.pathOf("relay 10.90.0.9", false, names))
        assertEquals(MeshDirectory.PathKind.DIRECT to null, MeshDirectory.pathOf("192.168.1.5:4242", false, names))
        assertEquals(MeshDirectory.PathKind.LIGHTHOUSE to null, MeshDirectory.pathOf("1.2.3.4:4242", true, names))
        assertEquals(MeshDirectory.PathKind.UNKNOWN to null, MeshDirectory.pathOf(null, false, names))
        assertEquals(80.0, MeshDirectory.mbps(10_000_000, 1.0), 1e-9)
    }
}
