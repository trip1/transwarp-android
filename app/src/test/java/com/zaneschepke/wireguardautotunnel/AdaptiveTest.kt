package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.util.network.*
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.Assert.*
import org.junit.Test

class AdaptiveTest {

    private val key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val hubKey = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val nodeKey = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
    // gofire clientConfig: nodes need not be hub-first. The non-hub /32 isn't in self.routing.
    private val conf = """
        [Interface]
        Address = 10.89.200.1/32
        DNS = 10.89.0.1
        # Transwarp-Name = wg
        # Transwarp-Endpoints = 192.0.2.1:51820, 192.0.2.1:443

        [Peer]
        # Name = node
        PublicKey = $nodeKey
        Endpoint = 192.0.2.2:51820
        AllowedIPs = 10.89.0.2/32
        PersistentKeepalive = 25

        [Peer]
        # Name = hub
        PublicKey = $hubKey
        Endpoint = 192.0.2.1:51820
        AllowedIPs = 10.89.0.1/32, 192.168.2.0/24
        PersistentKeepalive = 25
    """.trimIndent()
    private fun wire(raw: String) = TunnelConfig(1, "Wire", quickConfig = com.wgtunnel.parser.Config.parseQuickString(
        MeshEnroll.hoistPeerNames(MeshEnroll.insertPrivateKey(raw, key))).asQuickString())
    private val wg = wire(conf)
    private val expiry = "2099-01-01T00:00:00Z"
    // nebulaProfile: group client, no custom rules, WG-side DNS through the Nebula primary.
    private val profile = Nebula.parse("""{"ip":"10.90.200.2/16","ip6":"fdee:6e65:6275:6c61::c8:2/64",
        "ca_pem":"fixture-ca","cert_pem":"fixture-cert","role":"client","listen_port":4242,"dns":"10.89.0.1",
        "lighthouses":[{"name":"hub","ip":"10.90.0.1","endpoints":["192.0.2.1:4242","192.168.2.1:4242"]},
        {"name":"node","ip":"10.90.0.2","endpoints":["192.0.2.2:4242"]}],"relays":["10.90.0.1","10.90.0.2"],
        "preferred_ranges":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],
        "routes":[{"cidr":"10.89.0.0/16","via":"10.90.0.1"},{"cidr":"192.168.2.0/24","via":"10.90.0.1"}],
        "firewall_inbound":[{"host":"any","port":"any","proto":"any"}]}""")
    private val neb = TunnelConfig(2, "Neb", quickConfig = MeshEnroll.nebulaPlaceholder(key, profile.ip, "neb", expiry),
        nebulaProfile = Nebula.encode(profile))
    private fun directory(name: String, ip: String, peers: Boolean, expires: String, mesh: String) = """{
        "self":{"shields":true,"name":"$name","mesh_ip":"$ip","expires_at":$expires,"peers":$peers,
        "exit":false,"lan":true,"admin":false,"endpoint":"192.0.2.7:42100",
        "routing":{"mesh_routes":[$mesh],"lan_routes":["192.168.2.0/24"],"filtered_dns":"192.168.2.53"}},
        "devices":[{"name":"hub","mesh_ip":"10.89.0.1","kind":"node","online":true,"public_key":"$hubKey","endpoint":""},
        {"name":"node","mesh_ip":"10.89.0.2","kind":"node","online":false,"public_key":"$nodeKey","endpoint":""}],
        "services":[{"name":"nas","url":"https://nas.lan","kind":"web","source":"manual"}],"wol":[]}"""
    private val raw = directory("wg", "10.89.200.1", false, "null", "\"10.89.0.1/32\"")
    private val dir = MeshDirectory.parse(raw)
    private val nd = MeshDirectory.parse(directory("neb", "10.90.200.2", true, "\"$expiry\"", "\"10.89.0.0/16\""))
    private fun grant(t: TunnelConfig, d: MeshDirectory.Directory) = Selection.from(t, Mode.AWAY, d)
    private val g = grant(wg, dir)
    private val n = grant(neb, nd)
    private val lock = Mutex()
    private val session = Adaptive()
    private val starts = mutableListOf<Int>()
    private suspend fun start(first: TunnelConfig = wg, second: TunnelConfig = neb, other: Selection = n,
        active: Boolean = false, now: Long = 101, accept: Boolean = true) = session.start(lock, first, second,
        Workload.Interactive, { !active }, { if (it == wg) g else other }, { now }) { chosen, plan ->
        assertTrue(lock.isLocked)
        assertEquals(Mode.AWAY, plan.mode)
        starts += chosen.id
        accept
    }

    @Test fun gatedStartNeverPreemptsOrRetries() = runBlocking {
        session.record(wg, g, dir, a, 100)
        session.record(neb, n, nd, b, 100)
        lock.lock()
        start()
        lock.unlock()
        start(active = true)
        start(now = 900101)
        start(other = n.copy(lan = false))
        start(second = neb.copy(nebulaProfile = Nebula.encode(profile.copy(caPem = "other"))))
        start(second = neb.copy(isExitNode = true))
        assertTrue(starts.isEmpty())
        start(accept = false)
        assertEquals(listOf(2), starts)
        start()
        session.record(wg, g, dir, b, 101)
        start()
        assertEquals(listOf(2, 2, 2), starts)
        session.clear()
        start()
        assertEquals(3, starts.size)
    }

    @Test fun losingUnderlayBeforeDispatchInvalidatesBothObservations() = runBlocking {
        session.record(wg, g, dir, a, 100)
        session.record(neb, n, nd, b, 100)
        var checks = 0
        session.start(lock, wg, neb, Workload.Interactive, {
            if (++checks == 2) session.clear()
            true
        }, { if (it.isNebula) n else g }, { 101 }) { t, _ -> starts += t.id; true }
        assertTrue(starts.isEmpty())
    }

    @Test fun currentHubRequiresEveryBooleanAndExpiryEvidence() {
        assertTrue(dir.ordinary())
        assertTrue(nd.ordinary())
        for (field in listOf("\"shields\":true", "\"admin\":false", "\"lan\":true", "\"peers\":false", "\"exit\":false", "\"expires_at\":null")) {
            assertFalse(field, MeshDirectory.parse(raw.replace("$field,", "")).ordinary())
            assertFalse(field, MeshDirectory.parse(raw.replace(field, field.substringBefore(':') + ":\"false\"")).ordinary())
        }
        assertFalse(MeshDirectory.parse(raw.replace("\"shields\":true", "\"shields\":false")).ordinary())
    }

    @Test fun currentHubStartsBothWithoutMovingAnyNodePin() = runBlocking {
        val plan = g.plan(wg, false, emptyList())
        assertNull(plan.gateway)
        assertEquals(wg.getConfig().peers, plan.wireGuard(wg.getRunConfig()).peers)
        assertEquals(profile.routes, n.plan(neb, false, emptyList()).nebula!!.routes)
        assertTrue(session.record(wg, g, dir, a, 100))
        assertTrue(session.record(neb, n, nd, b, 100))
        start()
        session.record(wg, g, dir, b, 101)
        session.record(neb, n, nd, Reading(70.0, 5.0, 0.0), 101)
        start()
        assertEquals(listOf(2, 1), starts)
        val wrong = dir.copy(devices = dir.devices.take(1))
        assertTrue(runCatching { grant(wg, wrong).plan(wg, false, emptyList()) }.isFailure)
        assertTrue(runCatching { g.copy(failover = true).plan(wg, false, emptyList()) }.isFailure)
    }

    @Test fun conflictingHubNamesAndMatchingHostsAreNotEnough() = runBlocking {
        val named = wire(conf.replace("Name = hub", "Name = wrong"))
        session.record(named, g, dir, a, 100)
        session.record(neb, n, nd, b, 100)
        session.start(lock, named, neb, Workload.Balanced, { true }, { if (it.isNebula) n else g }, { 101 }) { t, _ ->
            starts += t.id
            true
        }
        assertTrue(starts.isEmpty())
    }

    @Test fun incompatibleOverlayAndRulesNeverDispatch() = runBlocking {
        session.record(wg, g, dir, a, 100)
        val alternate = "10.90.0.9"
        for (p in listOf(profile.copy(firewallInbound = emptyList()),
            Nebula.parse(Nebula.encode(profile).replace("\"proto\":\"any\"", "\"proto\":\"icmp\"")),
            profile.copy(lighthouses = listOf(profile.lighthouses.first().copy(ip = alternate)),
                routes = profile.routes.map { it.copy(via = alternate) }))) {
            val t = neb.copy(nebulaProfile = Nebula.encode(p))
            session.record(t, n, nd, b, 100)
            start(second = t)
        }
        session.record(neb, n, nd.copy(devices = listOf(nd.devices.first().copy(publicKey = nodeKey))), b, 100)
        start()
        assertTrue(starts.isEmpty())
    }

    @Test fun peeringGrantMustAgreeWithHubRoutes() {
        val mesh = "10.89.0.1/32, 10.89.200.0/21, 10.90.0.0/16"
        val t = wire(conf.replace("10.89.0.1/32", mesh))
        val d = MeshDirectory.parse(directory("wg", "10.89.200.1", true, "null", mesh.split(", ").joinToString { "\"$it\"" }))
        val saved = grant(t, d)
        assertEquals(t.getConfig().peers, saved.plan(t, false, emptyList()).wireGuard(t.getRunConfig()).peers)
        assertTrue(session.record(t, saved, d, a, 100))
        assertFalse(session.record(t, saved, d.copy(selfPeers = false), a, 100))
    }

    @Test fun restrictionsAndDifferentHubAreNotAlternatives() = runBlocking {
        session.record(wg, g, dir, a, 100)
        for (d in listOf(nd.copy(profile = "officer"), nd.copy(grants = listOf("nas")), nd.copy(profile = "guest"), nd.copy(selfAdmin = true),
            nd.copy(selfExit = true), nd.copy(routing = nd.routing!!.copy(lan = listOf("192.168.2.0/25"))))) {
            val other = grant(neb, d)
            session.record(neb, other, d, b, 100)
            start(other = other)
        }
        val different = neb.copy(nebulaProfile = Nebula.encode(profile.copy(lighthouses = listOf(
            Nebula.Lighthouse("other", "10.90.0.1", listOf("192.0.2.2:4242"))))))
        session.record(different, n, nd, b, 100)
        start(second = different)
        assertTrue(starts.isEmpty())
    }

    private val a = Reading(30.0, 5.0, 0.0, 100.0)
    private val b = Reading(24.0, 4.0, 0.0, 120.0)

    @Test fun malformedOrRestrictedDirectoryCannotMasqueradeAsLegacy() {
        for (field in listOf("\"service_grants\":true", "\"exit\":\"true\"", "\"admin\":1", "\"expires_at\":\"invalid\"")) {
            assertFalse(MeshDirectory.parse("""{"self":{"lan":true,$field}}""").ordinary())
        }
    }

    @Test fun diagnosticsCarryOnlyTheObservedDirectory() = runBlocking {
        val report = Astrometrics.run(null) { path ->
            if (path.endsWith("directory")) """{"self":{"name":"wg","lan":true,"expires_at":"2000-01-01T00:00:00Z"}}"""
            else """{"dns":"up","wan":"up","lan":true,"exit":false}"""
        }
        assertNotNull(Reading.http(report.burst))
        assertEquals("wg", report.directory?.selfName)
        assertFalse(report.directory!!.ordinary())
        assertNull(Astrometrics.run(null) { throw MeshDirectory.HttpError(403, "") }.directory)
    }

    @Test fun noComparisonKeepsExplicitFirstAndNeverUsesExpiredGrant() = runBlocking {
        session.record(wg, g, dir, null, 100)
        session.record(neb, n, nd, b, 100)
        start(other = n.copy(at = 0))
        start(other = n.copy(mode = Mode.HOME))
        start(other = n.copy(failover = true))
        assertTrue(starts.isEmpty())
        assertTrue(start().contains("insufficient"))
        assertEquals(listOf(1), starts)
    }

    @Test fun contractVectors() {
        assertFalse(Workload.Interactive.switch(a, b.copy(mean = 25.0)))
        assertTrue(Workload.Interactive.switch(a, b))
        assertFalse(Workload.Balanced.switch(Reading(20.0, 1.0, 0.0), Reading(10.0, 0.0, 5.0)))
        assertTrue(Workload.Bulk.switch(a, b))
        assertFalse(Workload.Bulk.switch(a, b.copy(failures = 5.1)))
        assertFalse(Workload.Bulk.switch(a, b.copy(download = null)))
        assertFalse(Workload.Bulk.switch(a.copy(download = 1.0), b.copy(download = 5.0)))
        for (bad in listOf(-1.0, Double.NaN, Double.POSITIVE_INFINITY)) {
            assertFalse(Workload.Interactive.switch(a.copy(mean = bad), b))
            assertFalse(Workload.Bulk.switch(a, b.copy(download = bad)))
        }
        assertNull(Reading.http(Astrometrics.Burst(true, listOf(1.0, 2.0))))
        assertNull(Reading.http(Astrometrics.Burst(false, listOf(1.0, null))))
        assertEquals(Reading(20.0, 10.0, 20.0), Reading.http(Astrometrics.Burst(false, listOf(10.0, 20.0, null, 30.0, 20.0))))
    }
}
