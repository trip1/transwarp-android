package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import com.zaneschepke.wireguardautotunnel.util.network.Nebula
import com.zaneschepke.wireguardautotunnel.util.network.Selection
import com.zaneschepke.wireguardautotunnel.util.network.Mode
import com.zaneschepke.wireguardautotunnel.util.network.GatewayWatch
import com.zaneschepke.wireguardautotunnel.util.network.smartPlan
import com.zaneschepke.wireguardautotunnel.domain.model.DnsSettings
import com.zaneschepke.wireguardautotunnel.util.extensions.toTunnelDnsConfigOrNull
import org.junit.Assert.*
import org.junit.Test

class SmartRoutingTest {
    private val wg = TunnelConfig(name = "fixture", quickConfig = """
        # Transwarp-Name = phone
        [Interface]
        PrivateKey = ${java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })}
        Address = 10.89.200.5/32
        DNS = 10.89.0.1
        [Peer]
        PublicKey = ${java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 2 })}
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = 192.0.2.1:51820
        PersistentKeepalive = 25
    """.trimIndent())
    private val dir = MeshDirectory.parse("""{"self":{"name":"phone","mesh_ip":"10.89.200.5","lan":true,"exit":true,
        "routing":{"mesh_routes":["10.89.0.0/16"],"lan_routes":["192.168.2.0/24"],"filtered_dns":"192.168.2.53"}}}""")

    private val pair = wg.copy(quickConfig = wg.quickConfig.replace("0.0.0.0/0, ::/0", "10.89.0.0/16, 192.168.2.0/24") + """

        [Peer]
        PublicKey = ${java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 3 })}
        AllowedIPs = 10.89.0.2/32
        Endpoint = 192.0.2.2:51820
    """.trimIndent().let { "\n$it" })

    private val siteRow = """{"name":"zz-cabin","router":"zz-travel","cidr":"192.168.77.0/24","dns":"192.168.77.1",
        "domain":"zz-cabin.home.arpa","online":true,"rx_bytes":12,"tx_bytes":45}"""
    private fun directory(row: String) = MeshDirectory.parse("""{"self":{"name":"zz-phone","mesh_ip":"10.89.200.5","lan":true,
        "routing":{"mesh_routes":["10.89.0.0/16"],"lan_routes":["192.168.2.0/24"]}},"sites":[$row]}""")

    @Test fun siteDirectoryRejectsMalformedApprovals() {
        val site = directory(siteRow).sites.single()
        assertEquals(true, site.online)
        assertEquals(12L, site.rx)
        assertTrue(dir.sites.isEmpty())
        for ((a,b) in listOf("zz-travel" to "bad.name", "192.168.77.0" to "192.168.77.1", "192.168" to "8.8",
            "192.168.77.1" to "192.168.78.1", "home.arpa" to "test", "true" to "\"true\"", ":12" to ":-1", ":45" to ":1.2"))
            assertTrue(directory(siteRow.replace(a,b)).sites.isEmpty())
    }

    @Test fun expiredOrRestrictedCallersAndAmbiguousRowsGetNoSites() {
        fun read(extra: String) = MeshDirectory.parse("""{"self":{"name":"zz-phone","mesh_ip":"10.89.200.5","lan":true,$extra},"sites":[$siteRow]}""")
        for (extra in listOf("\"profile\":\"guest\"", "\"service_grants\":true", "\"service_grants\":[\"zz-nas\"]",
            "\"expires_at\":\"2000-01-01T00:00:00Z\"")) assertTrue(read(extra).sites.isEmpty())
        assertTrue(directory("$siteRow,$siteRow").sites.isEmpty())
        assertTrue(directory(siteRow.replace("{", "{\"endpoint\":\"zz-local\", ")).sites.isEmpty())
        assertNull(directory("""{"name":"zz-site","router":"zz-router","cidr":"172.31.8.0/24"}""").sites.single().online)
    }

    @Test fun sitesNeedFreshExplicitAwayConsentOnPrimary() {
        val t = wg.copy(quickConfig = wg.quickConfig.replace("phone", "zz-phone")
            .replace("0.0.0.0/0, ::/0", "10.89.0.0/16, 192.168.2.0/24"))
        val rows = siteRow + "," + siteRow.replace("cabin", "camp").replace(".77.", ".78.")
        val d = directory(rows)
        val selected = d.sites.map { it.approval }
        val saved = Selection.from(t, Mode.AWAY, d, 1000)
        val local = listOf("172.20.0.0/16", "0.0.0.0/0")
        assertFalse(saved.plan(t, false, local, 1100).routes.contains(selected.first().cidr))
        fun activate(fresh: MeshDirectory.Directory? = d, visited: List<String> = local, s: Selection = saved, now: Long = 1100) =
            s.plan(t, false, visited, now, selected, fresh)
        val run = activate(directory(rows.replace(":12", ":20")))
            .wireGuard(t.getRunConfig())
        assertEquals("10.89.0.0/16, 192.168.2.0/24, 192.168.77.0/24, 192.168.78.0/24", run.peers.single().allowedIPs)
        assertEquals("10.89.0.1", run.`interface`.dns)
        for (bad in listOf(null, dir, d.copy(selfLan = false), d.copy(grants = listOf("zz-app")),
            d.copy(sites = d.sites + d.sites.first().copy(name = "zz-other", cidr = "192.168.77.128/25")),
            d.copy(sites = d.sites.map { it.copy(router = "zz-phone") }), d.copy(sites = d.sites.reversed().drop(1))))
            assertTrue(runCatching { activate(bad) }.isFailure)
        for (bad in listOf("192.168.77.5/32", "192.168.77.128/25", "192.168.0.0/16"))
            assertTrue(runCatching { activate(visited = listOf(bad)) }.isFailure)
        for (bad in listOf(saved.copy(failover = true), saved.copy(mode = Mode.HOME), saved.copy(at = 0)))
            assertTrue(runCatching { activate(s = bad) }.isFailure)
        assertTrue(runCatching { activate(now = 601001) }.isFailure)
        for (row in listOf(siteRow.replace(".77.", ".2."), siteRow.replace("192.168.77", "10.89.1"),
            siteRow.replace("zz-travel", "zz-phone"))) {
            val conflict = directory(row)
            assertTrue(runCatching { saved.plan(t, false, local, 1100, conflict.sites.map { it.approval }, conflict) }.isFailure)
        }
    }

    @Test fun discoveryCannotRedirectHubToDirectPeers() {
        val devices = listOf("10.89.0.1", "10.89.200.7", "10.89.200.8, 10.89.0.1").mapIndexed { index, ip ->
            MeshDirectory.Device("zz-$index", ip, "client", true, "zz-$index", "192.0.2.1:51820")
        }
        val d = dir.copy(selfPeers = true, devices = devices)
        val peers = MeshDirectory.directPeers(d, false, emptyMap(), 0, "10.89.0.1", setOf("zz-1"))
        assertTrue(peers.isEmpty())
    }

    @Test fun standbyNeverGetsSiteOrDns() {
        val t = pair.copy(quickConfig = pair.quickConfig.replace("phone", "zz-phone"))
        val d = directory(siteRow)
        val choice = Selection.from(t, Mode.AWAY, d)
        val plan = choice.plan(t, false, listOf("172.16.1.0/24"), sites = d.sites.map { it.approval }, approval = d)
        val config = plan.wireGuard(t.getRunConfig())
        assertEquals(listOf("10.89.0.0/16, 192.168.2.0/24, 192.168.77.0/24", "10.89.0.2/32"), config.peers.map { it.allowedIPs })
        val dns = DnsSettings().meshPreset().toTunnelDnsConfigOrNull(config)!!
        assertEquals(listOf("10.89.0.1:53"), dns.upstream)
        assertTrue("home.arpa" in dns.localSuffixes.orEmpty())
        assertEquals(com.wgtunnel.backend.model.dns.DnsSplitMode.TUNNEL, dns.splitMode)
        assertFalse(kotlinx.serialization.json.Json.encodeToString(choice).contains("zz-cabin"))
    }

    @Test fun siteRatesTrackRouterSamplesAndResets() {
        val first = directory(siteRow).copy(sampledAt = 1000)
        val next = directory(siteRow.replace(":12", ":72").replace(":45", ":30")).copy(sampledAt = 31000)
        assertEquals(2L to null, next.rates(first, next.sites.single()))
        assertEquals(null to null, next.rates(next, next.sites.single()))
        assertEquals(null to null, next.rates(first, next.sites.single().copy(router = "zz-new")))
    }

    @Test fun pinnedPairCanSelectAway() {
        val choice = Selection.from(pair, Mode.AWAY, dir)
        assertNotEquals(choice.identity, Selection.from(wg, Mode.AWAY, dir).identity)
        val disabled = choice.plan(pair, false, emptyList())
        assertNull(disabled.gateway)
        assertEquals(pair.getConfig().peers, disabled.wireGuard(pair.getRunConfig()).peers)
    }

    @Test fun gatewayProbesAndRollback() {
        val saved = Selection.from(pair, Mode.AWAY, dir).copy(failover = true)
        val plan = saved.plan(pair, false, emptyList())
        val gateway = plan.gateway!!
        val run = plan.wireGuard(pair.getRunConfig())
        val watch = GatewayWatch(gateway)
        val primary = """{"role":"primary","primary":"10.89.0.1","standby":"10.89.0.2","client":"10.89.200.5",
            "lan_routes":["192.168.2.0/24"],"policy":"${"a".repeat(64)}","ready":true}"""
        val standby = primary.replace("role\":\"primary", "role\":\"standby")
        val down = primary.replace("true", "false")
        var now = 0L
        val calls = mutableListOf<String>()
        fun tick(p: String? = primary, s: String? = standby): String? {
            now += 10_000
            calls.clear()
            watch.poll(now) { ip ->
                calls.add(ip)
                val reply = if (ip == gateway.primary) p else s
                if (reply == "denied") throw MeshDirectory.HttpError(403, "denied")
                reply ?: throw java.net.SocketTimeoutException()
            }
            return watch.standby
        }
        repeat(3) { assertNull(tick(down)) }
        assertNull(tick())
        assertEquals(listOf("10.89.0.1", "10.89.0.2"), calls)
        repeat(2) { assertNull(tick(null)) }
        assertNull(tick())
        fun fail() {
            assertNull(tick())
            assertNull(tick(null))
            assertNull(tick(down))
            assertEquals("10.89.0.2", tick(null))
        }
        fail()
        val switched = gateway.peers(run.peers, watch.standby)
        assertEquals(listOf("10.89.0.0/16", "10.89.0.2/32, 192.168.2.0/24"), switched.map { it.allowedIPs })
        repeat(2) { assertNotNull(tick()) }
        assertNotNull(tick(null))
        repeat(2) { assertNotNull(tick()) }
        assertNull(tick())
        assertEquals(run.peers, gateway.peers(switched, watch.standby))
        for (bad in listOf(null, "denied", "{}", standby.replace("true", "false"), standby.replace("aa", "bb"))) {
            fail()
            assertNull(tick(null, bad))
            repeat(3) { assertNull(tick(null)) }
        }
        fail()
        now += 60_000
        assertNull(tick(null))
        for (bad in listOf("denied", primary.replace("aa", "bb"), primary.replace(".5\"", ".6\""),
            primary.replace("10.89.0.2", "10.89.0.9"), primary.replace("192.168.2.0/24", "0.0.0.0/0"))) {
            fail()
            assertNull(tick(bad))
            assertEquals(listOf(gateway.primary), calls)
        }
        fail()
        repeat(30) { tick(null) }
        assertNull(watch.standby)
        assertFalse(kotlinx.serialization.json.Json.encodeToString(saved).contains("policy"))
    }

    @Test fun gatewayRejectsUnapprovedRoutesAndPreservesNebulaDns() {
        fun refused(t: TunnelConfig = pair, d: MeshDirectory.Directory = dir, mode: Mode = Mode.AWAY) =
            assertTrue(runCatching { t.smartPlan(mode, d, failover = true) }.isFailure)
        refused(wg)
        refused(d = dir.copy(selfLan = false))
        refused(mode = Mode.HOME)
        refused(mode = Mode.FULL)
        for (bad in listOf("10.89.0.1/32", "10.89.200.5/32", "8.8.8.8/32", "10.89.0.0/24"))
            refused(pair.copy(quickConfig = pair.quickConfig.replace("10.89.0.2/32", bad)))
        val profile = Nebula.Profile("10.89.200.5/16", "ca", "cert", dns = "10.89.0.1",
            lighthouses = listOf(Nebula.Lighthouse(ip = "10.89.0.1"), Nebula.Lighthouse(ip = "10.89.0.2")),
            routes = listOf(Nebula.Route("192.168.2.0/24", "10.89.0.1"), Nebula.Route("0.0.0.0/0", "10.89.0.1")))
        val neb = wg.copy(nebulaProfile = Nebula.encode(profile))
        refused(neb.copy(nebulaProfile = Nebula.encode(profile.copy(lighthouses = profile.lighthouses.take(1)))))
        val plan = neb.smartPlan(Mode.AWAY, dir, failover = true)
        val gateway = plan.gateway!!
        val next = gateway.profile(plan.nebula!!, "10.89.0.2")
        assertEquals(listOf(Nebula.Route("192.168.2.0/24", "10.89.0.2")), next.routes)
        assertEquals(profile.dns, next.dns)
        assertEquals(plan.nebula, gateway.profile(next, null))

        // Older Nebula enrollments use the WireGuard-side DNS via a separate unsafe route.
        val bridge = Nebula.Route("10.90.0.0/16", "10.89.0.1")
        val bridged = profile.copy(dns = "10.90.0.1", routes = profile.routes + bridge)
        val dual = dir.copy(routing = dir.routing!!.copy(mesh = dir.routing.mesh + bridge.cidr))
        val run = neb.copy(nebulaProfile = Nebula.encode(bridged)).smartPlan(Mode.AWAY, dual, failover = true)
        assertEquals("10.89.0.1", run.gateway!!.primary)
        val backup = run.gateway.profile(run.nebula!!, "10.89.0.2")
        assertEquals(bridged.dns, backup.dns)
        assertTrue(bridge in backup.routes)
    }

    @Test fun awayNarrowsDefaultWithoutEditingEnrollment() {
        val run = wg.smartPlan(Mode.AWAY, dir).wireGuard(wg.getRunConfig())
        assertEquals("10.89.0.0/16, 192.168.2.0/24", run.peers.single().allowedIPs)
        assertEquals("25", run.peers.single().persistentKeepalive)
        assertEquals("0.0.0.0/0, ::/0", wg.getConfig().peers.single().allowedIPs)
    }

    @Test fun grantsAndTrustConstrainEveryMode() {
        val split = listOf("10.89.0.0/16", "192.168.2.0/24")
        for (m in listOf(Mode.AWAY, Mode.BATTERY, Mode.GAMING)) assertEquals(split, wg.smartPlan(m, dir).routes)
        assertEquals(listOf(split.first()), wg.smartPlan(Mode.HOME, dir, trusted = true).routes)
        assertEquals(Mode.AWAY, wg.smartPlan(Mode.HOME, dir).mode)
        assertEquals(split, wg.smartPlan(Mode.HOTEL, dir, visited = listOf("172.16.1.0/24")).routes)
        fun refused(m: Mode, d: MeshDirectory.Directory = dir, visited: List<String> = emptyList()) =
            assertTrue(runCatching { wg.smartPlan(m, d, visited = visited) }.isFailure)
        refused(Mode.HOTEL)
        refused(Mode.HOTEL, visited = listOf("192.168.2.128/25"))
        refused(Mode.HOTEL, visited = listOf("10.0.0.0/8"))
        refused(Mode.EMERGENCY)
        refused(Mode.FULL, dir.copy(selfExit = false))
        refused(Mode.PRIVACY, dir.copy(selfLan = false))
        refused(Mode.PRIVACY, dir.copy(routing = dir.routing!!.copy(dns = "192.168.1.53")))
        refused(Mode.AWAY, dir.copy(selfName = "other"))
        refused(Mode.AWAY, dir.copy(selfIp = "10.89.200.3"))
        refused(Mode.AWAY, dir.copy(routing = null))
        for (bad in listOf("0.0.0.0/0", "10.0.0.0/7", "10.1.2.3/24", "8.8.8.8/32", "::/0"))
            refused(Mode.AWAY, dir.copy(routing = dir.routing!!.copy(lan = listOf(bad))))
        val limited = dir.copy(selfLan = false, routing = dir.routing!!.copy(lan = listOf("192.168.2.9/32"), dns = null))
        assertEquals(listOf(split.first(), "192.168.2.9/32"), wg.smartPlan(Mode.AWAY, limited).routes)
        assertEquals(listOf("0.0.0.0/0", "::/0"), wg.smartPlan(Mode.FULL, dir).routes)
        assertEquals("192.168.2.53", wg.smartPlan(Mode.PRIVACY, dir).wireGuard(wg.getConfig()).`interface`.dns)
        val explicit = wg.copy(quickConfig = wg.quickConfig.replace("0.0.0.0/0, ::/0", split.joinToString()))
        assertEquals(split, explicit.smartPlan(Mode.AWAY, dir.copy(routing = null)).routes)
        assertTrue(runCatching { explicit.smartPlan(Mode.FULL, dir) }.isFailure)
    }

    @Test fun onlyConfirmedHomeRanksAdvertisedLan() {
        val profile = Nebula.Profile("10.89.200.5/16", "ca", "cert", dns = "10.89.0.1",
            preferredRanges = listOf("192.168.0.0/16", "10.0.0.0/8", "bad"),
            routes = listOf(Nebula.Route("192.168.2.0/24", "10.89.0.1")))
        val neb = wg.copy(nebulaProfile = Nebula.encode(profile))
        fun ranges(mode: Mode, trusted: Boolean, directory: MeshDirectory.Directory = dir): String? {
            val run = neb.smartPlan(mode, directory, trusted).nebula!!
            return kotlinx.serialization.json.Json.decodeFromString<kotlinx.serialization.json.JsonObject>(neb.nebulaYaml(run))["preferred_ranges"]?.toString()
        }
        assertEquals("""["192.168.2.0/24"]""", ranges(Mode.HOME, true))
        val home = neb.smartPlan(Mode.HOME, dir, true).nebula!!
        // Loss of trust must work even if the Away routing grant expired. No route/credential rollback.
        val renewed = home.copy(certPem = "new")
        assertEquals(renewed.copy(homeLan = emptyList()), renewed.forNetwork(false))
        assertEquals(renewed, renewed.forNetwork(true))
        assertEquals(renewed.forNetwork(false), Nebula.parse(Nebula.encode(renewed)))
        assertNull(ranges(Mode.HOME, false))
        assertNull(ranges(Mode.AWAY, true))
        assertNull(ranges(Mode.HOME, true, dir.copy(routing = null)))
    }

    @Test fun nebulaPreservesViaAndRefusesRemovedAlternate() {
        val profile = Nebula.Profile("10.89.200.5/16", "ca", "cert", dns = "10.89.0.1",
            routes = listOf(Nebula.Route("192.168.2.0/24", "10.89.0.1"), Nebula.Route("0.0.0.0/0", "10.89.0.1")),
            exits = listOf(Nebula.Exit("other", "10.89.0.8")), exitVia = "10.89.0.8")
        val neb = wg.copy(nebulaProfile = Nebula.encode(profile))
        assertTrue(neb.smartPlan(Mode.HOME, dir, true).nebula!!.routes.isEmpty())
        assertEquals(profile.routes.take(1), neb.smartPlan(Mode.BATTERY, dir).nebula!!.routes)
        assertEquals("192.168.2.53", neb.smartPlan(Mode.PRIVACY, dir).nebula!!.dns)
        assertEquals("10.89.0.8", neb.smartPlan(Mode.EMERGENCY, dir).nebula!!.routes.last().via)
        assertTrue(runCatching { neb.copy(nebulaProfile = Nebula.encode(profile.copy(exits = emptyList())))
            .smartPlan(Mode.EMERGENCY, dir) }.isFailure)
    }

    @Test fun snapshotBoundToTunnelAndFreshnessAndTrust() {
        val json = kotlinx.serialization.json.Json
        val encoded = json.encodeToString(Selection.from(wg, Mode.HOME, dir, 1000))
        assertFalse(encoded.contains(wg.getConfig().`interface`.privateKey))
        val selection = json.decodeFromString<Selection>(encoded)
        assertEquals(Mode.HOME, selection.plan(wg, true, emptyList(), 2000).mode)
        assertEquals(Mode.AWAY, selection.plan(wg, false, emptyList(), 2000).mode)
        for (now in listOf(999L, 99999999L)) assertTrue(runCatching { selection.plan(wg, true, emptyList(), now) }.isFailure)
        val changed = wg.copy(quickConfig = wg.quickConfig.replace("10.89.0.1", "10.89.0.2"))
        assertTrue(runCatching { selection.plan(changed, true, emptyList(), 2000) }.isFailure)
        val gaming = wg.smartPlan(Mode.GAMING, dir)
        assertTrue(gaming.allowsDirect("10.89.200.6"))
        assertFalse(gaming.allowsDirect("192.168.2.53"))
    }

    @Test fun noLanEscalationOrAmbiguousDns() {
        val hints = dir.routing!!
        val limited = dir.copy(selfLan = false, routing = null)
        val old = wg.copy(quickConfig = wg.quickConfig.replace("0.0.0.0/0, ::/0", "10.89.0.0/16, 192.168.2.0/24"))
        assertTrue(runCatching { old.smartPlan(Mode.AWAY, limited) }.isFailure)
        for (bad in listOf(hints.copy(lan = listOf("10.89.0.0/24"), dns = "10.89.0.1"),
            hints.copy(lan = listOf("fd00::/8"), dns = "fd00::"))) {
            assertTrue(runCatching { wg.smartPlan(Mode.PRIVACY, dir.copy(routing = bad)) }.isFailure)
        }
        val v6 = dir.copy(routing = hints.copy(lan = listOf("fd01:1::/64")))
        assertTrue(runCatching { wg.smartPlan(Mode.HOTEL, v6, visited = listOf("fd01:1::/48")) }.isFailure)
        assertEquals("fd01:1::/64", wg.smartPlan(Mode.HOTEL, v6, visited = listOf("fd02::/64")).routes.last())
    }
}
