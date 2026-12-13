package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.data.backup.BackupArchive
import com.zaneschepke.wireguardautotunnel.data.backup.BackupManifest
import com.zaneschepke.wireguardautotunnel.data.backup.DecodedBackup
import com.zaneschepke.wireguardautotunnel.util.network.MeshAdmin
import com.zaneschepke.wireguardautotunnel.util.network.MeshDirectory
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshAdminTest {
    private fun obj(s: String) = Json.parseToJsonElement(s).jsonObject

    @Test
    fun shieldsRequireExplicitSupportAndReplaceLegacyFlags() {
        val old = MeshDirectory.parse("""{"self":{"admin":true}}""")
        val hub = MeshDirectory.parse("""{"self":{"admin":true,"shields":true}}""")
        val guest = MeshAdmin.Shields("guest", listOf("Home UI"))
        assertTrue(runCatching { guest.create(old, "test", false) }.isFailure)
        assertTrue(runCatching { guest.create(hub, "test", true) }.isFailure)
        assertTrue(runCatching { guest.create(hub, "test", false, "7d") }.isFailure)
        assertEquals(obj("""{"name":"test","kind":"wireguard","ttl":"24h","profile":"guest","service_grants":["Home UI"]}"""),
            obj(guest.create(hub, "test", false)))
        assertEquals(obj("""{"profile":"guest","service_grants":[]}"""),
            obj(MeshAdmin.Shields("guest").patch(hub, false)))
        assertEquals(obj("""{"profile":"captain","admin_ttl":"15m","service_grants":[]}"""),
            obj(MeshAdmin.Shields("captain").patch(hub, false)))
    }

    @Test
    fun permissionsAndHistoryStayScopedToTheHub() {
        val row = """{"name":"fixture","profile":"crew","service_grants":["Media"],"admin_until":null,"shields":"true"}"""
        val client = MeshAdmin.parseClients("[$row]").single()
        val dir = MeshDirectory.parse("""{"self":$row}""")
        assertEquals("crew", client.profile)
        assertEquals(listOf("Media"), client.grants)
        assertEquals(client.grants, dir.grants)
        assertNull(dir.adminUntil)
        assertFalse(dir.shields)
        val hub = dir.copy(shields = true, selfAdmin = true)
        for (p in listOf("iot", "crew", "guest", "systems", "civilian")) {
            assertTrue(runCatching { MeshAdmin.Shields(p).patch(hub, true) }.isFailure)
            assertTrue(runCatching { MeshAdmin.Shields(p, adminTtl = "1h").patch(hub, false) }.isFailure)
        }
        assertTrue(runCatching { MeshAdmin.Shields("unknown").patch(hub, false) }.isFailure)
        assertTrue(runCatching { MeshAdmin.Shields("captain", adminTtl = "24h").patch(hub, false) }.isFailure)
        assertEquals("/v1/mesh/admin/audit", MeshAdmin.path("audit"))
        val event = MeshAdmin.parseAudit("""{"events":[{"at":"2026-01-01T00:00:00Z","actor":"fixture","method":"PATCH",
            "path":"/clients/fixture?hidden=1","status":403,"code":"ignored"}]}""").single()
        assertEquals(MeshAdmin.Event("2026-01-01T00:00:00Z", "fixture", "PATCH", "/clients/fixture", 403), event)
    }

    @Test
    fun requestBuildingAndParsing() {
        // nebula: kind + groups, no peers flag (the hub 400s it); WG "never" omits ttl (= no expiry)
        val neb = obj(MeshAdmin.NewClient("zz-a", nebula = true, lan = true, groups = listOf("laptops"), ttl = "7d").json())
        assertEquals("nebula", neb["kind"]!!.jsonPrimitive.content)
        assertNull(neb["peers"])
        assertEquals("[\"laptops\"]", neb["groups"].toString())
        assertEquals("7d", neb["ttl"]!!.jsonPrimitive.content)
        val wg = obj(MeshAdmin.NewClient("zz-b", peers = true, ttl = "never").json())
        assertEquals("wireguard", wg["kind"]!!.jsonPrimitive.content)
        assertNull(wg["ttl"])
        assertEquals("true", wg["peers"]!!.jsonPrimitive.content)
        // path segments are encoded so a name can't reach another route
        assertEquals("/v1/mesh/admin/clients/a%2F..%2Fb/renew", MeshAdmin.path("clients", "a/../b", "renew"))
        assertEquals("{\"from_group\":\"any\",\"to_group\":\"g\",\"proto\":\"any\",\"port\":\"7449\"}",
            MeshAdmin.ruleJson("any", "g", "", "7449"))

        val cs = MeshAdmin.parseClients("""[
            {"name":"zz-b","kind":"wireguard","mesh_ip":"10.89.200.9","peers":true,"exit":false,"lan":true,"admin":true,
             "expires_at":null,"enrolled_at":"2026-11-17T00:00:00Z"},
            {"name":"zz-a","kind":"nebula","mesh_ip":"10.89.200.8","groups":["g"],"expires_at":"2026-11-18T00:00:00Z","enrolled_at":null}]""")
        assertEquals(listOf("zz-a", "zz-b"), cs.map { it.name })
        assertTrue(cs[0].nebula); assertFalse(cs[0].enrolled); assertEquals(listOf("g"), cs[0].groups)
        assertTrue(cs[1].admin && cs[1].lan && cs[1].peers && cs[1].enrolled)
        assertEquals("transwarp://enroll?u=x&t=y", MeshAdmin.codeOf("""{"name":"zz-a","code":"transwarp://enroll?u=x&t=y"}"""))
        assertEquals(listOf(true, false), MeshAdmin.parseServices(
            """[{"name":"grafana","url":"http://g","kind":"web","source":"manual"},{"name":"s","url":"http://s","source":"stack"}]""").map { it.second })
        assertEquals("02:00:00:00:00:02", MeshAdmin.parseWol("""[{"name":"w","mac":"02:00:00:00:00:02"}]""")[0].mac)
    }

    @Test
    fun recoveryArchiveRequiresThePassword() {
        val fixture = java.nio.ByteBuffer.allocate(128).put("SQLite format 3\u0000".encodeToByteArray()).putInt(60, 1).array()
        val out = java.io.ByteArrayOutputStream()
        BackupArchive.write(out, fixture, BackupManifest("android", 1, "test", true), "fixture-passphrase")
        fun restore(password: String?) = BackupArchive.read(out.toByteArray(), "fixture.zip", password, 1)
        assertTrue(restore(null) is DecodedBackup.Invalid)
        assertTrue(restore("wrong") is DecodedBackup.WrongPassword)
        assertTrue(fixture.contentEquals((restore("fixture-passphrase") as DecodedBackup.Ok).database))
    }
}
