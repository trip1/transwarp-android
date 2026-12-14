package com.zaneschepke.wireguardautotunnel

import com.zaneschepke.wireguardautotunnel.util.network.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.net.Socket
import java.net.SocketAddress
import java.io.ByteArrayOutputStream

class CargoTest {
    private val sent = ByteArrayOutputStream()
    private var response = ""
    private val replies = ArrayDeque<String>()
    private var status = 200
    private val hub = Cargo("127.0.0.1") {
        object : Socket() {
            override fun connect(endpoint: SocketAddress?, timeout: Int) {}
            override fun getOutputStream() = sent
            override fun getInputStream() = "HTTP/1.0 $status zz-test\r\n\r\n${replies.removeFirstOrNull() ?: response}".byteInputStream()
        }
    }

    @Test fun browse() {
        response = """{"roots":["zz-nas"]}"""
        assertEquals(listOf("zz-nas"), hub.roots())
        response = """{"entries":[{"name":"zz-file","dir":false,"size":1}]}"""
        assertEquals("zz-file", hub.list("zz-nas", "zz-ø +").single().name)
        assertTrue(sent.toString().contains("GET /v1/mesh/cargo/list?root=zz-nas&path=zz-%C3%B8%20%2B HTTP/1.0"))
        for (path in listOf("..", "/", "zz/../a", "a\\b", "a//b", "a\n", ".cargo", "x:y", "x.", "x "))
            assertTrue(runCatching { hub.list("zz-nas", path) }.isFailure)
        response = response.replace("zz-file", "../escape")
        assertTrue(runCatching { hub.list("zz-nas", "") }.isFailure)
        for (code in listOf(302, 403, 404, 409, 413)) {
            status = code
            assertEquals(code, (runCatching { hub.roots() }.exceptionOrNull() as MeshDirectory.HttpError).code)
        }
    }

    private val token = "b".repeat(64)
    private val hash = MeshEnroll.sha256Hex("abc".toByteArray())
    private val stat = """{"name":"zz-file","size":3,"sha256":"$hash"}"""

    @Test fun memberDownloadResumesWithoutPublishingBadContent() {
        val dir = java.nio.file.Files.createTempDirectory("zz-cargo").toFile()
        try {
            val ref = Cargo.Ref(token = token)
            val part = File(dir, "zz-part").apply { writeText("a") }
            val file = File(dir, "zz-file")
            replies.addAll(listOf(stat, "bx"))
            assertTrue(runCatching { hub.download(ref, part, file) { _, _ -> } }.isFailure)
            assertFalse(file.exists())
            assertTrue(sent.toString().contains("/read?offset=1 HTTP/1.0"))
            assertTrue(sent.toString().contains("X-Transwarp-Share: $token\r\n"))
            assertFalse(sent.toString().lineSequence().any { it.startsWith("GET") && token in it })
            replies.addAll(listOf(stat, "abc"))
            hub.download(ref, part, file) { _, _ -> }
            assertEquals("abc", file.readText())
            replies.addAll(listOf(stat, "abc"))
            file.writeText("zz-existing")
            assertTrue(runCatching { hub.download(ref, part, file) { _, _ -> } }.isFailure)
            assertEquals("zz-existing", file.readText())
        } finally { dir.deleteRecursively() }
    }

    @Test fun uploadResumesAndChecksEveryAck() {
        val id = "d".repeat(32)
        val begin = """{"id":"$id","offset":1,"done":false}"""
        val done = """{"id":"$id","offset":3,"done":true}"""
        fun send() = hub.upload(Cargo.Ref("zz-nas", "zz-file"), 3, hash, "abc".byteInputStream()) { _, _ -> }
        for (bad in listOf(begin, done.replace(id, "a".repeat(32)), done.replace("true", "false"), done.replace("3", "4"))) {
            replies.addAll(listOf(begin, bad))
            assertTrue(runCatching { send() }.isFailure)
        }
        replies.addAll(listOf(begin, done))
        assertTrue(send())
        assertTrue(sent.toString().contains("PUT /v1/mesh/cargo/write?id=$id&offset=1 HTTP/1.0"))
        assertTrue(sent.toString().endsWith("\r\n\r\nbc"))
        response = done.replace(id, "")
        assertFalse(send())
    }

    @Test fun explicitSharingAndClipboardLimits() {
        response = """{"token":"$token","expires_at":"2030-01-01T00:00:00Z"}"""
        val link = hub.share(Cargo.Ref("zz-nas", "zz-file")).link
        assertEquals(token, Cargo.Ref.fromLink(link).token)
        assertTrue(runCatching { Cargo.Ref.fromLink("$link/extra") }.isFailure)
        assertTrue(runCatching { hub.clipboard("ø".repeat(32769)) }.isFailure)
        response = """{"ok":true}"""
        hub.clipboard("zz-text")
        response = """{"text":"zz-text"}"""
        assertEquals("zz-text", hub.clipboard())
    }

    @Test fun queueSurvivesRestartButNotEnrollmentReplacement() {
        val root = java.nio.file.Files.createTempDirectory("zz-queue").toFile()
        try {
            val entry = CargoJob(7, "zz-owner", Cargo.Ref("zz-nas", "zz-dir"), source = "zz-source", next = 3)
            entry.save(root)
            val loaded = CargoJob.load(root, entry.key)
            assertEquals(3, loaded.next)
            assertEquals("zz-source", loaded.source)
            loaded.checkSession("zz-owner", "zz-owner")
            assertTrue(runCatching { loaded.checkSession("zz-new", "zz-owner") }.isFailure)
            assertTrue(runCatching { loaded.checkSession("zz-owner", "zz-new") }.isFailure)
            assertTrue(runCatching { CargoJob.load(root, "../zz-escape") }.isFailure)
        } finally { root.deleteRecursively() }
    }

    @Test fun cancellationBeforePublishAndChunkBoundary() {
        val dir = java.nio.file.Files.createTempDirectory("zz-job").toFile()
        try {
            val ref = Cargo.Ref("zz-nas", "zz-file")
            val part = File(dir, "zz-part")
            val file = File(dir, "zz-file")
            replies.addAll(listOf(stat, "abc"))
            val result = runCatching { hub.download(ref, part, file) { at, _ -> if (at == 3L) error("cancel") } }
            assertTrue(result.isFailure)
            assertFalse(file.exists())
            assertEquals("abc", part.readText())
            val bytes = ByteArray(262145) { 42 }
            val id = "a".repeat(32)
            replies.addAll(listOf(0, 262144, 262145).map { """{"id":"$id","offset":$it,"done":${it == bytes.size}}""" })
            val progress = mutableListOf<Long>()
            val (size, digest) = digestCargo(bytes.inputStream()) {}
            assertEquals(MeshEnroll.sha256Hex(bytes), digest)
            hub.upload(ref, size, digest, bytes.inputStream()) { at, _ -> progress.add(at) }
            assertEquals(listOf(0L, 262144L, 262145L), progress)
        } finally { dir.deleteRecursively() }
    }

    @Test fun folderSyncCountsConflictsAndContinues() {
        val task = CargoJob(7, "zz-owner", Cargo.Ref("zz-nas", "zz-folder"), tree = true)
        val same = task.synced { false }
        val conflict = same.synced { throw MeshDirectory.HttpError(409, "zz-conflict") }
        val sent = conflict.synced { true }
        assertEquals(3, sent.next)
        assertEquals(1, sent.conflicts)
        assertEquals(1, sent.skipped)
        assertTrue(runCatching { sent.synced { throw MeshDirectory.HttpError(403, "zz-denied") } }.isFailure)
        assertTrue(runCatching { task.copy(tree = false).synced { throw MeshDirectory.HttpError(409, "zz-conflict") } }.isFailure)
        assertEquals("zz-folder/zz-child/zz-file", task.ref.child("zz-child").child("zz-file").path)
    }

    @Test fun rejectsOverlongChildBeforeRendering() {
        val path = List(16) { "a".repeat(255) }.joinToString("/")
        response = """{"entries":[{"name":"zz-file","dir":false,"size":1}]}"""
        assertTrue(runCatching { hub.list("zz-nas", path) }.isFailure)
    }

    @Test fun binaryLoopbackTransfer() {
        val addr = java.net.InetAddress.getByName("127.0.0.1")
        val dir = java.nio.file.Files.createTempDirectory("zz-loopback").toFile()
        val bytes = ByteArray(262147) { it.toByte() }
        val hash = MeshEnroll.sha256Hex(bytes)
        val id = "e".repeat(32)
        try {
            java.net.ServerSocket(0, 2, addr).use { server ->
                server.soTimeout = 5000
                val fixture = java.util.concurrent.FutureTask {
                    val received = ByteArrayOutputStream()
                    repeat(6) { step ->
                        server.accept().use { sock ->
                            sock.soTimeout = 5000
                            val input = java.io.DataInputStream(sock.getInputStream().buffered())
                            val route = requireNotNull(Beam.readLine(input)).split(' ')[1].removePrefix("/v1/mesh/cargo/")
                            var size = 0
                            while (true) {
                                val line = requireNotNull(Beam.readLine(input))
                                if (line.isEmpty()) break
                                if (line.startsWith("Content-Length: ")) size = line.substringAfter(": ").toInt()
                            }
                            val body = ByteArray(size).also { input.readFully(it) }
                            val result = when (step) {
                                0 -> {
                                    assertEquals("begin", route)
                                    assertTrue(body.decodeToString().contains(hash))
                                    """{"id":"$id","offset":0,"done":false}""".toByteArray()
                                }
                                1, 2 -> {
                                    assertEquals("write?id=$id&offset=${received.size()}", route)
                                    received.write(body)
                                    """{"id":"$id","offset":${received.size()},"done":${step == 2}}""".toByteArray()
                                }
                                3 -> {
                                    assertEquals("stat?root=zz-nas&path=zz-file", route)
                                    """{"name":"zz-file","size":${bytes.size},"sha256":"$hash"}""".toByteArray()
                                }
                                else -> {
                                    val at = if (step == 4) 0 else 262144
                                    assertEquals("read?root=zz-nas&path=zz-file&offset=$at", route)
                                    received.toByteArray().copyOfRange(at, minOf(at + 262144, bytes.size))
                                }
                            }
                            sock.getOutputStream().write("HTTP/1.0 200 OK\r\nContent-Length: ${result.size}\r\n\r\n".toByteArray() + result)
                        }
                    }
                    assertArrayEquals(bytes, received.toByteArray())
                }
                Thread(fixture).start()
                val client = Cargo("127.0.0.1") {
                    object : Socket() {
                        override fun connect(endpoint: SocketAddress?, timeout: Int) = super.connect(server.localSocketAddress, timeout)
                    }
                }
                val ref = Cargo.Ref("zz-nas", "zz-file")
                client.upload(ref, bytes.size.toLong(), hash, bytes.inputStream()) { _, _ -> }
                val saved = File(dir, "zz-file")
                client.download(ref, File(dir, "zz-part"), saved) { _, _ -> }
                fixture.get()
                assertArrayEquals(bytes, saved.readBytes())
            }
        } finally { dir.deleteRecursively() }
    }

    @Test fun resumedUploadPinsContentsAndAdvancesOnlyOnAck() {
        val task = CargoJob(7, "zz-owner", Cargo.Ref("zz-nas", "zz-file"), source = "zz-source")
        val pinned = task.pin(hash)
        assertEquals(pinned, pinned.pin(hash))
        assertTrue(runCatching { pinned.pin("a".repeat(64)) }.isFailure)
        assertEquals("", pinned.synced { true }.uploadHash)
        assertTrue(runCatching { pinned.synced { throw java.io.IOException() } }.isFailure)
        assertEquals(0, pinned.next)
    }

    @Test fun beamUsesProvidedSocketAndHonorsLength() {
        val socket = object : Socket() {
            override fun connect(endpoint: SocketAddress?, timeout: Int) {
                assertEquals(Beam.PORT, (endpoint as java.net.InetSocketAddress).port)
                assertTrue(endpoint.address.isLoopbackAddress)
            }
            override fun getOutputStream() = sent
            override fun getInputStream() = "HTTP/1.1 201 Created\r\n\r\n".byteInputStream()
        }
        assertEquals(201, Beam.send("127.0.0.1", "zz-file", 3, "abcEXTRA".byteInputStream(), socket))
        assertEquals("abc", sent.toString().substringAfter("\r\n\r\n"))
    }

    @Test fun emptyFileBeginsAndPublishesWithoutChunks() {
        val hash = MeshEnroll.sha256Hex(byteArrayOf())
        val ref = Cargo.Ref("zz-nas", "zz-file")
        val dir = java.nio.file.Files.createTempDirectory("zz-empty").toFile()
        try {
            response = """{"id":"${"d".repeat(32)}","offset":0,"done":true}"""
            assertTrue(hub.upload(ref, 0, hash, "".byteInputStream()) { _, _ -> })
            response = """{"name":"zz-file","size":0,"sha256":"$hash"}"""
            val saved = File(dir, "zz-file")
            hub.download(ref, File(dir, "zz-part"), saved) { _, _ -> }
            assertTrue(saved.exists())
            assertEquals(0L, saved.length())
            assertFalse(sent.toString().contains("/read?"))
            assertFalse(sent.toString().contains("/write?"))
        } finally { dir.deleteRecursively() }
    }
}
