package com.blebridge.android.ble

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class MessageFragmenterTest {

    private fun loadTestVectors(): JSONObject {
        val candidates = listOf(
            File("../docs/test_vectors.json"),
            File("../../docs/test_vectors.json"),
            File("ble-bridge/docs/test_vectors.json"),
            File("docs/test_vectors.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("Unable to locate test_vectors.json from cwd=${File(".").absolutePath}")
        return JSONObject(file.readText(Charsets.UTF_8))
    }

    @Test
    fun fragmentationVectorsMatchByteForByte() {
        val fragVectors = loadTestVectors().getJSONObject("fragmentation")
        for (vecKey in listOf("mtu_185_g0_182", "mtu_515_g0_512")) {
            val v = fragVectors.getJSONObject(vecKey)
            val mtu = v.getInt("mtu")
            val g0 = MessageFragmenter.computeG0(mtu)
            assertEquals(v.getInt("g0"), g0)

            val originalJson = v.getString("original_json")
            val k = v.getString("k")
            val packets = MessageFragmenter.fragmentJson(originalJson, g0 = g0, fragIdOverride = k)
            val expectedChunks = v.getJSONArray("chunks")
            assertEquals("Chunk count mismatch for $vecKey", expectedChunks.length(), packets.size)

            val reassembler = FragmentReassembler()
            var reassembled: JSONObject? = null
            for (idx in 0 until expectedChunks.length()) {
                val pkt = packets[idx]
                assertTrue("Packet $idx size ${pkt.size} > g0=$g0", pkt.size <= g0)
                val expected = expectedChunks.getJSONObject(idx)
                val obj = JSONObject(String(pkt, Charsets.UTF_8))
                assertEquals("frag", obj.getString("t"))
                assertEquals(k, obj.getString("k"))
                assertEquals(expected.getInt("i"), obj.getInt("i"))
                assertEquals(expected.getInt("n"), obj.getInt("n"))
                assertEquals(expected.getString("d"), obj.getString("d"))
                reassembled = reassembler.feed(obj)
            }
            assertNotNull(reassembled)
            val expectedOrig = JSONObject(originalJson)
            assertEquals(expectedOrig.getString("t"), reassembled!!.getString("t"))
            assertEquals(expectedOrig.getString("v"), reassembled.getString("v"))
            assertTrue(reassembler.pendingKeys().isEmpty())
        }
    }

    @Test
    fun underAndEqualG0NotFragmented() {
        val g0 = MessageFragmenter.DEFAULT_G0
        val base = "{\"t\":\"ping\",\"d\":\"\"}"
        val exactPad = g0 - base.length
        val exactMsg = "{\"t\":\"ping\",\"d\":\"${"x".repeat(exactPad)}\"}"
        assertEquals(g0, exactMsg.toByteArray(Charsets.UTF_8).size)

        val unfrag = MessageFragmenter.fragmentJson(exactMsg, g0 = g0)
        assertEquals(1, unfrag.size)
        assertEquals(exactMsg, String(unfrag[0], Charsets.UTF_8))

        val overMsg = "{\"t\":\"ping\",\"d\":\"${"x".repeat(exactPad + 1)}\"}"
        assertEquals(g0 + 1, overMsg.toByteArray(Charsets.UTF_8).size)
        val fragged = MessageFragmenter.fragmentJson(overMsg, g0 = g0, fragIdOverride = "over0001")
        assertTrue(fragged.size >= 2)
        for (pkt in fragged) {
            assertTrue(pkt.size <= g0)
            assertEquals("frag", JSONObject(String(pkt, Charsets.UTF_8)).getString("t"))
        }
    }

    @Test
    fun outOfOrderAndDuplicateChunksReassemble() {
        val orig = JSONObject().put("t", "sms").put("id", "m1").put("body", "A".repeat(450))
        val packets = MessageFragmenter.fragment(orig, g0 = 130, fragIdOverride = "ooo12345")
        assertTrue(packets.size >= 4)

        val parsed = packets.map { JSONObject(String(it, Charsets.UTF_8)) }
        val reassembler = FragmentReassembler()

        // Feed out-of-order with a duplicate
        val order = (listOf(3, 1, 1, 0) + (4 until parsed.size) + listOf(2)).distinct()
        // Explicitly test duplicate chunk 1 before final chunk 2
        assertNull(reassembler.feed(parsed[3]))
        assertNull(reassembler.feed(parsed[1]))
        assertNull(reassembler.feed(parsed[1])) // duplicate
        assertNull(reassembler.feed(parsed[0]))
        for (i in 4 until parsed.size) {
            assertNull(reassembler.feed(parsed[i]))
        }
        val done = reassembler.feed(parsed[2])
        assertNotNull(done)
        assertEquals(orig.getString("body"), done!!.getString("body"))
        assertTrue(reassembler.pendingKeys().isEmpty())
        assertTrue(order.isNotEmpty())
    }

    @Test
    fun mtuClampBounds130To512() {
        assertEquals(130, MessageFragmenter.computeG0(20))
        assertEquals(130, MessageFragmenter.computeG0(23))
        assertEquals(130, MessageFragmenter.computeG0(133))
        assertEquals(182, MessageFragmenter.computeG0(185))
        assertEquals(512, MessageFragmenter.computeG0(515))
        assertEquals(512, MessageFragmenter.computeG0(1024))
        assertEquals(182, MessageFragmenter.DEFAULT_G0)
    }

    @Test
    fun heavyJsonEscapingNeverExceedsG0() {
        val evilBody = "\"\\/\n\u0001".repeat(300)
        val orig = JSONObject().put("t", "sms").put("body", evilBody)
        val packets = MessageFragmenter.fragment(orig, g0 = 130, fragIdOverride = "esc12345")
        assertTrue(packets.size in 2..MessageFragmenter.MAX_CHUNKS)

        val reassembler = FragmentReassembler()
        var out: JSONObject? = null
        for (pkt in packets) {
            assertTrue("Escaped chunk size ${pkt.size} exceeded g0=130", pkt.size <= 130)
            out = reassembler.feed(JSONObject(String(pkt, Charsets.UTF_8)))
        }
        assertNotNull(out)
        assertEquals(evilBody, out!!.getString("body"))
    }

    @Test
    fun multiByteUtf8AndEmojiSurrogatePairsNeverSplit() {
        val text = "éش中😀👨\u200D👩\u200D👧سلام🎉".repeat(35)
        val orig = JSONObject().put("t", "sms").put("id", "utf8").put("body", text)
        val packets = MessageFragmenter.fragment(orig, g0 = 130, fragIdOverride = "utf80001")
        assertTrue(packets.size in 2..MessageFragmenter.MAX_CHUNKS)

        val reassembler = FragmentReassembler()
        var out: JSONObject? = null
        for (pkt in packets) {
            assertTrue("Multi-byte chunk size ${pkt.size} exceeded g0=130", pkt.size <= 130)
            val obj = JSONObject(String(pkt, Charsets.UTF_8))
            val d = obj.getString("d")
            // Ensure no lone UTF-16 surrogates in chunk "d"
            for (idx in d.indices) {
                val ch = d[idx]
                if (Character.isHighSurrogate(ch)) {
                    assertTrue("Split high surrogate at $idx", idx + 1 < d.length && Character.isLowSurrogate(d[idx + 1]))
                } else if (Character.isLowSurrogate(ch)) {
                    assertTrue("Split low surrogate at $idx", idx - 1 >= 0 && Character.isHighSurrogate(d[idx - 1]))
                }
            }
            out = reassembler.feed(obj)
        }
        assertNotNull(out)
        assertEquals(text, out!!.getString("body"))
        assertFalse(out.getString("body").contains('\uFFFD'))
    }

    @Test
    fun chunkCountDigitBoundary9To10And99To100() {
        // At g0 = 182 (iMin = 82), ASCII lengths cross 9->10 (710->730) and 99->100 (8080->8150) within MAX_CHUNKS = 200
        val counts182 = linkedMapOf<Int, Int>()
        for (targetLen in listOf(710, 730, 760, 820, 8080, 8150, 8250)) {
            val orig = JSONObject().put("t", "sms").put("body", "Z".repeat(targetLen))
            val packets = MessageFragmenter.fragment(orig, g0 = 182, fragIdOverride = "dig00001")
            assertTrue("Chunks ${packets.size} > MAX_CHUNKS for targetLen=$targetLen", packets.size <= MessageFragmenter.MAX_CHUNKS)
            counts182[targetLen] = packets.size
            val reassembler = FragmentReassembler()
            var out: JSONObject? = null
            for (pkt in packets) {
                assertTrue("Chunk size ${pkt.size} > 182 for targetLen=$targetLen", pkt.size <= 182)
                out = reassembler.feed(JSONObject(String(pkt, Charsets.UTF_8)))
            }
            assertNotNull(out)
            assertEquals("Z".repeat(targetLen), out!!.getString("body"))
        }
        assertTrue("Expected g0=182 to cross 9->10", counts182.getValue(710) <= 9 && counts182.getValue(730) >= 10)
        assertTrue("Expected g0=182 to cross 99->100", counts182.getValue(8080) <= 99 && counts182.getValue(8150) >= 100)

        // At g0 = 130 (iMin = 30), 3-byte UTF-8 saturates 130B packets and exercises estN digit-growth overflow=true re-pass
        val counts130 = linkedMapOf<Int, Int>()
        for (cnt in listOf(225, 245, 260, 2650, 2700)) {
            val body = "\u4E2D".repeat(cnt)
            val orig = JSONObject().put("t", "sms").put("body", body)
            val packets = MessageFragmenter.fragment(orig, g0 = 130, fragIdOverride = "dig00001")
            assertTrue("Chunks ${packets.size} > MAX_CHUNKS for cnt=$cnt", packets.size <= MessageFragmenter.MAX_CHUNKS)
            counts130[cnt] = packets.size
            val reassembler = FragmentReassembler()
            var out: JSONObject? = null
            for (pkt in packets) {
                assertTrue("Chunk size ${pkt.size} > 130 for cnt=$cnt", pkt.size <= 130)
                out = reassembler.feed(JSONObject(String(pkt, Charsets.UTF_8)))
            }
            assertNotNull(out)
            assertEquals(body, out!!.getString("body"))
        }
        assertTrue("Expected g0=130 to cross 9->10", counts130.getValue(225) <= 9 && counts130.getValue(245) >= 10)
        assertTrue("Expected g0=130 to cross 99->100", counts130.getValue(2650) <= 99 && counts130.getValue(2700) >= 100)
    }

    @Test
    fun exceedingMax200FragmentsThrows() {
        val huge = JSONObject().put("t", "sms").put("body", "H".repeat(25000))
        try {
            MessageFragmenter.fragment(huge, g0 = 130, fragIdOverride = "huge0001")
            fail("Expected > 200 fragments to throw IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun invalidFragBoundsRejected() {
        val reassembler = FragmentReassembler()
        val badFrags = listOf(
            JSONObject().put("t", "ping"),
            JSONObject().put("t", "frag").put("k", "").put("i", 0).put("n", 2).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", JSONObject.NULL).put("i", 0).put("n", 2).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", "k1").put("i", 0).put("n", 0).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", "k2").put("i", 0).put("n", -1).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", "k3").put("i", 0).put("n", 201).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", "k4").put("i", -1).put("n", 2).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", "k5").put("i", 2).put("n", 2).put("d", "{}"),
            JSONObject().put("t", "frag").put("k", "k6").put("i", 0).put("n", 2), // missing "d"
            JSONObject().put("t", "frag").put("k", "k7").put("i", 0).put("n", 2).put("d", JSONObject.NULL),
        )
        for (frag in badFrags) {
            assertNull(reassembler.feed(frag))
        }
        assertTrue(reassembler.pendingKeys().isEmpty())
    }

    @Test
    fun mismatchedTotalNForSameKeyDroppedWithoutCorruptingSession() {
        val reassembler = FragmentReassembler()
        assertNull(reassembler.feed(JSONObject().put("t", "frag").put("k", "same1").put("i", 0).put("n", 3).put("d", "{\"t\":")))
        // Mismatched n=5 must be ignored without overwriting existing n=3 buffer
        assertNull(reassembler.feed(JSONObject().put("t", "frag").put("k", "same1").put("i", 1).put("n", 5).put("d", "\"bad\"")))
        assertNull(reassembler.feed(JSONObject().put("t", "frag").put("k", "same1").put("i", 1).put("n", 3).put("d", "\"ping\"")))
        val done = reassembler.feed(JSONObject().put("t", "frag").put("k", "same1").put("i", 2).put("n", 3).put("d", "}"))
        assertNotNull(done)
        assertEquals("ping", done!!.getString("t"))
    }

    @Test
    fun reassembledNonJsonReturnsNull() {
        val reassembler = FragmentReassembler()
        assertNull(reassembler.feed(JSONObject().put("t", "frag").put("k", "badj").put("i", 0).put("n", 2).put("d", "{bad")))
        assertNull(reassembler.feed(JSONObject().put("t", "frag").put("k", "badj").put("i", 1).put("n", 2).put("d", "json")))
        assertTrue(reassembler.pendingKeys().isEmpty())
    }

    @Test
    fun excessiveIncompleteKeysEvictedBoundedAndClearWorks() {
        val reassembler = FragmentReassembler(maxPending = 4)
        for (idx in 0 until 50) {
            assertNull(
                reassembler.feed(
                    JSONObject()
                        .put("t", "frag")
                        .put("k", "stale-$idx")
                        .put("i", 0)
                        .put("n", 2)
                        .put("d", "{\"t\":"),
                ),
            )
        }
        assertTrue(reassembler.pendingCount() <= 4)
        reassembler.clear()
        assertEquals(0, reassembler.pendingCount())
        assertTrue(reassembler.pendingKeys().isEmpty())
    }

    @Test
    fun interleavedStreamsAndConcurrentReassembly() {
        val reassembler = FragmentReassembler(maxPending = 16)
        val pool = Executors.newFixedThreadPool(4)
        try {
            val tasks = (1..8).map { streamIdx ->
                Callable {
                    val payload = JSONObject().put("t", "sms").put("id", "s$streamIdx").put("body", "M$streamIdx".repeat(120))
                    val packets = MessageFragmenter.fragment(payload, g0 = 130, fragIdOverride = "k000000$streamIdx")
                    var completed: JSONObject? = null
                    for (pkt in packets.reversed()) {
                        val res = reassembler.feed(JSONObject(String(pkt, Charsets.UTF_8)))
                        if (res != null) {
                            completed = res
                        }
                    }
                    assertNotNull("Stream $streamIdx should reassemble", completed)
                    assertEquals("s$streamIdx", completed!!.getString("id"))
                }
            }
            for (future in pool.invokeAll(tasks)) {
                future.get()
            }
            assertEquals(0, reassembler.pendingCount())
        } finally {
            pool.shutdownNow()
        }
    }
}