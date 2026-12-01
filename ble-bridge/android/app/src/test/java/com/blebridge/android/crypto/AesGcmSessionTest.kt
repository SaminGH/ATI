package com.blebridge.android.crypto

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.zip.DataFormatException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class AesGcmSessionTest {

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

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex length" }
        return ByteArray(hex.length / 2) { idx ->
            hex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun newPairedSessions(): Pair<AesGcmSession, AesGcmSession> {
        val k1 = ByteArray(32) { (it + 1).toByte() } // iphoneToAndroidKey
        val k2 = ByteArray(32) { (it + 101).toByte() } // androidToIphoneKey
        val androidSession = AesGcmSession(txKey = k2, rxKey = k1, role = AesGcmSession.Role.ANDROID)
        val iosSession = AesGcmSession(txKey = k1, rxKey = k2, role = AesGcmSession.Role.IPHONE)
        return androidSession to iosSession
    }

    @Test
    fun allChannelVectorsMatchByteForByte() {
        val root = loadTestVectors()
        val kdf = root.getJSONObject("hello_and_kdf")
        val i2a = hexToBytes(kdf.getString("iphoneToAndroidKey_32B_hex"))
        val a2i = hexToBytes(kdf.getString("androidToIphoneKey_32B_hex"))
        val channels = root.getJSONObject("aes_gcm_channels")

        // Ch 1: iOS -> Android Control
        run {
            val v = channels.getJSONObject("ch1_ios_to_and_ctrl")
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)

            assertEquals(v.getString("nonce_12B_hex"), bytesToHex(AesGcmSession.makeNonce(1, v.getLong("counter"))))
            val env = ios.encryptControlJson(v.getString("plaintext_utf8"), counterOverride = v.getLong("counter"))
            assertEquals("x", env.getString("t"))
            assertEquals(v.getLong("counter"), env.getLong("c"))
            assertEquals(v.getString("ct_plus_tag_b64url"), env.getString("d"))
            assertEquals(v.getString("ct_plus_tag_hex"), bytesToHex(LinkKeyManager.b64UrlDecode(env.getString("d"))!!))

            val decrypted = android.decryptControl(JSONObject(v.getString("wire_json")))
            assertNotNull(decrypted)
            assertEquals("ready", decrypted!!.getString("t"))
            assertEquals(1, decrypted.getInt("fc"))
            assertEquals(1, decrypted.getInt("z"))
        }

        // Ch 2: Android -> iOS Control
        run {
            val v = channels.getJSONObject("ch2_and_to_ios_ctrl")
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)

            assertEquals(v.getString("nonce_12B_hex"), bytesToHex(AesGcmSession.makeNonce(2, v.getLong("counter"))))
            val env = android.encryptControlJson(v.getString("plaintext_utf8"), counterOverride = v.getLong("counter"))
            assertEquals(v.getString("ct_plus_tag_b64url"), env.getString("d"))

            val decrypted = ios.decryptControl(JSONObject(v.getString("wire_json")))
            assertNotNull(decrypted)
            assertEquals("pong", decrypted!!.getString("t"))
            assertEquals(1732572000000L, decrypted.getLong("ts"))
        }

        // Ch 2: 0-byte plaintext
        run {
            val v = channels.getJSONObject("ch2_zero_byte_plaintext")
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)

            val env = android.encryptControlJson("", counterOverride = v.getLong("counter"))
            assertEquals(v.getString("ct_plus_tag_b64url"), env.getString("d"))
            assertEquals(v.getString("ct_plus_tag_hex"), bytesToHex(LinkKeyManager.b64UrlDecode(env.getString("d"))!!))

            // Raw decrypt confirms 0-byte plaintext
            val rawPt = ios.decryptRaw(2, v.getLong("counter"), hexToBytes(v.getString("ct_plus_tag_hex")))
            assertNotNull(rawPt)
            assertEquals(0, rawPt!!.size)
        }

        // Ch 3: iOS -> Android Audio
        run {
            val v = channels.getJSONObject("ch3_ios_to_and_audio")
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)

            val pt = hexToBytes(v.getString("plaintext_hex"))
            val wire = ios.encryptAudio(pt, counterOverride = v.getLong("counter"))
            assertEquals(v.getString("wire_bytes_hex"), bytesToHex(wire))

            val dec = android.decryptAudio(hexToBytes(v.getString("wire_bytes_hex")))
            assertNotNull(dec)
            assertEquals(v.getLong("counter"), dec!!.counter)
            assertArrayEquals(pt, dec.plaintext)
        }

        // Ch 3: uint32 max boundary (4294967295)
        run {
            val v = channels.getJSONObject("ch3_uint32_max_boundary")
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)

            assertEquals(v.getString("nonce_12B_hex"), bytesToHex(AesGcmSession.makeNonce(3, v.getLong("counter"))))
            val pt = hexToBytes(v.getString("plaintext_hex"))
            val wire = ios.encryptAudio(pt, counterOverride = v.getLong("counter"))
            assertEquals(v.getString("wire_bytes_hex"), bytesToHex(wire))

            val dec = android.decryptAudio(wire)
            assertNotNull(dec)
            assertEquals(4294967295L, dec!!.counter)
            assertArrayEquals(pt, dec.plaintext)
        }

        // Ch 4: Android -> iOS Audio
        run {
            val v = channels.getJSONObject("ch4_and_to_ios_audio")
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)

            val pt = hexToBytes(v.getString("plaintext_hex"))
            val wire = android.encryptAudio(pt, counterOverride = v.getLong("counter"))
            assertEquals(v.getString("wire_bytes_hex"), bytesToHex(wire))

            val dec = ios.decryptAudio(wire)
            assertNotNull(dec)
            assertEquals(v.getLong("counter"), dec!!.counter)
            assertArrayEquals(pt, dec.plaintext)
        }

        // Ch 5: Uncompressed (< 200B)
        run {
            val v = channels.getJSONObject("ch5_uncompressed")
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)

            val env = android.encryptBulkJson(v.getString("plaintext_utf8"), "contacts", allowDeflate = true, counterOverride = v.getLong("counter"))
            assertFalse(env.has("z"))
            assertEquals(v.getString("ct_plus_tag_b64url"), env.getString("d"))
            val dec = ios.decryptControl(JSONObject(v.getString("wire_json")))
            assertNotNull(dec)
            assertEquals("contacts", dec!!.getString("t"))
            assertEquals("0123456789abcdef", dec.getString("v"))
        }

        // Ch 5: Deflated (>= 200B)
        run {
            val v = channels.getJSONObject("ch5_deflated")
            val android = AesGcmSession(txKey = a2i, rxKey = i2a, role = AesGcmSession.Role.ANDROID)
            val ios = AesGcmSession(txKey = i2a, rxKey = a2i, role = AesGcmSession.Role.IPHONE)

            val rawBytes = v.getString("plaintext_utf8").toByteArray(Charsets.UTF_8)
            val deflated = AesGcmSession.tryDeflateIfSmaller(rawBytes)
            assertNotNull(deflated)
            assertEquals(v.getString("deflated_raw_hex"), bytesToHex(deflated!!))

            val env = android.encryptBulkJson(v.getString("plaintext_utf8"), "contacts", allowDeflate = true, counterOverride = v.getLong("counter"))
            assertEquals(1, env.getInt("z"))
            assertEquals(v.getString("ct_plus_tag_b64url"), env.getString("d"))

            val dec = ios.decryptControl(JSONObject(v.getString("wire_json")))
            assertNotNull(dec)
            assertEquals("contacts", dec!!.getString("t"))
            assertEquals("fedcba9876543210", dec.getString("v"))
            assertEquals(3, dec.getJSONArray("list").length())
        }
    }

    @Test
    fun antiReplayCh1AndCh3VectorsMatchEveryStep() {
        val root = loadTestVectors()
        val cases = root.getJSONObject("anti_replay_cases")
        val (androidSession, iosSession) = newPairedSessions()

        val ch1Cases = cases.getJSONArray("ch1_monotonic")
        for (idx in 0 until ch1Cases.length()) {
            val step = ch1Cases.getJSONObject(idx)
            val counter = step.getLong("counter")
            val tamper = step.getBoolean("tamper_tag")
            val expectedAccept = step.getBoolean("expected_accept")
            val expectedMax = step.getLong("expected_max_seen")

            val env = iosSession.encryptControl(JSONObject().put("t", "ping").put("n", idx), counterOverride = counter)
            if (tamper) {
                val raw = LinkKeyManager.b64UrlDecode(env.getString("d"))!!
                raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 0x80).toByte()
                env.put("d", LinkKeyManager.b64UrlEncode(raw))
            }
            val dec = androidSession.decryptControl(env)
            assertEquals("Ch1 step $idx (${step.getString("reason")})", expectedAccept, dec != null)
            assertEquals("Ch1 maxSeen at step $idx", expectedMax, androidSession.maxRxCounter(1))
        }

        val ch3Cases = cases.getJSONArray("ch3_sliding_bitmask_64")
        for (idx in 0 until ch3Cases.length()) {
            val step = ch3Cases.getJSONObject(idx)
            val counter = step.getLong("counter")
            val tamper = step.getBoolean("tamper_tag")
            val expectedAccept = step.getBoolean("expected_accept")
            val expectedMax = step.getLong("expected_max_seen")
            val expectedMask = java.lang.Long.parseUnsignedLong(step.getString("expected_mask_hex"), 16)

            val frame = iosSession.encryptAudio("audio-$idx".toByteArray(), counterOverride = counter)
            if (tamper) {
                frame[frame.size - 1] = (frame[frame.size - 1].toInt() xor 0x01).toByte()
            }
            val dec = androidSession.decryptAudio(frame)
            assertEquals("Ch3 step $idx (${step.getString("reason")})", expectedAccept, dec != null)
            assertEquals("Ch3 maxSeen at step $idx", expectedMax, androidSession.maxRxCounter(3))
            assertEquals("Ch3 mask at step $idx", expectedMask, androidSession.rxWindowMask(3))
        }
    }

    @Test
    fun fullBidirectionalAndroidIosRoundTrip() {
        val (androidSession, iosSession) = newPairedSessions()

        for (i in 1L..5L) {
            val c1 = iosSession.encryptControl(JSONObject().put("t", "ping").put("ts", i))
            assertEquals(i, c1.getLong("c"))
            assertEquals(i, androidSession.decryptControl(c1)!!.getLong("ts"))

            val c2 = androidSession.encryptControl(JSONObject().put("t", "pong").put("ts", i))
            assertEquals(i, c2.getLong("c"))
            assertEquals(i, iosSession.decryptControl(c2)!!.getLong("ts"))

            val a3 = iosSession.encryptAudio("up-$i".toByteArray())
            val dec3 = androidSession.decryptAudio(a3)!!
            assertEquals(i, dec3.counter)
            assertEquals("up-$i", String(dec3.plaintext))

            val a4 = androidSession.encryptAudio("down-$i".toByteArray())
            val dec4 = iosSession.decryptAudio(a4)!!
            assertEquals(i, dec4.counter)
            assertEquals("down-$i", String(dec4.plaintext))
        }

        val bulk = JSONObject().put("t", "calls").put("items", "repeated-call-entry-".repeat(20))
        val b5 = androidSession.encryptBulk(bulk, allowDeflate = true)
        assertEquals(1, b5.getInt("z"))
        val decBulk = iosSession.decryptControl(b5)!!
        assertEquals("calls", decBulk.getString("t"))
        assertEquals(bulk.getString("items"), decBulk.getString("items"))
    }

    @Test
    fun ch5CompressionThresholdAndIncompressible() {
        val (androidSession, iosSession) = newPairedSessions()

        // Exactly 199 bytes -> must NOT compress
        val base199 = "{\"t\":\"contacts\",\"d\":\"\"}"
        val pad199 = 199 - base199.length
        val msg199 = "{\"t\":\"contacts\",\"d\":\"${"a".repeat(pad199)}\"}"
        assertEquals(199, msg199.toByteArray(Charsets.UTF_8).size)
        val env199 = androidSession.encryptBulkJson(msg199, "contacts", allowDeflate = true)
        assertFalse(env199.has("z"))
        assertEquals("a".repeat(pad199), iosSession.decryptControl(env199)!!.getString("d"))

        // Exactly 200 bytes compressible -> MUST set "z":1
        val pad200 = 200 - base199.length
        val msg200 = "{\"t\":\"contacts\",\"d\":\"${"a".repeat(pad200)}\"}"
        assertEquals(200, msg200.toByteArray(Charsets.UTF_8).size)
        val env200 = androidSession.encryptBulkJson(msg200, "contacts", allowDeflate = true)
        assertEquals(1, env200.getInt("z"))
        assertEquals("a".repeat(pad200), iosSession.decryptControl(env200)!!.getString("d"))

        // >= 200 bytes incompressible diverse UTF-8 -> compressed >= original -> omit "z"
        val incompBody = buildString {
            for (c in 33..126) {
                if (c != '"'.code && c != '\\'.code && c != '/'.code) append(c.toChar())
            }
            for (i in 0 until 30) append((0x00A1 + i * 17).toChar())
            for (i in 0 until 20) append((0x1200 + i * 331).toChar())
        }
        val msgRand = JSONObject().put("t", "contacts").put("d", incompBody)
        assertTrue(msgRand.toString().toByteArray(Charsets.UTF_8).size >= 200)
        val envRand = androidSession.encryptBulk(msgRand, allowDeflate = true)
        assertFalse("Incompressible payload must omit z", envRand.has("z"))
        assertEquals(incompBody, iosSession.decryptControl(envRand)!!.getString("d"))

        // Non-eligible type "ready" >= 200 bytes -> must NOT compress
        val msgReady = JSONObject().put("t", "ready").put("d", "x".repeat(250))
        val envReady = androidSession.encryptBulk(msgReady, allowDeflate = true)
        assertFalse(envReady.has("z"))
        assertEquals("x".repeat(250), iosSession.decryptControl(envReady)!!.getString("d"))

        // "z": 1 on Ch1 ("t":"x") must be rejected
        val ch1FakeZ = iosSession.encryptControl(JSONObject().put("t", "ping")).put("z", 1)
        assertNull(androidSession.decryptControl(ch1FakeZ))
        assertEquals("z", androidSession.lastError)
    }

    @Test
    fun ch3AndCh4SlidingWindowExactBoundaries() {
        val (androidSession, iosSession) = newPairedSessions()

        // Test Ch3 out-of-order: 10, 8, 9, 7, 11
        val ch3 = listOf(10L, 8L, 9L, 7L, 11L).associateWith { c ->
            iosSession.encryptAudio("p$c".toByteArray(), counterOverride = c)
        }
        for (c in listOf(10L, 8L, 9L, 7L, 11L)) {
            val dec = androidSession.decryptAudio(ch3.getValue(c))
            assertNotNull("Ch3 counter $c should succeed", dec)
            assertEquals(c, dec!!.counter)
        }
        // Duplicate diff=0 (11) rejected
        assertNull(androidSession.decryptAudio(ch3.getValue(11L)))

        // Test Ch4 out-of-order + exact diff=63 vs diff=64 + shift=63 vs shift=64 vs shift=130
        val f100 = androidSession.encryptAudio("f100".toByteArray(), counterOverride = 100L)
        val f37 = androidSession.encryptAudio("f37".toByteArray(), counterOverride = 37L)
        val f36 = androidSession.encryptAudio("f36".toByteArray(), counterOverride = 36L)
        assertEquals(100L, iosSession.decryptAudio(f100)!!.counter)
        assertEquals(37L, iosSession.decryptAudio(f37)!!.counter) // diff = 63 accepted
        assertNull(iosSession.decryptAudio(f37)) // duplicate diff = 63 rejected
        assertNull(iosSession.decryptAudio(f36)) // diff = 64 rejected

        // shift = 63 preserves bit 63 (counter 100 becomes bit 63 when advancing to 163)
        val f163 = androidSession.encryptAudio("f163".toByteArray(), counterOverride = 163L)
        assertEquals(163L, iosSession.decryptAudio(f163)!!.counter)
        assertEquals((1L shl 63) or 1L, iosSession.rxWindowMask(4))

        // shift = 64 resets mask to 1L (guarding against JVM mod-64 shift!)
        val f227 = androidSession.encryptAudio("f227".toByteArray(), counterOverride = 227L)
        assertEquals(227L, iosSession.decryptAudio(f227)!!.counter)
        assertEquals(1L, iosSession.rxWindowMask(4))

        // shift = 130 resets mask to 1L (guarding against 130 % 64 == 2!)
        val f357 = androidSession.encryptAudio("f357".toByteArray(), counterOverride = 357L)
        assertEquals(357L, iosSession.decryptAudio(f357)!!.counter)
        assertEquals(1L, iosSession.rxWindowMask(4))
    }

    @Test
    fun ch3Uint32Msb1AndMaxBoundaries() {
        val (androidSession, iosSession) = newPairedSessions()
        for (bigCounter in listOf(0x7FFFFFFFL, 0x80000000L, 0xFFFFFFFFL)) {
            val frame = iosSession.encryptAudio("hi-$bigCounter".toByteArray(), counterOverride = bigCounter)
            val dec = androidSession.decryptAudio(frame)
            assertNotNull("Expected unsigned uint32 counter $bigCounter to succeed", dec)
            assertEquals(bigCounter, dec!!.counter)
            assertEquals("hi-$bigCounter", String(dec.plaintext))
        }
    }

    @Test
    fun tamperedCiphertextTagOrCounterDoesNotPoisonWindow() {
        val (androidSession, iosSession) = newPairedSessions()

        // Ch1 tampered packet at c=10 does not advance maxRx[1]
        val good10 = iosSession.encryptControl(JSONObject().put("t", "ping"), counterOverride = 10L)
        val raw = LinkKeyManager.b64UrlDecode(good10.getString("d"))!!
        raw[0] = (raw[0].toInt() xor 0xFF).toByte()
        val tampered10 = JSONObject().put("t", "x").put("c", 10L).put("d", LinkKeyManager.b64UrlEncode(raw))
        assertNull(androidSession.decryptControl(tampered10))
        assertEquals("tag", androidSession.lastError)
        assertEquals(-1L, androidSession.maxRxCounter(1))
        assertNotNull(androidSession.decryptControl(good10))
        assertEquals(10L, androidSession.maxRxCounter(1))

        // Ch3 forged high-counter packet does not poison window
        val f100 = iosSession.encryptAudio("ok".toByteArray(), counterOverride = 100L)
        assertNotNull(androidSession.decryptAudio(f100))
        val forged = iosSession.encryptAudio("evil".toByteArray(), counterOverride = 99999L)
        forged[forged.size - 1] = (forged[forged.size - 1].toInt() xor 0x80).toByte()
        assertNull(androidSession.decryptAudio(forged))
        assertEquals(100L, androidSession.maxRxCounter(3))
        assertEquals(1L, androidSession.rxWindowMask(3))
    }

    @Test
    fun ch1MissingOrNegativeOrFloatCounterRejected() {
        val (androidSession, iosSession) = newPairedSessions()
        val valid = iosSession.encryptControl(JSONObject().put("t", "ping"), counterOverride = 0L)
        val dStr = valid.getString("d")

        val badEnvs = listOf(
            JSONObject().put("t", "x").put("d", dStr), // missing "c"
            JSONObject().put("t", "x").put("c", JSONObject.NULL).put("d", dStr),
            JSONObject().put("t", "x").put("c", -1).put("d", dStr),
            JSONObject().put("t", "x").put("c", "0").put("d", dStr),
            JSONObject().put("t", "x").put("c", true).put("d", dStr),
            JSONObject().put("t", "x").put("c", 1.5).put("d", dStr),
        )
        for (env in badEnvs) {
            assertNull("Expected $env to be rejected", androidSession.decryptControl(env))
            assertEquals("counter", androidSession.lastError)
            assertEquals(-1L, androidSession.maxRxCounter(1))
        }
    }

    @Test
    fun ch3FramesUnder20BytesRejected() {
        val (androidSession, _) = newPairedSessions()
        for (len in listOf(0, 1, 4, 19)) {
            assertNull(androidSession.decryptAudio(ByteArray(len)))
            assertEquals("length", androidSession.lastError)
        }
    }

    @Test
    fun invalidBase64OrNonJsonPlaintextOnCh1Rejected() {
        val (androidSession, iosSession) = newPairedSessions()

        // Invalid base64 (padded) -> "b64"
        assertNull(androidSession.decryptControl(JSONObject().put("t", "x").put("c", 1).put("d", "AAAA==")))
        assertEquals("b64", androidSession.lastError)
        assertEquals(-1L, androidSession.maxRxCounter(1))

        // Valid GCM encrypting "not json" -> "json" (counter advances since GCM tag verified)
        val badJsonEnv = iosSession.encryptControlJson("not json", counterOverride = 1L)
        assertNull(androidSession.decryptControl(badJsonEnv))
        assertEquals("json", androidSession.lastError)
        assertEquals(1L, androidSession.maxRxCounter(1))
    }

    @Test
    fun wrongSessionKeysOrCrossChannelNonceReuseRejected() {
        val (androidSession, iosSession) = newPairedSessions()
        val env = iosSession.encryptControl(JSONObject().put("t", "ping"))
        // iOS receiver uses androidToIphoneKey on Ch2; feeding iOS's own Ch1 packet must fail GCM tag
        assertNull(iosSession.decryptControl(env))
        assertEquals("tag", iosSession.lastError)

        val wrongKeySession = AesGcmSession(ByteArray(32) { 0x5A }, ByteArray(32) { 0x5B }, AesGcmSession.Role.ANDROID)
        assertNull(wrongKeySession.decryptControl(env))
        assertEquals("tag", wrongKeySession.lastError)
        assertNotNull(androidSession.decryptControl(env))
    }

    @Test
    fun concurrentTxEncryptionProducesStrictMonotonicCounters() {
        val (androidSession, iosSession) = newPairedSessions()
        val threads = 8
        val perThread = 200
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val ctrlEnvelopes = pool.invokeAll((0 until threads).map { t ->
                Callable {
                    (0 until perThread).map { i ->
                        androidSession.encryptControl(JSONObject().put("t", "ping").put("id", "$t-$i"))
                    }
                }
            }).flatMap { it.get() }.sortedBy { it.getLong("c") }

            assertEquals(threads * perThread, ctrlEnvelopes.size)
            for ((idx, env) in ctrlEnvelopes.withIndex()) {
                assertEquals((idx + 1).toLong(), env.getLong("c"))
                assertNotNull(iosSession.decryptControl(env))
            }

            val audioFrames = pool.invokeAll((0 until threads).map { t ->
                Callable {
                    (0 until perThread).map { i ->
                        androidSession.encryptAudio("a-$t-$i".toByteArray())
                    }
                }
            }).flatMap { it.get() }.sortedBy { frame ->
                ByteBuffer.wrap(frame, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
            }
            assertEquals(threads * perThread, audioFrames.size)
            val decoded = audioFrames.mapNotNull { iosSession.decryptAudio(it) }
            assertEquals(threads * perThread, decoded.size)
            assertEquals((1L..(threads * perThread).toLong()).toList(), decoded.map { it.counter })
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun emptyRawDeflateStreamAndCh5EmptyPayloadInflateCleanly() {
        val emptyRawDeflate = byteArrayOf(0x03, 0x00)
        assertArrayEquals(ByteArray(0), AesGcmSession.inflateRawBounded(emptyRawDeflate))

        try {
            AesGcmSession.inflateRawBounded(ByteArray(0))
            fail("Expected truncated empty input to throw DataFormatException")
        } catch (_: DataFormatException) {
            // expected
        }

        val (androidSession, iosSession) = newPairedSessions()
        val cipher = Cipher.getInstance(AesGcmSession.TRANSFORMATION)
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(androidSession.txKeyCopy(), "AES"),
            GCMParameterSpec(AesGcmSession.TAG_BITS, AesGcmSession.makeNonce(5, 1L)),
        )
        val ctPlusTag = cipher.doFinal(emptyRawDeflate)
        val env = JSONObject()
            .put("t", "xb")
            .put("c", 1L)
            .put("d", LinkKeyManager.b64UrlEncode(ctPlusTag))
            .put("z", 1)

        // Inflates cleanly to "" -> fails JSON parsing ("json"), never "inflate"
        assertNull(iosSession.decryptControl(env))
        assertEquals("json", iosSession.lastError)
        assertEquals(1L, iosSession.maxRxCounter(5))
    }

    @Test
    fun encryptAudioOutOfRangeCounterDoesNotMutateTxCounter() {
        val (androidSession, _) = newPairedSessions()
        assertEquals(0L, androidSession.currentTxCounter(4))
        try {
            androidSession.encryptAudio("bad".toByteArray(), counterOverride = 0x1_0000_0000L)
            fail("Expected out-of-range uint32 override to throw IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        assertEquals(0L, androidSession.currentTxCounter(4))
        androidSession.encryptAudio("ok".toByteArray())
        assertEquals(1L, androidSession.currentTxCounter(4))
    }
}