package com.blebridge.android.crypto

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class LinkKeyManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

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

    private fun keyPairFromVectors(obj: JSONObject): KeyPair {
        val dHex = obj.getString("priv_d_hex")
        val pubHex = obj.getString("pub_x962_hex")
        val priv = LinkKeyManager.privateKeyFromScalar(BigInteger(dHex, 16))
        val pub = LinkKeyManager.decodePublicKey(hexToBytes(pubHex))
        return KeyPair(pub, priv)
    }

    @Test
    fun qrAndPairVectorMatchesByteForByte() {
        val vectors = loadTestVectors().getJSONObject("qr_and_pair")
        val androidObj = vectors.getJSONObject("android_static")
        val iphoneObj = vectors.getJSONObject("iphone_static")

        val androidKp = keyPairFromVectors(androidObj)
        val iphoneKp = keyPairFromVectors(iphoneObj)

        val androidPub65 = LinkKeyManager.encodePublicKey(androidKp.public as ECPublicKey)
        val iphonePub65 = LinkKeyManager.encodePublicKey(iphoneKp.public as ECPublicKey)
        assertEquals(androidObj.getString("pub_x962_hex"), bytesToHex(androidPub65))
        assertEquals(androidObj.getString("pub_b64url"), LinkKeyManager.b64UrlEncode(androidPub65))
        assertEquals(iphoneObj.getString("pub_x962_hex"), bytesToHex(iphonePub65))
        assertEquals(iphoneObj.getString("pub_b64url"), LinkKeyManager.b64UrlEncode(iphonePub65))

        val qrToken = hexToBytes(vectors.getString("qr_token_hex"))
        assertEquals(vectors.getString("qr_token_b64url"), LinkKeyManager.b64UrlEncode(qrToken))
        val qrPayload = "${LinkKeyManager.QR_PREFIX}${LinkKeyManager.b64UrlEncode(androidPub65)}:${LinkKeyManager.b64UrlEncode(qrToken)}"
        assertEquals(vectors.getString("qr_payload"), qrPayload)

        val pairMac = LinkKeyManager.computePairMac(qrToken, iphonePub65, androidPub65)
        assertEquals(vectors.getString("pair_mac_hex"), bytesToHex(pairMac))
        assertEquals(vectors.getString("pair_mac_b64url"), LinkKeyManager.b64UrlEncode(pairMac))

        val pairMsg = JSONObject(vectors.getString("pair_json"))
        assertEquals("pair", pairMsg.getString("t"))
        assertEquals(iphoneObj.getString("pub_b64url"), pairMsg.getString("pub"))
        assertEquals(vectors.getString("pair_mac_b64url"), pairMsg.getString("mac"))
    }

    @Test
    fun helloAndKdfVectorMatchesByteForByte() {
        val root = loadTestVectors()
        val qrPair = root.getJSONObject("qr_and_pair")
        val helloVec = root.getJSONObject("hello_and_kdf")

        val androidStaticKp = keyPairFromVectors(qrPair.getJSONObject("android_static"))
        val iphoneStaticKp = keyPairFromVectors(qrPair.getJSONObject("iphone_static"))
        val iphoneEphKp = keyPairFromVectors(helloVec.getJSONObject("iphone_eph"))
        val androidEphKp = keyPairFromVectors(helloVec.getJSONObject("android_eph"))

        val ncIphone = hexToBytes(helloVec.getString("nc_iphone_hex"))
        val ncAndroid = hexToBytes(helloVec.getString("nc_android_hex"))
        val iphoneEph65 = LinkKeyManager.encodePublicKey(iphoneEphKp.public as ECPublicKey)
        val androidEph65 = LinkKeyManager.encodePublicKey(androidEphKp.public as ECPublicKey)

        val keysAndroid = LinkKeyManager.deriveBridgeV1Keys(
            myStaticPriv = androidStaticKp.private as ECPrivateKey,
            peerStaticPub = iphoneStaticKp.public as ECPublicKey,
            myEphPriv = androidEphKp.private as ECPrivateKey,
            peerEphPub = iphoneEphKp.public as ECPublicKey,
            ncIphone = ncIphone,
            ncAndroid = ncAndroid,
            iphoneEphPub65 = iphoneEph65,
            androidEphPub65 = androidEph65,
        )

        val keysIphone = LinkKeyManager.deriveBridgeV1Keys(
            myStaticPriv = iphoneStaticKp.private as ECPrivateKey,
            peerStaticPub = androidStaticKp.public as ECPublicKey,
            myEphPriv = iphoneEphKp.private as ECPrivateKey,
            peerEphPub = androidEphKp.public as ECPublicKey,
            ncIphone = ncIphone,
            ncAndroid = ncAndroid,
            iphoneEphPub65 = iphoneEph65,
            androidEphPub65 = androidEph65,
        )

        assertEquals(helloVec.getString("ecdh_static_hex"), bytesToHex(keysAndroid.ecdhStatic))
        assertEquals(helloVec.getString("ecdh_eph_hex"), bytesToHex(keysAndroid.ecdhEph))
        assertEquals(helloVec.getString("shared_secret_64B_hex"), bytesToHex(keysAndroid.shared))
        assertEquals(helloVec.getString("salt_32B_hex"), bytesToHex(keysAndroid.salt))
        assertEquals(helloVec.getString("info_139B_hex"), bytesToHex(keysAndroid.info))
        assertEquals(helloVec.getString("prk_32B_hex"), bytesToHex(keysAndroid.prk))
        assertEquals(helloVec.getString("iphoneToAndroidKey_32B_hex"), bytesToHex(keysAndroid.iphoneToAndroidKey))
        assertEquals(helloVec.getString("androidToIphoneKey_32B_hex"), bytesToHex(keysAndroid.androidToIphoneKey))
        assertEquals(helloVec.getString("macKey_32B_hex"), bytesToHex(keysAndroid.macKey))
        assertEquals(helloVec.getString("hello_ok_mac_hex"), bytesToHex(keysAndroid.helloOkMac))
        assertEquals(helloVec.getString("hello_ok_mac_b64url"), LinkKeyManager.b64UrlEncode(keysAndroid.helloOkMac))

        assertArrayEquals(keysAndroid.iphoneToAndroidKey, keysIphone.iphoneToAndroidKey)
        assertArrayEquals(keysAndroid.androidToIphoneKey, keysIphone.androidToIphoneKey)
        assertArrayEquals(keysAndroid.macKey, keysIphone.macKey)
        assertArrayEquals(keysAndroid.helloOkMac, keysIphone.helloOkMac)

        val expectedHelloOk = JSONObject(helloVec.getString("hello_ok_json"))
        assertEquals("hello_ok", expectedHelloOk.getString("t"))
        assertEquals(LinkKeyManager.b64UrlEncode(androidEph65), expectedHelloOk.getString("e"))
        assertEquals(helloVec.getString("nc_android_b64url"), expectedHelloOk.getString("nc"))
        assertEquals(helloVec.getString("hello_ok_mac_b64url"), expectedHelloOk.getString("mac"))
    }

    @Test
    fun advertisingTokenVectorMatchesByteForByte() {
        val root = loadTestVectors()
        val qrPair = root.getJSONObject("qr_and_pair")
        val advVec = root.getJSONObject("advertising_token")

        val androidKp = keyPairFromVectors(qrPair.getJSONObject("android_static"))
        val iphoneKp = keyPairFromVectors(qrPair.getJSONObject("iphone_static"))

        val advKey = LinkKeyManager.computeAdvKey(
            androidKp.private as ECPrivateKey,
            iphoneKp.public as ECPublicKey,
        )
        assertEquals(advVec.getString("adv_key_hex"), bytesToHex(advKey))

        val dir = tempFolder.newFolder("adv_vec")
        File(dir, "static.key").writeBytes(androidKp.private.encoded)
        File(dir, "static.pub").writeBytes(LinkKeyManager.encodePublicKey(androidKp.public as ECPublicKey))
        val mgr = LinkKeyManager(dir)

        val rand2 = hexToBytes(advVec.getString("rand_2B_hex"))
        val iphonePub65 = hexToBytes(qrPair.getJSONObject("iphone_static").getString("pub_x962_hex"))
        val mfrData = mgr.buildRotatingAdvData(peerPub65 = iphonePub65, rand2Override = rand2)
        assertNotNull(mfrData)
        assertEquals(advVec.getString("mfr_data_6B_hex"), bytesToHex(mfrData!!))
        assertEquals(advVec.getString("tag_4B_hex"), bytesToHex(mfrData.copyOfRange(2, 6)))
    }

    @Test
    fun staticKeypairPersistedAcrossReloads() {
        val dir = tempFolder.newFolder("link_persist")
        val mgr1 = LinkKeyManager(dir)
        val pub1 = mgr1.getStaticPublicKeyBytes()
        assertEquals(65, pub1.size)
        assertEquals(0x04.toByte(), pub1[0])

        val tmpFiles = dir.listFiles()?.filter { it.name.contains(".tmp") }.orEmpty()
        assertTrue("No temp files should remain: $tmpFiles", tmpFiles.isEmpty())

        val mgr2 = LinkKeyManager(dir)
        assertArrayEquals(pub1, mgr2.getStaticPublicKeyBytes())
    }

    @Test
    fun pairAndVerifySuccessClearsWindowAndForgotten() {
        val dir = tempFolder.newFolder("link_pair")
        val mgr = LinkKeyManager(dir)
        val androidPub65 = mgr.getStaticPublicKeyBytes()

        val iphoneKp = LinkKeyManager.generateKeyPair()
        val iphonePub65 = LinkKeyManager.encodePublicKey(iphoneKp.public as ECPublicKey)
        val token = ByteArray(16) { (it + 1).toByte() }
        val qr = mgr.openQrPairing(nowMs = 1_000L, tokenOverride = token)
        assertTrue(qr.startsWith(LinkKeyManager.QR_PREFIX))
        assertFalse(qr.contains("="))
        assertTrue(mgr.isPairingWindowOpen(nowMs = 1_000L))

        File(dir, "forgotten.pub").writeBytes(iphonePub65)
        assertTrue(File(dir, "forgotten.pub").exists())

        val mac = LinkKeyManager.computePairMac(token, iphonePub65, androidPub65)
        val pairMsg = JSONObject()
            .put("t", "pair")
            .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
            .put("mac", LinkKeyManager.b64UrlEncode(mac))

        val result = mgr.handlePair(pairMsg, nowMs = 10_000L)
        assertEquals("pair_ok", result.reply.getString("t"))
        assertTrue(result.paired)
        assertFalse(result.replacedDifferentPeer)
        assertFalse(mgr.isPairingWindowOpen(nowMs = 10_000L))
        assertFalse(File(dir, "forgotten.pub").exists())
        assertTrue(File(dir, "iphone.pub").isFile)
        assertArrayEquals(iphonePub65, mgr.getPairedPublicKeyBytes())

        val reloaded = LinkKeyManager(dir)
        assertTrue(reloaded.isPaired())
        assertArrayEquals(iphonePub65, reloaded.getPairedPublicKeyBytes())
    }

    @Test
    fun rePairWithDifferentIphoneReplacesAndReportsFlag() {
        val dir = tempFolder.newFolder("link_repair")
        val mgr = LinkKeyManager(dir)
        val androidPub65 = mgr.getStaticPublicKeyBytes()

        val peerA = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        val peerB = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)

        val tok1 = ByteArray(16) { 0x11 }
        mgr.openQrPairing(nowMs = 1_000L, tokenOverride = tok1)
        val res1 = mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(peerA))
                .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok1, peerA, androidPub65))),
            nowMs = 2_000L,
        )
        assertTrue(res1.paired)
        assertFalse(res1.replacedDifferentPeer)

        // Same peer re-pairing should report replacedDifferentPeer = false
        val tok2 = ByteArray(16) { 0x22 }
        mgr.openQrPairing(nowMs = 3_000L, tokenOverride = tok2)
        val resSame = mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(peerA))
                .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok2, peerA, androidPub65))),
            nowMs = 4_000L,
        )
        assertTrue(resSame.paired)
        assertFalse(resSame.replacedDifferentPeer)

        // Different peer pairing should report replacedDifferentPeer = true
        val tok3 = ByteArray(16) { 0x33 }
        mgr.openQrPairing(nowMs = 5_000L, tokenOverride = tok3)
        val resDiff = mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(peerB))
                .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok3, peerB, androidPub65))),
            nowMs = 6_000L,
        )
        assertTrue(resDiff.paired)
        assertTrue(resDiff.replacedDifferentPeer)
        assertArrayEquals(peerB, mgr.getPairedPublicKeyBytes())
    }

    @Test
    fun unpairKeepForgottenAnd30DayExpiry() {
        val dir = tempFolder.newFolder("link_forget")
        val mgr = LinkKeyManager(dir)
        val androidPub65 = mgr.getStaticPublicKeyBytes()
        val iphoneKp = LinkKeyManager.generateKeyPair()
        val iphonePub65 = LinkKeyManager.encodePublicKey(iphoneKp.public as ECPublicKey)

        val tok = ByteArray(16) { 0x55 }
        mgr.openQrPairing(nowMs = 1_000L, tokenOverride = tok)
        mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
                .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok, iphonePub65, androidPub65))),
            nowMs = 2_000L,
        )

        val forgetTime = 100_000L
        mgr.forget(notifyPhone = true, nowMs = forgetTime)
        assertFalse(mgr.isPaired())
        assertNull(mgr.getPairedPublicKeyBytes())
        assertFalse(File(dir, "iphone.pub").exists())
        assertTrue(File(dir, "forgotten.pub").isFile)

        // Exact 30-day boundary still valid and allows hello with isForgottenPeer=true
        val atBoundary = forgetTime + LinkKeyManager.FORGOTTEN_MAX_AGE_MS
        assertArrayEquals(iphonePub65, mgr.getForgottenPublicKeyBytes(nowMs = atBoundary))

        val ephPub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        val helloRes = mgr.handleHello(
            JSONObject()
                .put("t", "hello")
                .put("e", LinkKeyManager.b64UrlEncode(ephPub65))
                .put("nc", LinkKeyManager.b64UrlEncode(ByteArray(16) { 0x07 })),
            nowMs = atBoundary,
        )
        assertEquals("hello_ok", helloRes.reply.getString("t"))
        assertNotNull(helloRes.session)
        assertTrue(helloRes.isForgottenPeer)

        // 1ms past 30-day TTL deletes forgotten.pub and returns null
        assertNull(mgr.getForgottenPublicKeyBytes(nowMs = atBoundary + 1L))
        assertFalse(File(dir, "forgotten.pub").exists())
    }

    @Test
    fun unpairRemoteAndFullReset() {
        val dir = tempFolder.newFolder("link_reset")
        val mgr = LinkKeyManager(dir)
        val originalStatic = mgr.getStaticPublicKeyBytes()
        val iphonePub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        val tok = ByteArray(16) { 0x66 }
        mgr.openQrPairing(nowMs = 1_000L, tokenOverride = tok)
        mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
                .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok, iphonePub65, originalStatic))),
            nowMs = 2_000L,
        )

        mgr.forget(notifyPhone = false, nowMs = 3_000L)
        assertFalse(mgr.isPaired())
        assertNull(mgr.getForgottenPublicKeyBytes(nowMs = 3_000L))
        assertFalse(File(dir, "iphone.pub").exists())
        assertFalse(File(dir, "forgotten.pub").exists())

        mgr.reset()
        val newStatic = mgr.getStaticPublicKeyBytes()
        assertFalse(originalStatic.contentEquals(newStatic))
        assertFalse(mgr.isPaired())
    }

    private fun derivePublicKeyFromScalar(d: BigInteger): ECPublicKey {
        val spec = LinkKeyManager.ecParameterSpec
        val p = (spec.curve.field as ECFieldFp).p
        val a = spec.curve.a
        val two = BigInteger.valueOf(2L)
        val three = BigInteger.valueOf(3L)

        fun ecAdd(p1: ECPoint, p2: ECPoint): ECPoint {
            if (p1 == ECPoint.POINT_INFINITY) return p2
            if (p2 == ECPoint.POINT_INFINITY) return p1
            val x1 = p1.affineX
            val y1 = p1.affineY
            val x2 = p2.affineX
            val y2 = p2.affineY
            if (x1 == x2) {
                if (y1 != y2 || y1.signum() == 0) return ECPoint.POINT_INFINITY
                val lam = x1.multiply(x1).multiply(three).add(a)
                    .multiply(y1.multiply(two).modInverse(p))
                    .mod(p)
                val x3 = lam.multiply(lam).subtract(x1.multiply(two)).mod(p)
                val y3 = lam.multiply(x1.subtract(x3)).subtract(y1).mod(p)
                return ECPoint(x3, y3)
            }
            val lam = y2.subtract(y1).multiply(x2.subtract(x1).modInverse(p)).mod(p)
            val x3 = lam.multiply(lam).subtract(x1).subtract(x2).mod(p)
            val y3 = lam.multiply(x1.subtract(x3)).subtract(y1).mod(p)
            return ECPoint(x3, y3)
        }

        var result = ECPoint.POINT_INFINITY
        var current = spec.generator
        for (bit in 0 until d.bitLength()) {
            if (d.testBit(bit)) {
                result = ecAdd(result, current)
            }
            current = ecAdd(current, current)
        }
        val kf = KeyFactory.getInstance("EC")
        return kf.generatePublic(ECPublicKeySpec(result, spec)) as ECPublicKey
    }

    @Test
    fun pointEncodingPadding31BAnd33BSignByte() {
        // Deterministic P-256 scalars producing MSB=1 (33B BigInteger.toByteArray) and leading-zero (31B) coordinates:
        // d = 4 -> xLen = 33, yLen = 33
        // d = 43 -> xLen = 33, yLen = 31
        // d = 379 -> xLen = 31, yLen = 33
        val peerPriv = LinkKeyManager.privateKeyFromScalar(BigInteger.valueOf(7L))
        val peerPub = derivePublicKeyFromScalar(BigInteger.valueOf(7L))

        var saw33ByteX = false
        var saw33ByteY = false
        var saw31ByteX = false
        var saw31ByteY = false

        for (scalarLong in listOf(4L, 43L, 379L)) {
            val d = BigInteger.valueOf(scalarLong)
            val priv = LinkKeyManager.privateKeyFromScalar(d)
            val pub = derivePublicKeyFromScalar(d)
            assertArrayEquals(
                "ECDH mismatch for deterministic scalar d=$scalarLong",
                LinkKeyManager.ecdh(priv, peerPub),
                LinkKeyManager.ecdh(peerPriv, pub),
            )

            val xLen = pub.w.affineX.toByteArray().size
            val yLen = pub.w.affineY.toByteArray().size
            if (xLen == 33) saw33ByteX = true
            if (yLen == 33) saw33ByteY = true
            if (xLen <= 31) saw31ByteX = true
            if (yLen <= 31) saw31ByteY = true

            val encoded = LinkKeyManager.encodePublicKey(pub)
            assertEquals(65, encoded.size)
            assertEquals(0x04.toByte(), encoded[0])
            val decoded = LinkKeyManager.decodePublicKey(encoded)
            assertEquals(pub.w, decoded.w)
        }

        assertTrue("Expected deterministic 33B X coordinate", saw33ByteX)
        assertTrue("Expected deterministic 33B Y coordinate", saw33ByteY)
        assertTrue("Expected deterministic <=31B X coordinate", saw31ByteX)
        assertTrue("Expected deterministic <=31B Y coordinate", saw31ByteY)
    }

    @Test
    fun qrWindowExactExpiry300000Ms() {
        val dir = tempFolder.newFolder("link_expiry")
        val mgr = LinkKeyManager(dir)
        val androidPub65 = mgr.getStaticPublicKeyBytes()
        val iphonePub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        val tok = ByteArray(16) { 0x42 }

        mgr.openQrPairing(nowMs = 1_000L, tokenOverride = tok)
        val exactExpiry = 1_000L + LinkKeyManager.QR_TTL_MS
        assertTrue(mgr.isPairingWindowOpen(nowMs = exactExpiry))
        assertFalse(mgr.isPairingWindowOpen(nowMs = exactExpiry + 1L))

        val pairMsg = JSONObject()
            .put("t", "pair")
            .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
            .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok, iphonePub65, androidPub65)))

        // At exactExpiry + 1 ms, pairing fails with "pairing window closed"
        val expiredRes = mgr.handlePair(pairMsg, nowMs = exactExpiry + 1L)
        assertEquals("pair_err", expiredRes.reply.getString("t"))
        assertEquals("pairing window closed", expiredRes.reply.getString("err"))
        assertFalse(expiredRes.paired)

        // At exactExpiry (now <= expiresAt), pairing succeeds!
        val okRes = mgr.handlePair(pairMsg, nowMs = exactExpiry)
        assertEquals("pair_ok", okRes.reply.getString("t"))
        assertTrue(okRes.paired)
    }

    @Test
    fun pairRejectedWhenWindowNeverOpenedOrClosed() {
        val dir = tempFolder.newFolder("link_closed")
        val mgr = LinkKeyManager(dir)
        val iphonePub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        val res = mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
                .put("mac", LinkKeyManager.b64UrlEncode(ByteArray(32))),
            nowMs = 5_000L,
        )
        assertEquals("pair_err", res.reply.getString("t"))
        assertEquals("pairing window closed", res.reply.getString("err"))
        assertFalse(mgr.isPaired())
    }

    @Test
    fun pairRejectedOnTamperedMacOrWrongTokenLeavesWindowOpen() {
        val dir = tempFolder.newFolder("link_bad_mac")
        val mgr = LinkKeyManager(dir)
        val androidPub65 = mgr.getStaticPublicKeyBytes()
        val iphonePub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        val tok = ByteArray(16) { 0x77 }
        mgr.openQrPairing(nowMs = 1_000L, tokenOverride = tok)

        val goodMac = LinkKeyManager.computePairMac(tok, iphonePub65, androidPub65)
        val badMac = goodMac.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        val badRes = mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
                .put("mac", LinkKeyManager.b64UrlEncode(badMac)),
            nowMs = 2_000L,
        )
        assertEquals("pair_err", badRes.reply.getString("t"))
        assertEquals("bad code", badRes.reply.getString("err"))
        assertFalse(mgr.isPaired())
        assertTrue("Window must stay open after bad MAC", mgr.isPairingWindowOpen(nowMs = 2_000L))

        // Subsequent valid pair still succeeds
        val okRes = mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
                .put("mac", LinkKeyManager.b64UrlEncode(goodMac)),
            nowMs = 3_000L,
        )
        assertEquals("pair_ok", okRes.reply.getString("t"))
        assertTrue(okRes.paired)
    }

    @Test
    fun decodeRejectsInvalidX962PointsAndPaddedBase64() {
        val badPoints = listOf(
            ByteArray(64) { 0x04 },
            ByteArray(66) { 0x04 },
            ByteArray(33) { if (it == 0) 0x02 else 0x01 },
            ByteArray(65) { if (it == 0) 0x05 else 0x01 },
            ByteArray(65) { if (it == 0) 0x04 else 0x00 }, // point at infinity
            ByteArray(65) { if (it == 0) 0x04 else 0x01 }, // off-curve
            ByteArray(65) { if (it == 0) 0x04 else 0xFF.toByte() }, // x, y >= p
        )
        for (pt in badPoints) {
            try {
                LinkKeyManager.decodePublicKey(pt)
                fail("Expected decodePublicKey to reject invalid point of size ${pt.size}")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }

        // Strict Base64url rejects '=', '+', '/', whitespace
        assertNull(LinkKeyManager.b64UrlDecode("AQEBAQEBAQEBAQEBAQEBAQ=="))
        assertNull(LinkKeyManager.b64UrlDecode("ab+d"))
        assertNull(LinkKeyManager.b64UrlDecode("ab/d"))
        assertNull(LinkKeyManager.b64UrlDecode("abcd "))
        assertNull(LinkKeyManager.b64UrlDecode("ab\ncd"))
    }

    @Test
    fun helloRejectedWhenUnpairedOrBadInputs() {
        val dir = tempFolder.newFolder("link_hello_err")
        val mgr = LinkKeyManager(dir)
        val ephPub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)

        // Unpaired -> "bridge not paired"
        val resUnpaired = mgr.handleHello(
            JSONObject()
                .put("t", "hello")
                .put("e", LinkKeyManager.b64UrlEncode(ephPub65))
                .put("nc", LinkKeyManager.b64UrlEncode(ByteArray(16) { 0x01 })),
            nowMs = 1_000L,
        )
        assertEquals("hello_err", resUnpaired.reply.getString("t"))
        assertEquals("bridge not paired", resUnpaired.reply.getString("err"))
        assertNull(resUnpaired.session)

        // Pair peer
        val tok = ByteArray(16) { 0x88.toByte() }
        val iphonePub65 = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
        mgr.openQrPairing(nowMs = 1_000L, tokenOverride = tok)
        mgr.handlePair(
            JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphonePub65))
                .put("mac", LinkKeyManager.b64UrlEncode(LinkKeyManager.computePairMac(tok, iphonePub65, mgr.getStaticPublicKeyBytes()))),
            nowMs = 2_000L,
        )

        // Invalid nonce lengths (15B, 17B) or padded base64 -> "not paired with this bridge"
        for (badNc in listOf(
            LinkKeyManager.b64UrlEncode(ByteArray(15) { 0x01 }),
            LinkKeyManager.b64UrlEncode(ByteArray(17) { 0x01 }),
            "AQEBAQEBAQEBAQEBAQEBAQ==",
        )) {
            val resBadNc = mgr.handleHello(
                JSONObject()
                    .put("t", "hello")
                    .put("e", LinkKeyManager.b64UrlEncode(ephPub65))
                    .put("nc", badNc),
                nowMs = 3_000L,
            )
            assertEquals("hello_err", resBadNc.reply.getString("t"))
            assertEquals("not paired with this bridge", resBadNc.reply.getString("err"))
            assertNull(resBadNc.session)
        }

        // Off-curve ephemeral public key -> "not paired with this bridge"
        val offCurve = ByteArray(65) { if (it == 0) 0x04 else 0x01 }
        val resBadE = mgr.handleHello(
            JSONObject()
                .put("t", "hello")
                .put("e", LinkKeyManager.b64UrlEncode(offCurve))
                .put("nc", LinkKeyManager.b64UrlEncode(ByteArray(16) { 0x01 })),
            nowMs = 3_000L,
        )
        assertEquals("hello_err", resBadE.reply.getString("t"))
        assertEquals("not paired with this bridge", resBadE.reply.getString("err"))
        assertNull(resBadE.session)
    }

    @Test
    fun corruptStaticKeyFileRegeneratesCleanly() {
        val dir = tempFolder.newFolder("link_corrupt")
        File(dir, "static.key").writeBytes(byteArrayOf(1, 2, 3, 4, 5))
        File(dir, "static.pub").writeBytes(byteArrayOf(6, 7, 8, 9))

        val mgr = LinkKeyManager(dir)
        val pub65 = mgr.getStaticPublicKeyBytes()
        assertEquals(65, pub65.size)
        assertEquals(0x04.toByte(), pub65[0])
        val reloaded = LinkKeyManager(dir)
        assertArrayEquals(pub65, reloaded.getStaticPublicKeyBytes())
    }

    @Test
    fun concurrentQrAndPairCallsAreThreadSafe() {
        val dir = tempFolder.newFolder("link_concurrent")
        val mgr = LinkKeyManager(dir)
        val pool = Executors.newFixedThreadPool(6)
        try {
            val tasks = (1..24).map { idx ->
                Callable {
                    val tok = ByteArray(16) { idx.toByte() }
                    val uri = mgr.openQrPairing(nowMs = 1_000L + idx, tokenOverride = tok)
                    assertTrue(uri.startsWith(LinkKeyManager.QR_PREFIX))
                    val peer = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
                    val mac = LinkKeyManager.computePairMac(tok, peer, mgr.getStaticPublicKeyBytes())
                    mgr.handlePair(
                        JSONObject()
                            .put("t", "pair")
                            .put("pub", LinkKeyManager.b64UrlEncode(peer))
                            .put("mac", LinkKeyManager.b64UrlEncode(mac)),
                        nowMs = 1_000L + idx,
                    )
                    if (mgr.isPaired()) {
                        val eph = LinkKeyManager.encodePublicKey(LinkKeyManager.generateKeyPair().public as ECPublicKey)
                        mgr.handleHello(
                            JSONObject()
                                .put("t", "hello")
                                .put("e", LinkKeyManager.b64UrlEncode(eph))
                                .put("nc", LinkKeyManager.b64UrlEncode(ByteArray(16) { idx.toByte() })),
                            nowMs = 2_000L + idx,
                        )
                    }
                }
            }
            for (future in pool.invokeAll(tasks)) {
                future.get()
            }
            val tmpFiles = dir.listFiles()?.filter { it.name.contains(".tmp") }.orEmpty()
            assertTrue("No temp files left after concurrent mutations", tmpFiles.isEmpty())
        } finally {
            pool.shutdownNow()
        }
    }
}
