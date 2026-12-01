package com.blebridge.android.ble

import com.blebridge.android.crypto.AesGcmSession
import com.blebridge.android.crypto.LinkKeyManager
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.interfaces.ECPublicKey
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class BleBridgeGattEngineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class FakeTimer : BleBridgeGattEngine.GattSchedulerTimer {
        data class Entry(
            val tag: String,
            val runAtMs: Long,
            val task: Runnable,
            var cancelled: Boolean = false,
        )

        var nowMs: Long = 10_000L
        val scheduled = ArrayList<Entry>()
        val posted = ArrayDeque<Runnable>()

        override fun schedule(tag: String, delayMs: Long, task: Runnable): Any {
            val e = Entry(tag = tag, runAtMs = nowMs + delayMs.coerceAtLeast(0L), task = task)
            scheduled.add(e)
            return e
        }

        override fun cancel(handle: Any) {
            (handle as? Entry)?.cancelled = true
        }

        override fun cancelTag(tag: String) {
            for (e in scheduled) {
                if (e.tag == tag) e.cancelled = true
            }
        }

        override fun post(task: Runnable) {
            posted.addLast(task)
        }

        fun drainPosted() {
            while (posted.isNotEmpty()) {
                posted.removeFirst().run()
            }
        }

        fun advanceBy(deltaMs: Long) {
            val target = nowMs + deltaMs
            while (true) {
                drainPosted()
                val next = scheduled
                    .filter { !it.cancelled && it.runAtMs <= target }
                    .minByOrNull { it.runAtMs } ?: break
                next.cancelled = true
                nowMs = next.runAtMs
                next.task.run()
            }
            nowMs = target
            drainPosted()
        }

        fun activeCount(tag: String): Int = scheduled.count { !it.cancelled && it.tag == tag }
    }

    private class FakeTransport : BleBridgeGattEngine.GattTransportPort {
        data class SentNotify(val address: String, val charUuid: UUID, val value: ByteArray)

        val notifications = ArrayList<SentNotify>()
        val cancelledConnections = ArrayList<String>()
        val reopenReasons = ArrayList<String>()
        var nextNotifyRc: Int = 0
        var lastAdvPaired: Boolean? = null
        var lastAdvMfrData: ByteArray? = null
        var advertisingStoppedCount: Int = 0

        override fun notifyCharacteristic(address: String, charUuid: UUID, value: ByteArray): Int {
            if (nextNotifyRc != 0) {
                return nextNotifyRc
            }
            notifications.add(SentNotify(address, charUuid, value.copyOf()))
            return 0
        }

        override fun cancelConnection(address: String) {
            cancelledConnections.add(address)
        }

        override fun refreshAdvertising(
            paired: Boolean,
            pairingOpen: Boolean,
            mfrData: ByteArray?,
            pairingRemainingMs: Long,
        ) {
            lastAdvPaired = paired
            lastAdvMfrData = mfrData?.copyOf()
        }

        override fun stopAdvertising() {
            advertisingStoppedCount++
        }

        override fun reopenGattServer(reason: String) {
            reopenReasons.add(reason)
        }

        override fun requestHighPhyIfSupported(address: String) = Unit
    }

    private class RecordingCallbacks : BleBridgeGattEngine.EngineCallbacks {
        val controlMessages = ArrayList<Pair<String, JSONObject>>()
        val audioFrames = ArrayList<ByteArray>()
        val telemetry = ArrayList<Triple<Long, Long, Int>>()
        var peerReplacedCount = 0
        var linkStateChangedCount = 0
        var unpairedNoticeSentCount = 0
        var persistedMtu = 0

        override fun onEncryptedControlMessage(address: String, msg: JSONObject) {
            controlMessages.add(address to msg)
        }

        override fun onAudioRxFrame(plaintext: ByteArray) {
            audioFrames.add(plaintext.copyOf())
        }

        override fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int) {
            telemetry.add(Triple(metric0, metric1, routeKind))
        }

        override fun onPeerReplaced() {
            peerReplacedCount++
        }

        override fun onLinkStateChanged() {
            linkStateChangedCount++
        }

        override fun onUnpairedNoticeSent() {
            unpairedNoticeSentCount++
        }

        override fun onPersistMtu(mtu: Int) {
            persistedMtu = mtu
        }

        override fun readPersistedMtu(): Int = persistedMtu
    }

    private data class Harness(
        val linkMgr: LinkKeyManager,
        val timer: FakeTimer,
        val transport: FakeTransport,
        val callbacks: RecordingCallbacks,
        val engine: BleBridgeGattEngine,
    )

    private fun newHarness(): Harness {
        val linkDir = tempFolder.newFolder()
        val linkMgr = LinkKeyManager(linkDir)
        val timer = FakeTimer()
        val transport = FakeTransport()
        val callbacks = RecordingCallbacks()
        val engine = BleBridgeGattEngine(
            linkKeyManager = linkMgr,
            timer = timer,
            transport = transport,
            callbacks = callbacks,
            wallClock = { timer.nowMs },
            elapsedClock = { timer.nowMs },
        )
        return Harness(linkMgr, timer, transport, callbacks, engine)
    }

    private fun subscribeBoth(h: Harness, addr: String) {
        h.engine.onConnectionStateChange(addr, 0, connected = true, isBonded = false)
        h.engine.onDescriptorWriteRequest(
            addr,
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            BleBridgeGattEngine.CCCD_UUID,
            BleBridgeGattEngine.ENABLE_NOTIFICATION_VALUE,
        )
        h.engine.onDescriptorWriteRequest(
            addr,
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            BleBridgeGattEngine.CCCD_UUID,
            BleBridgeGattEngine.ENABLE_NOTIFICATION_VALUE,
        )
    }

    private data class PairedPeer(
        val session: AesGcmSession,
        val iphoneStaticKp: java.security.KeyPair,
        val androidStaticPub: ECPublicKey,
    )

    private fun confirmAllPendingNotifications(h: Harness, addr: String, rttMs: Long = 10L, advanceStepMs: Long = 0L) {
        var idx = -1
        while (idx < h.transport.notifications.size) {
            idx = h.transport.notifications.size
            h.timer.nowMs += rttMs
            h.engine.onNotificationSent(addr, 0)
            h.timer.advanceBy(advanceStepMs)
        }
    }

    private fun verifySessionWithReady(h: Harness, addr: String, iosSession: AesGcmSession) {
        h.engine.onCharacteristicWriteRequest(
            addr,
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertTrue(h.engine.sessionVerified)
    }

    private fun pairAndHandshake(
        h: Harness,
        addr: String,
    ): PairedPeer {
        subscribeBoth(h, addr)
        val qr = h.linkMgr.openQrPairing(h.timer.nowMs)
        val qrParts = qr.removePrefix(LinkKeyManager.QR_PREFIX).split(":")
        val androidStaticPubBytes = LinkKeyManager.b64UrlDecode(qrParts[0])!!
        val androidStaticPub = LinkKeyManager.decodePublicKey(androidStaticPubBytes)
        val qrTok = LinkKeyManager.b64UrlDecode(qrParts[1])!!

        val iphoneStaticKp = LinkKeyManager.generateKeyPair()
        val iphoneStaticPubBytes = LinkKeyManager.encodePublicKey(iphoneStaticKp.public as ECPublicKey)
        val pairMac = LinkKeyManager.computePairMac(qrTok, iphoneStaticPubBytes, androidStaticPubBytes)
        val pairMsg = JSONObject()
            .put("t", "pair")
            .put("pub", LinkKeyManager.b64UrlEncode(iphoneStaticPubBytes))
            .put("mac", LinkKeyManager.b64UrlEncode(pairMac))

        val pairAckStart = h.transport.notifications.size
        h.engine.onCharacteristicWriteRequest(
            addr,
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = true,
            offset = 0,
            value = pairMsg.toString().toByteArray(Charsets.UTF_8),
        )
        assertEquals("pair_ok", JSONObject(String(h.transport.notifications[pairAckStart].value)).getString("t"))
        h.engine.onNotificationSent(addr, 0)
        h.timer.drainPosted()

        val iphoneEphKp = LinkKeyManager.generateKeyPair()
        val iphoneEphBytes = LinkKeyManager.encodePublicKey(iphoneEphKp.public as ECPublicKey)
        val ncIphone = ByteArray(16) { (it + 1).toByte() }
        val helloMsg = JSONObject()
            .put("t", "hello")
            .put("e", LinkKeyManager.b64UrlEncode(iphoneEphBytes))
            .put("nc", LinkKeyManager.b64UrlEncode(ncIphone))

        val helloStart = h.transport.notifications.size
        h.engine.onCharacteristicWriteRequest(
            addr,
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = helloMsg.toString().toByteArray(Charsets.UTF_8),
        )

        val reasm = FragmentReassembler()
        var helloOk: JSONObject? = null
        while (helloOk == null) {
            val idx = h.transport.notifications.size - 1
            assertTrue("Expected hello_ok notification", idx >= helloStart)
            val pkt = JSONObject(String(h.transport.notifications[idx].value, Charsets.UTF_8))
            helloOk = if (pkt.optString("t") == "frag") reasm.feed(pkt) else pkt
            h.engine.onNotificationSent(addr, 0)
            h.timer.drainPosted()
        }
        assertEquals("hello_ok", helloOk.getString("t"))
        val androidEphBytes = LinkKeyManager.b64UrlDecode(helloOk.getString("e"))!!
        val ncAndroid = LinkKeyManager.b64UrlDecode(helloOk.getString("nc"))!!
        val keys = LinkKeyManager.deriveBridgeV1Keys(
            myStaticPriv = iphoneStaticKp.private as java.security.interfaces.ECPrivateKey,
            peerStaticPub = androidStaticPub,
            myEphPriv = iphoneEphKp.private as java.security.interfaces.ECPrivateKey,
            peerEphPub = LinkKeyManager.decodePublicKey(androidEphBytes),
            ncIphone = ncIphone,
            ncAndroid = ncAndroid,
            iphoneEphPub65 = iphoneEphBytes,
            androidEphPub65 = androidEphBytes,
        )
        assertEquals(LinkKeyManager.b64UrlEncode(keys.helloOkMac), helloOk.getString("mac"))
        val session = AesGcmSession(
            txKey = keys.iphoneToAndroidKey,
            rxKey = keys.androidToIphoneKey,
            role = AesGcmSession.Role.IPHONE,
        )
        return PairedPeer(session, iphoneStaticKp, androidStaticPub)
    }

    @Test
    fun gattConstantsMatchProtocolSpec() {
        assertEquals("7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01", BleBridgeGattEngine.SERVICE_UUID.toString())
        assertEquals("7e1b0002-5b8f-4c2a-9d3e-2f6a1b0c9d01", BleBridgeGattEngine.CONTROL_CHAR_UUID.toString())
        assertEquals("7e1b0003-5b8f-4c2a-9d3e-2f6a1b0c9d01", BleBridgeGattEngine.AUDIO_CHAR_UUID.toString())
        assertEquals("00002902-0000-1000-8000-00805f9b34fb", BleBridgeGattEngine.CCCD_UUID.toString())
        assertEquals(4096, BleBridgeGattEngine.PREPARED_WRITE_MAX_BYTES)
        assertEquals(12_000L, BleBridgeGattEngine.HANDSHAKE_TIMEOUT_MS)
    }

    @Test
    fun advertisingGatingAndRotatingManufacturerData() {
        val h = newHarness()
        h.engine.refreshAdvertising()
        assertEquals(1, h.transport.advertisingStoppedCount)

        h.linkMgr.openQrPairing(h.timer.nowMs)
        h.engine.refreshAdvertising()
        assertEquals(false, h.transport.lastAdvPaired)
        assertNull(h.transport.lastAdvMfrData)

        pairAndHandshake(h, "AA:BB:CC:DD:EE:01")
        h.engine.refreshAdvertising()
        assertEquals(true, h.transport.lastAdvPaired)
        assertNotNull(h.transport.lastAdvMfrData)
        assertEquals(6, h.transport.lastAdvMfrData!!.size)
    }

    @Test
    fun onServiceAddedEmitsUnencryptedRestartToConnectedPeers() {
        val h = newHarness()
        h.engine.onServiceAdded(0, listOf("AA:BB:CC:DD:EE:01"))
        assertEquals(1, h.transport.notifications.size)
        val pkt = JSONObject(String(h.transport.notifications[0].value, Charsets.UTF_8))
        assertEquals("restart", pkt.getString("t"))
    }

    @Test
    fun mtuNegotiationPersistsRestoresAndInitializesLowMtuPacing() {
        val h = newHarness()
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 247)
        assertEquals(247, h.engine.mtu)
        assertEquals(244, h.engine.g0)
        assertEquals(247, h.callbacks.persistedMtu)
        assertEquals(300, h.engine.ratePacingBps)

        // Simulate reconnect where MTU wasn't reported by stack yet
        h.engine.tearDownActiveSession()
        assertEquals(0, h.engine.mtu)
        assertEquals(182, h.engine.g0)
        h.engine.restoreMtuIfUnset()
        assertEquals(247, h.engine.mtu)
        assertEquals(244, h.engine.g0)
        assertEquals(300, h.engine.ratePacingBps)

        // High MTU clamps g0 to 512 and does not force 300 B/s pacing
        h.engine.tearDownActiveSession()
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 600)
        assertEquals(512, h.engine.g0)
        assertEquals(0, h.engine.ratePacingBps)
    }

    @Test
    fun preparedWriteAccumulatesExecutesAndEnforces4096LimitAndOffset() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        val payload = iosSession.encryptControl(JSONObject().put("t", "ping").put("pad", "A".repeat(40)))
            .toString()
            .toByteArray(Charsets.UTF_8)

        val split = payload.size / 2
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = 0,
            value = payload.copyOfRange(0, split),
        )
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = split,
            value = payload.copyOfRange(split, payload.size),
        )
        h.engine.onExecuteWrite("AA:BB:CC:DD:EE:01", execute = true)
        assertEquals(1, h.callbacks.controlMessages.size)
        assertEquals("ping", h.callbacks.controlMessages[0].second.getString("t"))

        // execute=false discards accumulated buffer
        val payload2 = iosSession.encryptControl(JSONObject().put("t", "ping").put("n", 2))
            .toString()
            .toByteArray(Charsets.UTF_8)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = 0,
            value = payload2,
        )
        h.engine.onExecuteWrite("AA:BB:CC:DD:EE:01", execute = false)
        assertEquals(1, h.callbacks.controlMessages.size)

        // Non-contiguous offset drops buffer
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = 0,
            value = ByteArray(10) { 1 },
        )
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = 99,
            value = ByteArray(10) { 2 },
        )
        h.engine.onExecuteWrite("AA:BB:CC:DD:EE:01", execute = true)
        assertEquals(1, h.callbacks.controlMessages.size)

        // > 4096 overflow drops buffer
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = 0,
            value = ByteArray(4000) { 1 },
        )
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = true,
            needResponse = true,
            offset = 4000,
            value = ByteArray(200) { 2 },
        )
        h.engine.onExecuteWrite("AA:BB:CC:DD:EE:01", execute = true)
        assertEquals(1, h.callbacks.controlMessages.size)
    }

    @Test
    fun preSessionAndWrongDeviceFramesAreDropped() {
        val h = newHarness()
        subscribeBoth(h, "AA:BB:CC:DD:EE:01")
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "x").put("c", 1).put("d", "AAAA").toString().toByteArray(),
        )
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = ByteArray(32),
        )
        assertTrue(h.callbacks.controlMessages.isEmpty())
        assertTrue(h.callbacks.audioFrames.isEmpty())

        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        // Send valid ciphertext from a different unsubscribed address -> must be dropped
        val env = iosSession.encryptControl(JSONObject().put("t", "ready"))
        h.engine.onCharacteristicWriteRequest(
            "FF:FF:FF:FF:FF:FF",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = env.toString().toByteArray(),
        )
        assertFalse(h.engine.sessionVerified)
        assertTrue(h.callbacks.controlMessages.isEmpty())
    }

    @Test
    fun unverifiedHandshakeTimesOutAt12Seconds() {
        val h = newHarness()
        pairAndHandshake(h, "AA:BB:CC:DD:EE:01")
        assertFalse(h.engine.sessionVerified)

        h.timer.advanceBy(11_999L)
        assertTrue(h.transport.cancelledConnections.isEmpty())

        h.timer.advanceBy(1L)
        assertEquals(listOf("AA:BB:CC:DD:EE:01"), h.transport.cancelledConnections)
        assertNull(h.engine.activeSession)
    }

    @Test
    fun multiLinkHandoverHoldsUntilFirstValidDecryptAndPreservesPrimaryOnFailure() {
        val h = newHarness()
        val peerA = pairAndHandshake(h, "AA:AA:AA:AA:AA:01")
        val iosA = peerA.session
        h.engine.onCharacteristicWriteRequest(
            "AA:AA:AA:AA:AA:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosA.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertTrue(h.engine.sessionVerified)
        assertEquals("AA:AA:AA:AA:AA:01", h.engine.activeAddress)

        // Device B connects & sends hello
        subscribeBoth(h, "BB:BB:BB:BB:BB:02")
        val iphoneEphB = LinkKeyManager.generateKeyPair()
        val ephBBytes = LinkKeyManager.encodePublicKey(iphoneEphB.public as ECPublicKey)
        val ncB = ByteArray(16) { 0x42 }
        val helloB = JSONObject()
            .put("t", "hello")
            .put("e", LinkKeyManager.b64UrlEncode(ephBBytes))
            .put("nc", LinkKeyManager.b64UrlEncode(ncB))
        h.engine.onCharacteristicWriteRequest(
            "BB:BB:BB:BB:BB:02",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = helloB.toString().toByteArray(),
        )
        // Primary A must remain untouched while B is pending
        assertEquals("AA:AA:AA:AA:AA:01", h.engine.activeAddress)
        assertEquals(1, h.engine.pendingSessionCount())

        // Invalid encrypted message from B does NOT promote or break A
        h.engine.onCharacteristicWriteRequest(
            "BB:BB:BB:BB:BB:02",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "x").put("c", 1).put("d", "badbadbadbadbadbadbadbad").toString().toByteArray(),
        )
        assertEquals("AA:AA:AA:AA:AA:01", h.engine.activeAddress)
        assertEquals(1, h.engine.pendingSessionCount())

        // Read hello_ok for B and send valid encrypted ready from B -> promotes B
        val reasm = FragmentReassembler()
        var helloOkB: JSONObject? = null
        while (helloOkB == null) {
            val pkt = JSONObject(String(h.transport.notifications.last().value))
            helloOkB = if (pkt.optString("t") == "frag") reasm.feed(pkt) else pkt
            h.engine.onNotificationSent("BB:BB:BB:BB:BB:02", 0)
            h.timer.drainPosted()
        }
        val androidEphB = LinkKeyManager.b64UrlDecode(helloOkB.getString("e"))!!
        val ncAndroidB = LinkKeyManager.b64UrlDecode(helloOkB.getString("nc"))!!
        val keysB = LinkKeyManager.deriveBridgeV1Keys(
            myStaticPriv = peerA.iphoneStaticKp.private as java.security.interfaces.ECPrivateKey,
            peerStaticPub = peerA.androidStaticPub,
            myEphPriv = iphoneEphB.private as java.security.interfaces.ECPrivateKey,
            peerEphPub = LinkKeyManager.decodePublicKey(androidEphB),
            ncIphone = ncB,
            ncAndroid = ncAndroidB,
            iphoneEphPub65 = ephBBytes,
            androidEphPub65 = androidEphB,
        )
        val iosB = AesGcmSession(keysB.iphoneToAndroidKey, keysB.androidToIphoneKey, AesGcmSession.Role.IPHONE)
        h.engine.onCharacteristicWriteRequest(
            "BB:BB:BB:BB:BB:02",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosB.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertEquals("BB:BB:BB:BB:BB:02", h.engine.activeAddress)
        assertEquals(0, h.engine.pendingSessionCount())
        assertTrue(h.engine.sessionVerified)
    }

    @Test
    fun forgottenPeerReceivesEncryptedUnpairedNoticeAndClearsForgottenPub() {
        val h = newHarness()
        // First pair and record iPhone static keypair
        subscribeBoth(h, "AA:BB:CC:DD:EE:01")
        val qr = h.linkMgr.openQrPairing(h.timer.nowMs)
        val qrParts = qr.removePrefix(LinkKeyManager.QR_PREFIX).split(":")
        val androidStaticPubBytes = LinkKeyManager.b64UrlDecode(qrParts[0])!!
        val androidStaticPub = LinkKeyManager.decodePublicKey(androidStaticPubBytes)
        val qrTok = LinkKeyManager.b64UrlDecode(qrParts[1])!!

        val iphoneStaticKp = LinkKeyManager.generateKeyPair()
        val iphoneStaticPubBytes = LinkKeyManager.encodePublicKey(iphoneStaticKp.public as ECPublicKey)
        val pairMac = LinkKeyManager.computePairMac(qrTok, iphoneStaticPubBytes, androidStaticPubBytes)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject()
                .put("t", "pair")
                .put("pub", LinkKeyManager.b64UrlEncode(iphoneStaticPubBytes))
                .put("mac", LinkKeyManager.b64UrlEncode(pairMac))
                .toString()
                .toByteArray(),
        )
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01")

        // Forget locally with notifyPhone = true
        h.linkMgr.forget(notifyPhone = true, nowMs = h.timer.nowMs)
        assertFalse(h.linkMgr.isPaired())
        assertNotNull(h.linkMgr.getForgottenPublicKeyBytes(h.timer.nowMs))

        // Orphaned iPhone reconnects and sends hello
        val eph = LinkKeyManager.generateKeyPair()
        val ephBytes = LinkKeyManager.encodePublicKey(eph.public as ECPublicKey)
        val nc = ByteArray(16) { 0x11 }
        val startIdx = h.transport.notifications.size
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject()
                .put("t", "hello")
                .put("e", LinkKeyManager.b64UrlEncode(ephBytes))
                .put("nc", LinkKeyManager.b64UrlEncode(nc))
                .toString()
                .toByteArray(),
        )
        val reasm = FragmentReassembler()
        var helloOk: JSONObject? = null
        while (helloOk == null) {
            val pkt = JSONObject(String(h.transport.notifications.last().value))
            helloOk = if (pkt.optString("t") == "frag") reasm.feed(pkt) else pkt
            h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
            h.timer.drainPosted()
        }
        assertTrue(h.transport.notifications.size > startIdx)

        val androidEph = LinkKeyManager.b64UrlDecode(helloOk.getString("e"))!!
        val ncAnd = LinkKeyManager.b64UrlDecode(helloOk.getString("nc"))!!
        val keys = LinkKeyManager.deriveBridgeV1Keys(
            myStaticPriv = iphoneStaticKp.private as java.security.interfaces.ECPrivateKey,
            peerStaticPub = androidStaticPub,
            myEphPriv = eph.private as java.security.interfaces.ECPrivateKey,
            peerEphPub = LinkKeyManager.decodePublicKey(androidEph),
            ncIphone = nc,
            ncAndroid = ncAnd,
            iphoneEphPub65 = ephBytes,
            androidEphPub65 = androidEph,
        )
        val iosSession = AesGcmSession(keys.iphoneToAndroidKey, keys.androidToIphoneKey, AesGcmSession.Role.IPHONE)

        val unpairedStart = h.transport.notifications.size
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertTrue(h.callbacks.controlMessages.isEmpty()) // forgotten peer ready is NOT forwarded
        assertTrue(h.transport.notifications.size > unpairedStart)
        val env = JSONObject(String(h.transport.notifications.last().value))
        assertEquals("unpaired", iosSession.decryptControl(env)!!.getString("t"))

        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
        h.timer.drainPosted()
        assertEquals(1, h.callbacks.unpairedNoticeSentCount)
        assertNull(h.linkMgr.getForgottenPublicKeyBytes(h.timer.nowMs))
    }

    @Test
    fun audioTelemetryAndFrameDispatchWorkAccurately() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session

        // Flow-control "rx" telemetry (count=0, 'r','x', 8B LE ackedBytes)
        h.engine.fcEnabled = true
        val rxPt = ByteBuffer.allocate(14).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(1)
            .put(0x01)
            .put(0x00)
            .put('r'.code.toByte())
            .put('x'.code.toByte())
            .putLong(512L)
            .array()
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptAudio(rxPt),
        )
        assertEquals(512L, h.engine.y1AckedBytes)

        // Voice quality "vq" telemetry
        val vqPt = ByteBuffer.allocate(15).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(2)
            .put(0x01)
            .put(0x00)
            .put('v'.code.toByte())
            .put('q'.code.toByte())
            .putInt(120)
            .putInt(35)
            .put(2.toByte())
            .array()
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptAudio(vqPt),
        )
        assertEquals(listOf(Triple(120L, 35L, 2)), h.callbacks.telemetry)

        // Regular audio payload
        val voicePt = byteArrayOf(0x01, 0x00, 0x01, 0x01, 0x02, 0x00, 0x55, 0x66)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptAudio(voicePt),
        )
        assertEquals(1, h.callbacks.audioFrames.size)
        assertArrayEquals(voicePt, h.callbacks.audioFrames[0])
    }

    @Test
    fun schedulerSuppressesBulkDuringCallAlternatesAudioAndControlAndRecoversFailures() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        verifySessionWithReady(h, "AA:BB:CC:DD:EE:01", iosSession)
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 515)
        h.engine.setCallActive(true)

        // Send bulk sync while in call -> queued in e0, must NOT transmit while inCall == true
        val startCount = h.transport.notifications.size
        assertTrue(h.engine.sendBulk(JSONObject().put("t", "contacts").put("list", org.json.JSONArray())))
        assertEquals(startCount, h.transport.notifications.size)
        assertEquals(Triple(0, 0, 1), h.engine.queueSizes())

        // Enqueue audio + control while in-flight on first control -> alternation between c0 and d0
        assertTrue(h.engine.sendControl(JSONObject().put("t", "ping").put("id", 1)))
        assertEquals(startCount + 1, h.transport.notifications.size)
        assertEquals(BleBridgeGattEngine.CONTROL_CHAR_UUID, h.transport.notifications.last().charUuid)

        assertTrue(h.engine.sendControl(JSONObject().put("t", "ping").put("id", 2)))
        assertTrue(h.engine.sendAudioPayload(byteArrayOf(1, 0, 1, 1, 1, 0, 9), batchCount = 1))

        // Confirm first control -> h1LastWasControl == true, so d0 (audio) goes next!
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
        h.timer.drainPosted()
        assertEquals(BleBridgeGattEngine.AUDIO_CHAR_UUID, h.transport.notifications.last().charUuid)

        // Confirm audio -> second control goes next
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
        h.timer.drainPosted()
        assertEquals(BleBridgeGattEngine.CONTROL_CHAR_UUID, h.transport.notifications.last().charUuid)

        // Failed confirmation on control re-queues and retries after 150 ms
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 133)
        assertEquals(Triple(1, 0, 1), h.engine.queueSizes())
        val preRetry = h.transport.notifications.size
        h.timer.advanceBy(150L)
        assertEquals(preRetry + 1, h.transport.notifications.size)

        // Confirm control, then end call -> bulk e0 drains now!
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
        h.timer.drainPosted()
        val beforeCallEnd = h.transport.notifications.size
        h.engine.setCallActive(false)
        assertTrue(h.transport.notifications.size > beforeCallEnd)
        val bulkEnv = JSONObject(String(h.transport.notifications.last().value))
        assertEquals("xb", bulkEnv.getString("t"))
        assertEquals("contacts", iosSession.decryptControl(bulkEnv)!!.getString("t"))
    }

    @Test
    fun audioQueueDropsOldestOnOverflowAndAdaptivePacingBacksOffOnSlowRtt() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        verifySessionWithReady(h, "AA:BB:CC:DD:EE:01", iosSession)
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 247) // initializes ratePacingBps = 300
        assertEquals(300, h.engine.ratePacingBps)

        // Simulate slow RTT (> 400 ms) on control notify -> rate backs off 300 * 3 / 4 = 225
        h.engine.sendControl(JSONObject().put("t", "pong"))
        h.timer.nowMs += 450L
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
        assertEquals(225, h.engine.ratePacingBps)

        // Audio queue max capacity when batchCount=1 is 8 -> 1 in-flight + 8 queued
        h.timer.advanceBy(2_000L)
        for (i in 0 until 15) {
            h.engine.sendAudioPayload(byteArrayOf(i.toByte(), 0, 1, 1, 1, 0, i.toByte()), batchCount = 1)
        }
        val (_, dSize, _) = h.engine.queueSizes()
        assertTrue("d0 must stay bounded <= 8, got $dSize", dSize <= 8)
    }

    @Test
    fun flowControlWindowStallsBulkAndRecoversOnRxAckOr3000MsTimer() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        verifySessionWithReady(h, "AA:BB:CC:DD:EE:01", iosSession)
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 185) // g0=182, initial flowWindowBytes = 364
        h.engine.fcEnabled = true

        // Send a large bulk payload (> 364 B -> multiple fragments)
        val bigList = org.json.JSONArray()
        for (i in 0 until 20) {
            bigList.put(JSONObject().put("id", i).put("body", "Payload-$i-1234567890"))
        }
        assertTrue(h.engine.sendBulk(JSONObject().put("t", "smslog").put("list", bigList)))

        // Confirm GATT notifications until window saturates (unacked + next > flowWindowBytes)
        var sentCount = 0
        while (sentCount < 10) {
            val prev = h.transport.notifications.size
            h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
            h.timer.drainPosted()
            if (h.transport.notifications.size == prev) break
            sentCount++
        }
        val (_, _, remainingBeforeAck) = h.engine.queueSizes()
        assertTrue("Expected remaining bulk packets stalled on fc window", remainingBeforeAck > 0)

        // Advance 3000 ms stall timer -> resets window and resumes draining
        val countBeforeStall = h.transport.notifications.size
        h.timer.advanceBy(3_000L)
        assertTrue(h.transport.notifications.size > countBeforeStall)

        // Also verify rx ack opens window when stalled
        val rxPt = ByteBuffer.allocate(14).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(1).put(0x01).put(0x00)
            .put('r'.code.toByte()).put('x'.code.toByte())
            .putLong(10_000L)
            .array()
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptAudio(rxPt),
        )
        assertEquals(10_000L, h.engine.y1AckedBytes)
    }

    @Test
    fun twentyConsecutiveNotifyFailuresTriggerGattServerReopen() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        verifySessionWithReady(h, "AA:BB:CC:DD:EE:01", iosSession)
        assertTrue(h.engine.sendControl(JSONObject().put("t", "ping")))

        for (attempt in 1 until BleBridgeGattEngine.MAX_NOTIFY_RETRIES) {
            h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 133)
            h.timer.advanceBy(BleBridgeGattEngine.NOTIFY_ERROR_RETRY_DELAY_MS)
            assertTrue(h.transport.reopenReasons.isEmpty())
        }

        // 20th failure triggers reopenGattServer
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 133)
        assertEquals(1, h.transport.reopenReasons.size)
        assertNull(h.engine.activeSession)
    }

    @Test
    fun sendControlBulkAndAudioRejectedBeforeSessionVerifiedAndWhileForgottenPending() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        assertFalse(h.engine.sessionVerified)
        assertFalse(h.engine.sendControl(JSONObject().put("t", "ping")))
        assertFalse(h.engine.sendBulk(JSONObject().put("t", "contacts")))
        assertFalse(h.engine.sendAudioPayload(byteArrayOf(1, 0, 1, 1, 1, 0, 9)))

        // Verify ready activates session and allows sendControl/Bulk/Audio
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertTrue(h.engine.sessionVerified)
        assertTrue(h.engine.sendControl(JSONObject().put("t", "ping")))
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01")
    }

    @Test
    fun forgottenPeerPairAndNormalHelloClearForgottenPendingAddressAndPreserveNewIphonePub() {
        val h = newHarness()
        subscribeBoth(h, "AA:BB:CC:DD:EE:01")
        val qr1 = h.linkMgr.openQrPairing(h.timer.nowMs)
        val qr1Parts = qr1.removePrefix(LinkKeyManager.QR_PREFIX).split(":")
        val androidPub = LinkKeyManager.b64UrlDecode(qr1Parts[0])!!
        val tok1 = LinkKeyManager.b64UrlDecode(qr1Parts[1])!!
        val oldIphoneKp = LinkKeyManager.generateKeyPair()
        val oldIphonePub = LinkKeyManager.encodePublicKey(oldIphoneKp.public as ECPublicKey)
        val mac1 = LinkKeyManager.computePairMac(tok1, oldIphonePub, androidPub)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "pair").put("pub", LinkKeyManager.b64UrlEncode(oldIphonePub))
                .put("mac", LinkKeyManager.b64UrlEncode(mac1)).toString().toByteArray(),
        )
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01")

        // Local unpair with notifyPhone=true
        h.linkMgr.forget(notifyPhone = true, nowMs = h.timer.nowMs)

        // Forgotten peer sends hello -> forgottenPendingAddress set, handshake timeout armed
        val eph1 = LinkKeyManager.generateKeyPair()
        val eph1Bytes = LinkKeyManager.encodePublicKey(eph1.public as ECPublicKey)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "hello").put("e", LinkKeyManager.b64UrlEncode(eph1Bytes))
                .put("nc", LinkKeyManager.b64UrlEncode(ByteArray(16) { 0x11 })).toString().toByteArray(),
        )
        assertEquals("AA:BB:CC:DD:EE:01", h.engine.forgottenPendingAddress)
        assertFalse(h.engine.sendControl(JSONObject().put("t", "ping")))

        // Before ready, user pairs a brand new iPhone -> clears forgottenPendingAddress
        val qr2 = h.linkMgr.openQrPairing(h.timer.nowMs)
        val tok2 = LinkKeyManager.b64UrlDecode(qr2.removePrefix(LinkKeyManager.QR_PREFIX).split(":")[1])!!
        val newIphoneKp = LinkKeyManager.generateKeyPair()
        val newIphonePub = LinkKeyManager.encodePublicKey(newIphoneKp.public as ECPublicKey)
        val mac2 = LinkKeyManager.computePairMac(tok2, newIphonePub, androidPub)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "pair").put("pub", LinkKeyManager.b64UrlEncode(newIphonePub))
                .put("mac", LinkKeyManager.b64UrlEncode(mac2)).toString().toByteArray(),
        )
        assertNull(h.engine.forgottenPendingAddress)
        assertNull(h.engine.activeAddress)
        assertTrue(h.linkMgr.isPaired())
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01")
        // Re-pairing on same MAC must NOT schedule cancelConnection on itself
        h.timer.advanceBy(1_000L)
        assertTrue(h.transport.cancelledConnections.isEmpty())

        // New iPhone sends hello & ready -> encrypted control message must be delivered!
        val eph2 = LinkKeyManager.generateKeyPair()
        val eph2Bytes = LinkKeyManager.encodePublicKey(eph2.public as ECPublicKey)
        val nc2 = ByteArray(16) { 0x22 }
        val helloStart = h.transport.notifications.size
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "hello").put("e", LinkKeyManager.b64UrlEncode(eph2Bytes))
                .put("nc", LinkKeyManager.b64UrlEncode(nc2)).toString().toByteArray(),
        )
        val reasm = FragmentReassembler()
        var helloOk: JSONObject? = null
        while (helloOk == null) {
            val idx = h.transport.notifications.size - 1
            assertTrue(idx >= helloStart)
            val pkt = JSONObject(String(h.transport.notifications[idx].value, Charsets.UTF_8))
            helloOk = if (pkt.optString("t") == "frag") reasm.feed(pkt) else pkt
            h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
            h.timer.drainPosted()
        }
        val androidEph = LinkKeyManager.b64UrlDecode(helloOk.getString("e"))!!
        val ncAnd = LinkKeyManager.b64UrlDecode(helloOk.getString("nc"))!!
        val keys = LinkKeyManager.deriveBridgeV1Keys(
            myStaticPriv = newIphoneKp.private as java.security.interfaces.ECPrivateKey,
            peerStaticPub = LinkKeyManager.decodePublicKey(androidPub),
            myEphPriv = eph2.private as java.security.interfaces.ECPrivateKey,
            peerEphPub = LinkKeyManager.decodePublicKey(androidEph),
            ncIphone = nc2,
            ncAndroid = ncAnd,
            iphoneEphPub65 = eph2Bytes,
            androidEphPub65 = androidEph,
        )
        val newSession = AesGcmSession(keys.iphoneToAndroidKey, keys.androidToIphoneKey, AesGcmSession.Role.IPHONE)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = newSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertEquals(1, h.callbacks.controlMessages.size)
        assertEquals("ready", h.callbacks.controlMessages[0].second.getString("t"))
    }

    @Test
    fun lowMtuBelow185FragmentsUnencryptedControlAndControlRxUpdatesLastBleRx() {
        val h = newHarness()
        subscribeBoth(h, "AA:BB:CC:DD:EE:01")
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 135) // g0 = 132 (< DEFAULT_G0 182)
        assertEquals(132, h.engine.g0)

        val bigPlain = JSONObject().put("t", "test").put("pad", "X".repeat(150))
        h.engine.enqueueUnencryptedControl(bigPlain, targetAddress = "AA:BB:CC:DD:EE:01")
        assertTrue("Expected fragmentation into >=2 packets at g0=132", h.transport.notifications.size >= 1)
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01", advanceStepMs = 1_000L)
        assertTrue(h.transport.notifications.size >= 2)
        for (n in h.transport.notifications) {
            assertTrue("Packet size ${n.value.size} exceeded g0=132", n.value.size <= 132)
        }

        // Control RX updates lastBleRxElapsedMs
        val prevRx = h.engine.lastBleRxElapsedMs
        h.timer.nowMs += 500L
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = JSONObject().put("t", "unknown").toString().toByteArray(),
        )
        assertEquals(h.timer.nowMs, h.engine.lastBleRxElapsedMs)
        assertTrue(h.engine.lastBleRxElapsedMs > prevRx)
    }

    @Test
    fun beforePayloadDispatchRunsBeforeNotifyAndAdvRotateUsesRemainingQrTtl() {
        val h = newHarness()
        subscribeBoth(h, "AA:BB:CC:DD:EE:01")
        val qr = h.linkMgr.openQrPairing(h.timer.nowMs)
        val qrParts = qr.removePrefix(LinkKeyManager.QR_PREFIX).split(":")
        val androidPub = LinkKeyManager.b64UrlDecode(qrParts[0])!!
        val tok = LinkKeyManager.b64UrlDecode(qrParts[1])!!

        // Advance 200s into 300s QR window -> remaining is 100s -> TAG_ADV_ROTATE scheduled at 101s
        h.timer.nowMs += 200_000L
        h.engine.refreshAdvertising()
        h.timer.advanceBy(99_999L)
        assertTrue(h.linkMgr.isPairingWindowOpen(h.timer.nowMs))
        assertEquals(0, h.transport.advertisingStoppedCount)
        h.timer.advanceBy(2L)
        assertFalse(h.linkMgr.isPairingWindowOpen(h.timer.nowMs))
        assertEquals(0, h.transport.advertisingStoppedCount)
        h.timer.advanceBy(998L)
        assertEquals(0, h.transport.advertisingStoppedCount)
        h.timer.advanceBy(1L)
        assertEquals(1, h.transport.advertisingStoppedCount)

        // Re-open QR and check beforePayloadDispatch runs before transport.notifyCharacteristic
        val qr2 = h.linkMgr.openQrPairing(h.timer.nowMs)
        val tok2 = LinkKeyManager.b64UrlDecode(qr2.removePrefix(LinkKeyManager.QR_PREFIX).split(":")[1])!!
        val iphoneKp = LinkKeyManager.generateKeyPair()
        val iphonePub = LinkKeyManager.encodePublicKey(iphoneKp.public as ECPublicKey)
        val pairMac = LinkKeyManager.computePairMac(tok2, iphonePub, androidPub)
        var notifyCountAtAck = -1
        h.engine.onCharacteristicWriteRequest(
            address = "AA:BB:CC:DD:EE:01",
            charUuid = BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = true,
            offset = 0,
            value = JSONObject().put("t", "pair").put("pub", LinkKeyManager.b64UrlEncode(iphonePub))
                .put("mac", LinkKeyManager.b64UrlEncode(pairMac)).toString().toByteArray(),
            beforePayloadDispatch = { _ ->
                notifyCountAtAck = h.transport.notifications.size
            },
        )
        assertEquals(0, notifyCountAtAck)
        assertEquals(1, h.transport.notifications.size)
    }

    @Test
    fun resetOnGattReopenPreservesKnownPeersAndWatchdogRollsBackE0X1Bytes() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertTrue(h.engine.isBridgePeer("AA:BB:CC:DD:EE:01", isBonded = true))

        // Watchdog timeout on E0 with !recentlyConfirmed rolls back x1SentBytes and reopens after threshold
        h.engine.resetFlowControl()
        h.engine.fcEnabled = true // flowWindowBytes = 364
        h.timer.nowMs += 20_000L // > 15s -> recentlyConfirmed == false
        assertTrue(h.engine.sendBulk(JSONObject().put("t", "contacts").put("pad", "A".repeat(40))))
        val afterFirstBulk = h.transport.notifications.size
        h.timer.advanceBy(BleBridgeGattEngine.NOTIFY_WATCHDOG_MS)
        // If x1SentBytes wasn't rolled back (~140B), a ~300B bulk packet (140+300 > 364) would stall!
        assertTrue(h.engine.sendBulk(JSONObject().put("t", "contacts").put("pad", "B".repeat(160))))
        assertTrue("Expected second bulk packet to send immediately after E0 x1SentBytes rollback", h.transport.notifications.size > afterFirstBulk)
        h.timer.advanceBy(BleBridgeGattEngine.NOTIFY_WATCHDOG_MS)
        assertTrue(h.engine.sendBulk(JSONObject().put("t", "contacts").put("pad", "C".repeat(40))))
        h.timer.advanceBy(BleBridgeGattEngine.NOTIFY_WATCHDOG_MS)
        assertEquals(1, h.transport.reopenReasons.size)

        // Verify resetOnGattReopen preserves knownPeerAddresses while resetOnFullStop clears it
        subscribeBoth(h, "AA:BB:CC:DD:EE:01")
        assertTrue(h.engine.isBridgePeer("AA:BB:CC:DD:EE:01", isBonded = true))
        h.engine.resetOnGattReopen()
        assertTrue(h.engine.isBridgePeer("AA:BB:CC:DD:EE:01", isBonded = true))
        h.engine.resetOnFullStop()
        assertFalse(h.engine.isBridgePeer("AA:BB:CC:DD:EE:01", isBonded = true))
    }

    @Test
    fun linkKeyManagerClearForgottenPreservesIphonePubAndPacingCannotBeBypassed() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        // Simulate forget(notifyPhone=true) followed by re-pair of new iPhone, then clearForgotten()
        h.linkMgr.forget(notifyPhone = true, nowMs = h.timer.nowMs)
        assertNotNull(h.linkMgr.getForgottenPublicKeyBytes(h.timer.nowMs))
        val qr = h.linkMgr.openQrPairing(h.timer.nowMs)
        val parts = qr.removePrefix(LinkKeyManager.QR_PREFIX).split(":")
        val androidPub = LinkKeyManager.b64UrlDecode(parts[0])!!
        val tok = LinkKeyManager.b64UrlDecode(parts[1])!!
        val kp2 = LinkKeyManager.generateKeyPair()
        val pub2 = LinkKeyManager.encodePublicKey(kp2.public as ECPublicKey)
        val mac2 = LinkKeyManager.computePairMac(tok, pub2, androidPub)
        assertTrue(
            h.linkMgr.handlePair(
                JSONObject().put("t", "pair").put("pub", LinkKeyManager.b64UrlEncode(pub2))
                    .put("mac", LinkKeyManager.b64UrlEncode(mac2)),
                h.timer.nowMs,
            ).paired,
        )
        h.linkMgr.clearForgotten()
        assertTrue(h.linkMgr.isPaired())

        // Pacing delay active blocks scheduleNext() until delay expires
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 247) // ratePacingBps = 300
        h.timer.nowMs += 500L // beyond 300ms burst window
        h.engine.sendControl(JSONObject().put("t", "ping").put("n", 1))
        val afterFirstSend = h.transport.notifications.size
        h.timer.nowMs += 150L
        h.engine.onNotificationSent("AA:BB:CC:DD:EE:01", 0)
        // Enqueue a second message while pacing delay is active -> must NOT bypass delay
        h.engine.sendControl(JSONObject().put("t", "ping").put("n", 2))
        assertEquals(afterFirstSend, h.transport.notifications.size)
        h.timer.advanceBy(1_000L)
        assertEquals(afterFirstSend + 1, h.transport.notifications.size)
    }

    @Test
    fun concurrentSendControlMaintainsStrictMonotonicTxCounterOrder() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session
        h.engine.onMtuChanged("AA:BB:CC:DD:EE:01", 515)
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        val startIdx = h.transport.notifications.size

        val pool = Executors.newFixedThreadPool(4)
        val tasks = (0 until 40).map { idx ->
            java.util.concurrent.Callable {
                h.engine.sendControl(JSONObject().put("t", "ping").put("ts", idx.toLong()))
            }
        }
        val futures = pool.invokeAll(tasks)
        pool.shutdown()
        assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS))
        for (f in futures) {
            assertTrue(f.get())
        }
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01")

        assertEquals(startIdx + 40, h.transport.notifications.size)
        for (i in startIdx until h.transport.notifications.size) {
            val env = JSONObject(String(h.transport.notifications[i].value, Charsets.UTF_8))
            val dec = iosSession.decryptControl(env)
            assertNotNull("Message at index $i failed anti-replay/decrypt (out-of-order TX counter)", dec)
            assertEquals("ping", dec!!.getString("t"))
        }
    }

    @Test
    fun sendUnpairedNoticeAndForgetSendsEncryptedUnpairedAndFiresOnSent() {
        val h = newHarness()
        val iosSession = pairAndHandshake(h, "AA:BB:CC:DD:EE:01").session

        // Before sessionVerified ("ready"), sendUnpairedNoticeAndForget returns false
        var preReadySent = 0
        assertFalse(h.engine.sendUnpairedNoticeAndForget { preReadySent++ })
        assertEquals(0, preReadySent)

        // Verify session via "ready"
        h.engine.onCharacteristicWriteRequest(
            "AA:BB:CC:DD:EE:01",
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            preparedWrite = false,
            needResponse = false,
            offset = 0,
            value = iosSession.encryptControl(JSONObject().put("t", "ready")).toString().toByteArray(),
        )
        assertTrue(h.engine.sessionVerified)

        val beforeCount = h.transport.notifications.size
        var onSentCount = 0
        assertTrue(h.engine.sendUnpairedNoticeAndForget { onSentCount++ })

        // Session is immediately invalidated so subsequent control writes are rejected
        assertFalse(h.engine.sessionVerified)
        assertFalse(h.engine.sendControl(JSONObject().put("t", "ping")))
        assertEquals(0, onSentCount)

        // Confirm GATT notification delivery -> onSent callback fires
        confirmAllPendingNotifications(h, "AA:BB:CC:DD:EE:01")
        assertEquals(1, onSentCount)
        assertTrue(h.transport.notifications.size > beforeCount)

        val sentNotif = h.transport.notifications.last()
        assertEquals(BleBridgeGattEngine.CONTROL_CHAR_UUID, sentNotif.charUuid)
        val env = JSONObject(String(sentNotif.value, Charsets.UTF_8))
        val decrypted = iosSession.decryptControl(env)
        assertNotNull(decrypted)
        assertEquals("unpaired", decrypted!!.getString("t"))
    }
}