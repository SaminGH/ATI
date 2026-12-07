package com.blebridge.android.ble

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.os.SystemClock
import com.blebridge.android.crypto.AesGcmSession
import com.blebridge.android.crypto.LinkKeyManager
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingDeque
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Pure-JVM BLE GATT protocol, session handover, prepared-write, 3-deque scheduler,
 * flow-control window, and adaptive pacing engine. Contains zero android.* dependencies.
 */
class BleBridgeGattEngine(
    private val linkKeyManager: LinkKeyManager,
    private val timer: GattSchedulerTimer,
    private val transport: GattTransportPort,
    private val callbacks: EngineCallbacks,
    private val wallClock: () -> Long = { System.currentTimeMillis() },
    private val elapsedClock: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    interface GattSchedulerTimer {
        fun schedule(tag: String, delayMs: Long, task: Runnable): Any
        fun cancel(handle: Any)
        fun cancelTag(tag: String)
        fun post(task: Runnable)
    }

    interface GattTransportPort {
        fun notifyCharacteristic(address: String, charUuid: UUID, value: ByteArray): Int
        fun cancelConnection(address: String)
        fun refreshAdvertising(
            paired: Boolean,
            pairingOpen: Boolean,
            mfrData: ByteArray?,
            pairingRemainingMs: Long,
        )
        fun stopAdvertising()
        fun reopenGattServer(reason: String)
        fun requestHighPhyIfSupported(address: String)
    }

    interface EngineCallbacks {
        fun onEncryptedControlMessage(address: String, msg: JSONObject)
        fun onAudioRxFrame(plaintext: ByteArray)
        fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int)
        fun onPeerReplaced()
        fun onLinkStateChanged()
        fun onUnpairedNoticeSent()
        fun onPersistMtu(mtu: Int)
        fun readPersistedMtu(): Int
    }

    data class GattWriteAck(
        val status: Int,
        val offset: Int,
        val value: ByteArray?,
    )

    enum class QueueKind { C0, D0, E0 }

    data class PendingPacket(
        val charUuid: UUID,
        val value: ByteArray,
        val targetAddress: String?,
        val onSent: (() -> Unit)? = null,
    )

    private val stateLock = Any()
    private val schedulerLock = Any()

    private val controlSubscribers = LinkedHashSet<String>()
    private val audioSubscribers = LinkedHashSet<String>()
    private val knownPeerAddresses = LinkedHashSet<String>()
    private val preparedWrites = LinkedHashMap<Pair<String, UUID>, ByteArrayOutputStream>()
    private val pendingSessions = HashMap<String, AesGcmSession>()

    private val fragmentReassembler = FragmentReassembler()

    // 3 prioritized Deques: c0 (high-priority control), d0 (real-time audio), e0 (bulk sync)
    private val c0 = LinkedBlockingDeque<PendingPacket>()
    private val d0 = LinkedBlockingDeque<PendingPacket>()
    private val e0 = LinkedBlockingDeque<PendingPacket>()

    private val inFlight = AtomicBoolean(false)
    private val x1SentBytes = AtomicLong(0L)

    @Volatile
    var activeAddress: String? = null
        private set

    @Volatile
    var activeSession: AesGcmSession? = null
        private set

    @Volatile
    var sessionVerified: Boolean = false
        private set

    @Volatile
    var forgottenPendingAddress: String? = null
        private set

    @Volatile
    var mtu: Int = 0
        private set

    @Volatile
    var g0: Int = MessageFragmenter.DEFAULT_G0
        private set

    @Volatile
    var inCall: Boolean = false
        private set

    @Volatile
    var fcEnabled: Boolean = false

    @Volatile
    var zDeflateEnabled: Boolean = false

    @Volatile
    var ratePacingBps: Int = 0
        private set

    @Volatile
    var burstPacingBps: Int = 2400
        private set

    @Volatile
    var flowWindowBytes: Long = (MessageFragmenter.DEFAULT_G0 * 2).toLong()
        private set

    @Volatile
    var y1AckedBytes: Long = 0L
        private set

    @Volatile
    var lastBleRxElapsedMs: Long = 0L
        private set

    @Volatile
    var lastConfirmWallMs: Long = 0L
        private set

    private var h1LastWasControl: Boolean = false
    private var fastAckCount: Int = 0
    private var notifyRetryCount: Int = 0
    private var unconfirmedCount: Int = 0
    private var notifyStallGrace: Boolean = false
    private var flowStallScheduled: Boolean = false
    private var pacingDelayActive: Boolean = false
    private var sendRetrySinceMs: Long = 0L
    private var sendStartedElapsedMs: Long = 0L
    private var lastNotifyConfirmWallMs: Long = 0L
    private var lastReopenWallMs: Long = 0L

    private var inFlightPacket: PendingPacket? = null
    private var inFlightQueue: QueueKind? = null
    private var inFlightTargetAddress: String? = null

    private val flowAckTimestamps = ArrayDeque<Pair<Long, Long>>()
    private var handshakeTimeoutHandle: Any? = null

    fun isBridgePeer(address: String, isBonded: Boolean): Boolean {
        synchronized(stateLock) {
            if (knownPeerAddresses.contains(address)) return true
        }
        return !isBonded
    }

    fun hasControlSubscribers(): Boolean = synchronized(stateLock) { controlSubscribers.isNotEmpty() }

    fun hasAudioSubscribers(): Boolean = synchronized(stateLock) { audioSubscribers.isNotEmpty() }

    fun controlSubscriberAddresses(): List<String> = synchronized(stateLock) { controlSubscribers.toList() }

    fun audioSubscriberAddresses(): List<String> = synchronized(stateLock) { audioSubscribers.toList() }

    fun pendingSessionCount(): Int = synchronized(stateLock) { pendingSessions.size }

    fun queueSizes(): Triple<Int, Int, Int> = Triple(c0.size, d0.size, e0.size)

    fun setCallActive(active: Boolean) {
        inCall = active
        if (!active) {
            scheduleNext()
        }
    }

    fun requestHighPhyIfSupported(address: String) {
        CrashGuard.runGuarded(ENGINE_TAG, "transport.requestHighPhyIfSupported") {
            transport.requestHighPhyIfSupported(address)
        }
    }

    fun refreshAdvertising() {
        val now = wallClock()
        val pairedPub = linkKeyManager.getPairedPublicKeyBytes() ?: linkKeyManager.getForgottenPublicKeyBytes(now)
        val pairingOpen = linkKeyManager.isPairingWindowOpen(now)
        if (pairedPub == null && !pairingOpen) {
            timer.cancelTag(TAG_ADV_ROTATE)
            CrashGuard.runGuarded(ENGINE_TAG, "transport.stopAdvertising") {
                transport.stopAdvertising()
            }
            return
        }
        val mfrData = if (pairedPub != null) {
            try {
                linkKeyManager.buildRotatingAdvData(pairedPub)
            } catch (e: Exception) {
                BridgeLogStore.w(ENGINE_TAG, "buildRotatingAdvData failed", e)
                null
            }
        } else {
            null
        }
        val pairingRemainingMs = if (pairingOpen) linkKeyManager.getQrRemainingMs(now) else 0L
        CrashGuard.runGuarded(ENGINE_TAG, "transport.refreshAdvertising") {
            transport.refreshAdvertising(
                paired = pairedPub != null,
                pairingOpen = pairingOpen,
                mfrData = mfrData,
                pairingRemainingMs = pairingRemainingMs,
            )
        }
        timer.cancelTag(TAG_ADV_ROTATE)
        if (pairingOpen) {
            timer.schedule(TAG_ADV_ROTATE, pairingRemainingMs + 1_000L, Runnable { refreshAdvertising() })
        } else if (mfrData != null) {
            timer.schedule(TAG_ADV_ROTATE, ADV_ROTATE_MS, Runnable { refreshAdvertising() })
        }
    }

    fun onServiceAdded(status: Int, connectedBridgeAddresses: List<String>) {
        if (status != 0) return
        refreshAdvertising()
        if (connectedBridgeAddresses.isNotEmpty()) {
            val restartBytes = JSONObject().put("t", "restart").toString().toByteArray(Charsets.UTF_8)
            for (addr in connectedBridgeAddresses) {
                try {
                    transport.notifyCharacteristic(addr, CONTROL_CHAR_UUID, restartBytes)
                } catch (e: Exception) {
                    BridgeLogStore.w(ENGINE_TAG, "Failed to notify restart to $addr", e)
                }
            }
        }
    }

    fun onConnectionStateChange(
        address: String,
        status: Int,
        connected: Boolean,
        isBonded: Boolean,
    ) {
        if (!isBridgePeer(address, isBonded)) {
            return
        }
        if (connected) {
            CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged") {
                callbacks.onLinkStateChanged()
            }
            return
        }
        var shouldResetSession = false
        synchronized(stateLock) {
            controlSubscribers.remove(address)
            audioSubscribers.remove(address)
            knownPeerAddresses.remove(address)
            pendingSessions.remove(address)
            val iter = preparedWrites.entries.iterator()
            while (iter.hasNext()) {
                if (iter.next().key.first == address) {
                    iter.remove()
                }
            }
            if (forgottenPendingAddress == address) {
                forgottenPendingAddress = null
            }
            val noSubscribers = controlSubscribers.isEmpty()
            val disconnectedActive = activeAddress == address
            shouldResetSession = disconnectedActive || noSubscribers
        }
        if (shouldResetSession) {
            tearDownActiveSession(clearQueues = true)
        }
        CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged") {
            callbacks.onLinkStateChanged()
        }
    }

    fun onDescriptorWriteRequest(
        address: String,
        charUuid: UUID,
        descriptorUuid: UUID,
        value: ByteArray,
    ): Int {
        val isBridgeChar = charUuid == CONTROL_CHAR_UUID || charUuid == AUDIO_CHAR_UUID
        if (isBridgeChar) {
            synchronized(stateLock) { knownPeerAddresses.add(address) }
        }
        if (descriptorUuid == CCCD_UUID && isBridgeChar) {
            val enabled = value.contentEquals(ENABLE_NOTIFICATION_VALUE)
            synchronized(stateLock) {
                val targetSet = if (charUuid == AUDIO_CHAR_UUID) audioSubscribers else controlSubscribers
                if (enabled) {
                    targetSet.add(address)
                } else {
                    targetSet.remove(address)
                }
                if (enabled && charUuid == CONTROL_CHAR_UUID) {
                    val currentAddr = activeAddress
                    if (activeSession != null && sessionVerified && currentAddr == address) {
                        // Existing verified session re-subscribed; preserve session
                    } else if (activeSession != null && sessionVerified && currentAddr != null && controlSubscribers.contains(currentAddr)) {
                        // Another peer subscribed while primary session is active; preserve primary
                    } else {
                        activeSession = null
                        sessionVerified = false
                    }
                }
            }
            CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged") {
                callbacks.onLinkStateChanged()
            }
        }
        return 0
    }

    fun onMtuChanged(address: String, newMtu: Int) {
        if (newMtu >= 23) {
            synchronized(stateLock) {
                mtu = newMtu
                g0 = MessageFragmenter.computeG0(newMtu)
            }
            val persisted = CrashGuard.runGuarded(ENGINE_TAG, "callbacks.readPersistedMtu", fallback = 0) {
                callbacks.readPersistedMtu()
            }
            if (persisted != newMtu) {
                CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onPersistMtu") {
                    callbacks.onPersistMtu(newMtu)
                }
            }
            synchronized(schedulerLock) {
                if (newMtu < 400 && ratePacingBps == 0) {
                    ratePacingBps = 300
                }
            }
        }
    }

    fun restoreMtuIfUnset() {
        val currentG0 = synchronized(stateLock) {
            if (mtu == 0) {
                val persisted = CrashGuard.runGuarded(ENGINE_TAG, "callbacks.readPersistedMtu", fallback = 0) {
                    callbacks.readPersistedMtu()
                }
                if (persisted >= 23) {
                    mtu = persisted
                    g0 = MessageFragmenter.computeG0(persisted)
                }
            }
            g0
        }
        synchronized(schedulerLock) {
            if (ratePacingBps == 0 && currentG0 < 397) {
                ratePacingBps = 300
            }
        }
    }

    fun onCharacteristicWriteRequest(
        address: String,
        charUuid: UUID,
        preparedWrite: Boolean,
        needResponse: Boolean,
        offset: Int,
        value: ByteArray,
        beforePayloadDispatch: ((GattWriteAck) -> Unit)? = null,
    ): GattWriteAck? {
        synchronized(stateLock) {
            knownPeerAddresses.add(address)
        }
        if (!preparedWrite) {
            val ack = if (needResponse) GattWriteAck(status = 0, offset = 0, value = null) else null
            if (ack != null) {
                CrashGuard.runGuarded(ENGINE_TAG, "beforePayloadDispatch") {
                    beforePayloadDispatch?.invoke(ack)
                }
            }
            handleCharacteristicPayload(address, charUuid, value)
            return ack
        }

        val key = address to charUuid
        synchronized(stateLock) {
            if (offset == 0) {
                preparedWrites.remove(key)
            }
            val buf = preparedWrites.getOrPut(key) { ByteArrayOutputStream() }
            if (offset < 0 || offset != buf.size() || buf.size() + value.size > PREPARED_WRITE_MAX_BYTES) {
                preparedWrites.remove(key)
            } else {
                buf.write(value)
            }
        }
        return if (needResponse) GattWriteAck(status = 0, offset = offset, value = value) else null
    }

    fun onExecuteWrite(address: String, execute: Boolean): GattWriteAck {
        val entries = ArrayList<Pair<UUID, ByteArray>>()
        synchronized(stateLock) {
            val iter = preparedWrites.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next()
                if (entry.key.first == address) {
                    entries.add(entry.key.second to entry.value.toByteArray())
                    iter.remove()
                }
            }
        }
        if (execute) {
            for ((charUuid, payload) in entries) {
                handleCharacteristicPayload(address, charUuid, payload)
            }
        }
        return GattWriteAck(status = 0, offset = 0, value = null)
    }

    fun handleCharacteristicPayload(address: String, charUuid: UUID, payload: ByteArray) {
        lastBleRxElapsedMs = elapsedClock()
        if (charUuid == AUDIO_CHAR_UUID) {
            handleAudioRx(address, payload)
            return
        }
        if (charUuid == CONTROL_CHAR_UUID) {
            handleControlRx(address, payload)
        }
    }

    private fun handleAudioRx(address: String, frame: ByteArray) {
        val sess = synchronized(stateLock) {
            val currentAddr = activeAddress
            if (currentAddr != null && currentAddr != address) {
                null
            } else {
                activeSession
            }
        } ?: return
        val decrypted = sess.decryptAudio(frame) ?: return
        val pt = decrypted.plaintext
        if (pt.size >= 14 && pt[3] == 0x00.toByte()) {
            if (pt[4] == 'r'.code.toByte() && pt[5] == 'x'.code.toByte()) {
                val ackedBytes = ByteBuffer.wrap(pt, 6, 8).order(ByteOrder.LITTLE_ENDIAN).long
                onFlowControlAck(ackedBytes)
                return
            }
            if (pt[4] == 'v'.code.toByte() && pt[5] == 'q'.code.toByte()) {
                val bb = ByteBuffer.wrap(pt, 6, pt.size - 6).order(ByteOrder.LITTLE_ENDIAN)
                val m0 = bb.int.toLong() and 0xFFFFFFFFL
                val m1 = bb.int.toLong() and 0xFFFFFFFFL
                val rk = if (bb.remaining() >= 1) bb.get().toInt() and 0xFF else 0
                CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onVoiceQualityTelemetry") {
                    callbacks.onVoiceQualityTelemetry(m0, m1, rk)
                }
                return
            }
        }
        if (pt.size > 2) {
            CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onAudioRxFrame") {
                callbacks.onAudioRxFrame(pt)
            }
        }
    }

    private fun handleControlRx(address: String, payload: ByteArray) {
        val raw = try {
            JSONObject(String(payload, Charsets.UTF_8))
        } catch (e: JSONException) {
            BridgeLogStore.w(ENGINE_TAG, "Ignoring malformed JSON control payload", e)
            return
        }
        val msg = if (raw.opt("t") == "frag") {
            fragmentReassembler.feed(raw) ?: return
        } else {
            raw
        }

        when (msg.optString("t")) {
            "pair" -> handlePairMessage(address, msg)
            "hello" -> handleHelloMessage(address, msg)
            "x" -> handleEncryptedMessage(address, msg)
            else -> {
                // Ignore unrecognized unencrypted control message types
            }
        }
    }

    private fun handlePairMessage(address: String, msg: JSONObject) {
        val (prevSession, prevAddr) = synchronized(stateLock) {
            activeSession to activeAddress
        }
        val result = linkKeyManager.handlePair(msg, wallClock())
        enqueueUnencryptedControl(result.reply, targetAddress = address, priorityFirst = true)
        if (!result.paired) {
            return
        }
        if (result.replacedDifferentPeer) {
            if (prevSession != null) {
                enqueueEncryptedControl(
                    session = prevSession,
                    msg = JSONObject().put("t", "unpaired"),
                    targetAddress = prevAddr,
                )
            }
            CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onPeerReplaced") {
                callbacks.onPeerReplaced()
            }
            if (prevAddr != null && prevAddr != address) {
                timer.schedule(TAG_PAIR_DISCONNECT, 800L, Runnable {
                    CrashGuard.runGuarded(ENGINE_TAG, "transport.cancelConnection") {
                        transport.cancelConnection(prevAddr)
                    }
                })
            }
        }
        cancelHandshakeTimeout()
        synchronized(stateLock) {
            activeSession = null
            activeAddress = null
            sessionVerified = false
            forgottenPendingAddress = null
        }
        timer.schedule(TAG_PAIR_ADV_REFRESH, 1_500L, Runnable { refreshAdvertising() })
        CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged") {
            callbacks.onLinkStateChanged()
        }
    }

    private fun handleHelloMessage(address: String, msg: JSONObject) {
        val result = linkKeyManager.handleHello(msg, wallClock())
        val newSession = result.session
        if (newSession == null) {
            enqueueUnencryptedControl(result.reply, targetAddress = address, priorityFirst = true)
            return
        }
        if (result.isForgottenPeer) {
            synchronized(stateLock) {
                forgottenPendingAddress = address
                activeSession = newSession
                activeAddress = address
                sessionVerified = false
            }
            resetFlowControl()
            enqueueUnencryptedControl(result.reply, targetAddress = address, priorityFirst = true)
            scheduleHandshakeTimeout(address, newSession)
            CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged") {
                callbacks.onLinkStateChanged()
            }
            return
        }

        val holdAsPending = synchronized(stateLock) {
            val currentAddr = activeAddress
            val currentSubs = currentAddr != null && controlSubscribers.contains(currentAddr)
            if (activeSession != null && sessionVerified && currentAddr != null && currentAddr != address && currentSubs) {
                pendingSessions[address] = newSession
                true
            } else {
                pendingSessions.remove(address)
                forgottenPendingAddress = null
                activeSession = newSession
                activeAddress = address
                sessionVerified = false
                false
            }
        }
        if (holdAsPending) {
            enqueueUnencryptedControl(result.reply, targetAddress = address, priorityFirst = true)
            return
        }

        resetFlowControl()
        enqueueUnencryptedControl(result.reply, targetAddress = address, priorityFirst = true)
        scheduleHandshakeTimeout(address, newSession)
        CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged") {
            callbacks.onLinkStateChanged()
        }
    }

    private fun scheduleHandshakeTimeout(address: String, newSession: AesGcmSession) {
        cancelHandshakeTimeout()
        handshakeTimeoutHandle = timer.schedule(TAG_HANDSHAKE_TIMEOUT, HANDSHAKE_TIMEOUT_MS, Runnable {
            val timedOut = synchronized(stateLock) {
                if (activeSession === newSession && !sessionVerified) {
                    activeSession = null
                    activeAddress = null
                    sessionVerified = false
                    if (forgottenPendingAddress == address) {
                        forgottenPendingAddress = null
                    }
                    true
                } else {
                    false
                }
            }
            if (timedOut) {
                CrashGuard.runGuarded(ENGINE_TAG, "transport.cancelConnection(timeout)") {
                    transport.cancelConnection(address)
                }
                CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged(timeout)") {
                    callbacks.onLinkStateChanged()
                }
            }
        })
    }

    private fun handleEncryptedMessage(address: String, env: JSONObject) {
        val candidate = synchronized(stateLock) { pendingSessions[address] }
        val decrypted: JSONObject
        if (candidate != null) {
            decrypted = candidate.decryptControl(env) ?: return
            synchronized(stateLock) {
                pendingSessions.remove(address)
                activeSession = candidate
                activeAddress = address
                sessionVerified = true
                forgottenPendingAddress = null
            }
            cancelHandshakeTimeout()
            resetFlowControl()
            CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged(promote)") {
                callbacks.onLinkStateChanged()
            }
        } else {
            val sess = synchronized(stateLock) {
                val currentAddr = activeAddress
                if (currentAddr != null && currentAddr != address) {
                    null
                } else {
                    activeSession
                }
            } ?: return
            decrypted = sess.decryptControl(env) ?: return
            val newlyVerified = synchronized(stateLock) {
                if (!sessionVerified && activeSession === sess) {
                    sessionVerified = true
                    true
                } else {
                    false
                }
            }
            if (newlyVerified) {
                cancelHandshakeTimeout()
                CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged(verified)") {
                    callbacks.onLinkStateChanged()
                }
            }
        }

        val forgottenAddr = synchronized(stateLock) { forgottenPendingAddress }
        if (forgottenAddr != null) {
            if (address == forgottenAddr && decrypted.optString("t") == "ready") {
                val sess = synchronized(stateLock) { activeSession }
                if (sess != null) {
                    enqueueEncryptedControl(
                        session = sess,
                        msg = JSONObject().put("t", "unpaired"),
                        targetAddress = address,
                    ) {
                        linkKeyManager.clearForgotten()
                        synchronized(stateLock) {
                            if (forgottenPendingAddress == address) {
                                forgottenPendingAddress = null
                            }
                            if (activeAddress == address) {
                                activeSession = null
                                activeAddress = null
                                sessionVerified = false
                            }
                        }
                        CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onUnpairedNoticeSent") {
                            callbacks.onUnpairedNoticeSent()
                        }
                        CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onLinkStateChanged(unpaired)") {
                            callbacks.onLinkStateChanged()
                        }
                        refreshAdvertising()
                    }
                }
            }
            return
        }

        CrashGuard.runGuarded(ENGINE_TAG, "callbacks.onEncryptedControlMessage") {
            callbacks.onEncryptedControlMessage(address, decrypted)
        }
    }

    fun sendControl(
        msg: JSONObject,
        targetAddress: String? = null,
        onSent: (() -> Unit)? = null,
    ): Boolean {
        val (sess, currentG0) = synchronized(stateLock) {
            if (!sessionVerified || forgottenPendingAddress != null || controlSubscribers.isEmpty()) {
                return false
            }
            val s = activeSession ?: return false
            s to g0
        }
        synchronized(c0) {
            val stillValid = synchronized(stateLock) {
                activeSession === sess && sessionVerified && forgottenPendingAddress == null && controlSubscribers.isNotEmpty()
            }
            if (!stillValid) return false
            val env = sess.encryptControl(msg)
            val chunks = MessageFragmenter.fragment(env, currentG0)
            for (i in chunks.indices) {
                val cb = if (i == chunks.lastIndex) onSent else null
                c0.addLast(PendingPacket(CONTROL_CHAR_UUID, chunks[i], targetAddress, cb))
            }
        }
        scheduleNext()
        return true
    }

    fun sendUnpairedNoticeAndForget(onSent: (() -> Unit)? = null): Boolean {
        val (sess, targetAddr, currentG0) = synchronized(stateLock) {
            if (!sessionVerified || forgottenPendingAddress != null || controlSubscribers.isEmpty()) {
                return false
            }
            val s = activeSession ?: return false
            val addr = activeAddress
            sessionVerified = false
            Triple(s, addr, g0)
        }
        synchronized(c0) {
            val env = sess.encryptControl(JSONObject().put("t", "unpaired"))
            val chunks = MessageFragmenter.fragment(env, currentG0)
            for (i in chunks.indices) {
                val cb = if (i == chunks.lastIndex) onSent else null
                c0.addLast(PendingPacket(CONTROL_CHAR_UUID, chunks[i], targetAddr, cb))
            }
        }
        scheduleNext()
        return true
    }

    fun sendBulk(
        msg: JSONObject,
        targetAddress: String? = null,
        onSent: (() -> Unit)? = null,
    ): Boolean {
        val (sess, currentG0) = synchronized(stateLock) {
            if (!sessionVerified || forgottenPendingAddress != null || controlSubscribers.isEmpty()) {
                return false
            }
            val s = activeSession ?: return false
            s to g0
        }
        synchronized(e0) {
            val stillValid = synchronized(stateLock) {
                activeSession === sess && sessionVerified && forgottenPendingAddress == null && controlSubscribers.isNotEmpty()
            }
            if (!stillValid) return false
            val env = sess.encryptBulk(msg, allowDeflate = zDeflateEnabled)
            val chunks = MessageFragmenter.fragment(env, currentG0)
            for (i in chunks.indices) {
                val cb = if (i == chunks.lastIndex) onSent else null
                e0.addLast(PendingPacket(CONTROL_CHAR_UUID, chunks[i], targetAddress, cb))
            }
        }
        scheduleNext()
        return true
    }

    fun sendAudioPayload(plaintext: ByteArray, batchCount: Int = 1): Boolean {
        val sess = synchronized(stateLock) {
            if (!sessionVerified || forgottenPendingAddress != null || audioSubscribers.isEmpty()) {
                return false
            }
            activeSession ?: return false
        }
        val maxD0 = maxOf(3, 8 / maxOf(1, batchCount))
        synchronized(d0) {
            val targetAddr = synchronized(stateLock) {
                if (activeSession !== sess || !sessionVerified || forgottenPendingAddress != null || audioSubscribers.isEmpty()) {
                    return false
                }
                activeAddress
            }
            val frame = sess.encryptAudio(plaintext)
            while (d0.size >= maxD0) {
                d0.pollFirst()
            }
            d0.addLast(PendingPacket(AUDIO_CHAR_UUID, frame, targetAddr, null))
        }
        scheduleNext()
        return true
    }

    fun enqueueUnencryptedControl(
        msg: JSONObject,
        targetAddress: String? = null,
        priorityFirst: Boolean = false,
        onSent: (() -> Unit)? = null,
    ) {
        val effectiveG0 = synchronized(stateLock) { g0 }
        val chunks = MessageFragmenter.fragment(msg, effectiveG0)
        synchronized(c0) {
            if (priorityFirst) {
                for (i in chunks.indices.reversed()) {
                    val cb = if (i == chunks.lastIndex) onSent else null
                    c0.addFirst(PendingPacket(CONTROL_CHAR_UUID, chunks[i], targetAddress, cb))
                }
            } else {
                for (i in chunks.indices) {
                    val cb = if (i == chunks.lastIndex) onSent else null
                    c0.addLast(PendingPacket(CONTROL_CHAR_UUID, chunks[i], targetAddress, cb))
                }
            }
        }
        scheduleNext()
    }

    private fun enqueueEncryptedControl(
        session: AesGcmSession,
        msg: JSONObject,
        targetAddress: String? = null,
        onSent: (() -> Unit)? = null,
    ) {
        val currentG0 = synchronized(stateLock) { g0 }
        synchronized(c0) {
            val env = session.encryptControl(msg)
            val chunks = MessageFragmenter.fragment(env, currentG0)
            for (i in chunks.indices) {
                val cb = if (i == chunks.lastIndex) onSent else null
                c0.addLast(PendingPacket(CONTROL_CHAR_UUID, chunks[i], targetAddress, cb))
            }
        }
        scheduleNext()
    }

    fun onFlowControlAck(ackedBytes: Long) {
        var shouldSchedule = false
        synchronized(schedulerLock) {
            if (!fcEnabled || ackedBytes <= y1AckedBytes) return
            val nowElapsed = elapsedClock()
            var sentAtElapsed = 0L
            synchronized(flowAckTimestamps) {
                while (flowAckTimestamps.isNotEmpty() && flowAckTimestamps.first().first <= ackedBytes) {
                    sentAtElapsed = flowAckTimestamps.removeFirst().second
                }
            }
            val currentG0 = synchronized(stateLock) { g0 }
            if (sentAtElapsed > 0L) {
                val rtt = nowElapsed - sentAtElapsed
                val minWin = (currentG0 * 2).toLong()
                if (flowWindowBytes < minWin) {
                    flowWindowBytes = minWin
                }
                if (rtt < 250L && e0.isNotEmpty()) {
                    flowWindowBytes = minOf(flowWindowBytes + maxOf(flowWindowBytes / 4L, currentG0.toLong()), MAX_FLOW_WINDOW_BYTES)
                } else if (rtt > 500L) {
                    flowWindowBytes = maxOf((flowWindowBytes * 3L) / 4L, minWin)
                }
            }
            y1AckedBytes = ackedBytes
            x1SentBytes.updateAndGet { current -> maxOf(current, ackedBytes) }
            timer.cancelTag(TAG_FLOW_STALL)
            flowStallScheduled = false
            shouldSchedule = true
        }
        if (shouldSchedule) {
            scheduleNext()
        }
    }

    fun scheduleNext() {
        var pktToSend: PendingPacket? = null
        var kindToSend: QueueKind? = null
        var targetToSend: String? = null
        var postScheduleNext = false

        synchronized(schedulerLock) {
            if (inFlight.get() || pacingDelayActive) {
                return
            }
            val isCall = inCall
            val unacked = if (fcEnabled) x1SentBytes.get() - y1AckedBytes else 0L
            val nextBulkLen = e0.peekFirst()?.value?.size?.toLong() ?: 0L
            val bulkAllowed = !fcEnabled || unacked <= 0L || (nextBulkLen + unacked <= flowWindowBytes)
            val controlAllowed = !fcEnabled || isCall || y1AckedBytes == 0L || unacked <= flowWindowBytes

            val pickAudioFirst = isCall && h1LastWasControl && d0.isNotEmpty()
            val chosenKind: QueueKind? = when {
                pickAudioFirst -> QueueKind.D0
                c0.isNotEmpty() && controlAllowed -> QueueKind.C0
                d0.isNotEmpty() -> QueueKind.D0
                e0.isNotEmpty() && !isCall && bulkAllowed -> QueueKind.E0
                else -> null
            }

            if (chosenKind == null) {
                if (fcEnabled && (c0.isNotEmpty() || (e0.isNotEmpty() && !isCall)) && !flowStallScheduled) {
                    flowStallScheduled = true
                    timer.schedule(TAG_FLOW_STALL, FLOW_STALL_MS, Runnable {
                        var resume = false
                        synchronized(schedulerLock) {
                            flowStallScheduled = false
                            if (fcEnabled) {
                                val minWin = (synchronized(stateLock) { g0 } * 2).toLong()
                                flowWindowBytes = maxOf(flowWindowBytes / 2L, minWin)
                                synchronized(flowAckTimestamps) {
                                    flowAckTimestamps.clear()
                                }
                                x1SentBytes.set(y1AckedBytes)
                                resume = true
                            }
                        }
                        if (resume) {
                            scheduleNext()
                        }
                    })
                }
                return
            }

            val deque = when (chosenKind) {
                QueueKind.C0 -> c0
                QueueKind.D0 -> d0
                QueueKind.E0 -> e0
            }
            val pkt = deque.pollFirst() ?: return
            h1LastWasControl = (chosenKind == QueueKind.C0)

            val targetAddr = resolveTargetAddress(pkt)
            if (targetAddr == null) {
                postScheduleNext = hasMoreDeliverableWork()
                return@synchronized
            }

            // Assign inFlight* and arm TAG_NOTIFY_WATCHDOG BEFORE transport.notifyCharacteristic
            inFlight.set(true)
            inFlightPacket = pkt
            inFlightQueue = chosenKind
            inFlightTargetAddress = targetAddr
            sendStartedElapsedMs = elapsedClock()
            notifyStallGrace = false

            val currentActive = synchronized(stateLock) { activeAddress }
            if (pkt.charUuid == CONTROL_CHAR_UUID && targetAddr == currentActive) {
                val cumulative = x1SentBytes.addAndGet(pkt.value.size.toLong())
                synchronized(flowAckTimestamps) {
                    flowAckTimestamps.addLast(cumulative to elapsedClock())
                    while (flowAckTimestamps.size > 400) {
                        flowAckTimestamps.removeFirst()
                    }
                }
            }

            timer.cancelTag(TAG_NOTIFY_STALL_GRACE)
            timer.cancelTag(TAG_NOTIFY_WATCHDOG)
            timer.schedule(TAG_NOTIFY_WATCHDOG, NOTIFY_WATCHDOG_MS, Runnable {
                onNotifyWatchdogTimeout()
            })

            pktToSend = pkt
            kindToSend = chosenKind
            targetToSend = targetAddr
        }

        if (postScheduleNext) {
            timer.post(Runnable { scheduleNext() })
            return
        }

        val pkt = pktToSend ?: return
        val chosenKind = kindToSend ?: return
        val targetAddr = targetToSend ?: return

        val rc = CrashGuard.runGuarded(ENGINE_TAG, "transport.notifyCharacteristic", fallback = 257) {
            transport.notifyCharacteristic(targetAddr, pkt.charUuid, pkt.value)
        }
        if (rc != 0) {
            var stuckReason: String? = null
            synchronized(schedulerLock) {
                if (inFlight.get() && inFlightPacket === pkt) {
                    timer.cancelTag(TAG_NOTIFY_WATCHDOG)
                    timer.cancelTag(TAG_NOTIFY_STALL_GRACE)
                    val currentActive = synchronized(stateLock) { activeAddress }
                    if (pkt.charUuid == CONTROL_CHAR_UUID && targetAddr == currentActive) {
                        rollbackControlSentBytes(pkt.value.size.toLong())
                    }
                    inFlightPacket = null
                    inFlightQueue = null
                    inFlightTargetAddress = null
                    inFlight.set(false)
                    if (chosenKind != QueueKind.D0) {
                        val deque = if (chosenKind == QueueKind.C0) c0 else e0
                        deque.addFirst(pkt)
                    }
                    val nowElapsed = elapsedClock()
                    if (sendRetrySinceMs == 0L) {
                        sendRetrySinceMs = nowElapsed
                    }
                    if (nowElapsed - sendRetrySinceMs <= NOTIFY_SEND_RETRY_CAP_MS) {
                        timer.cancelTag(TAG_SEND_RETRY)
                        timer.schedule(TAG_SEND_RETRY, NOTIFY_SEND_RETRY_DELAY_MS, Runnable { scheduleNext() })
                    } else {
                        sendRetrySinceMs = 0L
                        stuckReason = "notify error $rc"
                    }
                }
            }
            if (stuckReason != null) {
                handleStuckNotifications(stuckReason!!)
            }
            return
        }

        synchronized(schedulerLock) {
            sendRetrySinceMs = 0L
        }
    }

    fun onNotificationSent(address: String, status: Int) {
        var stuckReason: String? = null
        var onSentCallback: (() -> Unit)? = null
        var callScheduleNext = false

        synchronized(schedulerLock) {
            timer.cancelTag(TAG_NOTIFY_WATCHDOG)
            timer.cancelTag(TAG_NOTIFY_STALL_GRACE)
            notifyStallGrace = false
            unconfirmedCount = 0

            val pkt = inFlightPacket
            val queueKind = inFlightQueue
            val targetAddr = inFlightTargetAddress
            inFlightPacket = null
            inFlightQueue = null
            inFlightTargetAddress = null

            val rtt = elapsedClock() - sendStartedElapsedMs
            if (status == 0) {
                lastNotifyConfirmWallMs = wallClock()
                lastConfirmWallMs = lastNotifyConfirmWallMs
                if ((queueKind == QueueKind.C0 || queueKind == QueueKind.E0) && !fcEnabled && ratePacingBps != 0) {
                    if (rtt > 400L) {
                        fastAckCount = 0
                        ratePacingBps = maxOf((ratePacingBps * 3) / 4, 80)
                        burstPacingBps = maxOf((burstPacingBps * 3) / 4, 80)
                    } else if (rtt < 100L) {
                        fastAckCount++
                        if (fastAckCount >= 40) {
                            fastAckCount = 0
                            if (ratePacingBps < 300) {
                                ratePacingBps = minOf(((ratePacingBps * 11) / 10) + 1, 300)
                            }
                            if (burstPacingBps < 2400) {
                                burstPacingBps = minOf(((burstPacingBps * 11) / 10) + 1, 2400)
                            }
                        }
                    }
                }
            }

            if (status != 0 && pkt != null && (queueKind == QueueKind.C0 || queueKind == QueueKind.E0)) {
                val currentActive = synchronized(stateLock) { activeAddress }
                if (pkt.charUuid == CONTROL_CHAR_UUID && targetAddr == currentActive) {
                    rollbackControlSentBytes(pkt.value.size.toLong())
                }
                val deque = if (queueKind == QueueKind.C0) c0 else e0
                deque.addFirst(pkt)
                inFlight.set(false)
                notifyRetryCount++
                if (notifyRetryCount < MAX_NOTIFY_RETRIES) {
                    timer.cancelTag(TAG_SEND_RETRY)
                    timer.schedule(TAG_SEND_RETRY, NOTIFY_ERROR_RETRY_DELAY_MS, Runnable { scheduleNext() })
                } else {
                    notifyRetryCount = 0
                    stuckReason = "GATT status $status"
                }
                return@synchronized
            }

            notifyRetryCount = 0
            if (status == 0 && pkt?.onSent != null) {
                onSentCallback = pkt.onSent
            }

            val delayMs = if (status == 0 && !fcEnabled && ratePacingBps != 0 && pkt != null &&
                (queueKind == QueueKind.C0 || queueKind == QueueKind.E0)
            ) {
                val nowElapsed = elapsedClock()
                val recentRx = lastBleRxElapsedMs > 0L && (nowElapsed - lastBleRxElapsedMs) in 0L until 300L
                val effRate = if (recentRx) maxOf(ratePacingBps, burstPacingBps) else ratePacingBps
                (pkt.value.size.toLong() * 1000L) / effRate.toLong()
            } else {
                0L
            }

            inFlight.set(false)
            if (delayMs > 0L) {
                timer.cancelTag(TAG_PACING_DELAY)
                pacingDelayActive = true
                timer.schedule(TAG_PACING_DELAY, delayMs, Runnable {
                    synchronized(schedulerLock) {
                        pacingDelayActive = false
                    }
                    scheduleNext()
                })
            } else if (!pacingDelayActive) {
                callScheduleNext = true
            }
        }

        if (onSentCallback != null) {
            timer.post(Runnable {
                CrashGuard.runGuarded(ENGINE_TAG, "onSentCallback") {
                    onSentCallback!!.invoke()
                }
            })
        }
        if (stuckReason != null) {
            handleStuckNotifications(stuckReason!!)
            return
        }
        if (callScheduleNext) {
            scheduleNext()
        }
    }

    private fun onNotifyWatchdogTimeout() {
        var stuckReason: String? = null
        var callScheduleNext = false

        synchronized(schedulerLock) {
            if (!inFlight.get()) return
            val pkt = inFlightPacket
            val queueKind = inFlightQueue
            val targetAddr = inFlightTargetAddress
            val recentlyConfirmed = (wallClock() - lastNotifyConfirmWallMs) < 15_000L
            val currentG0 = synchronized(stateLock) { g0 }
            val currentActive = synchronized(stateLock) { activeAddress }

            if (!notifyStallGrace && pkt != null && (queueKind == QueueKind.C0 || queueKind == QueueKind.E0) && recentlyConfirmed) {
                notifyStallGrace = true
                if (ratePacingBps == 0) {
                    ratePacingBps = 300
                }
                ratePacingBps = maxOf((ratePacingBps * 3) / 4, 80)
                burstPacingBps = maxOf((burstPacingBps * 3) / 4, 80)
                if (fcEnabled) {
                    val minWin = (currentG0 * 2).toLong()
                    flowWindowBytes = maxOf((flowWindowBytes * 3L) / 4L, minWin)
                }
                timer.cancelTag(TAG_NOTIFY_STALL_GRACE)
                timer.schedule(TAG_NOTIFY_STALL_GRACE, NOTIFY_STALL_GRACE_MS, Runnable {
                    onNotifyWatchdogTimeout()
                })
                return
            }

            notifyStallGrace = false
            inFlightPacket = null
            inFlightQueue = null
            inFlightTargetAddress = null

            if (pkt != null && (queueKind == QueueKind.C0 || queueKind == QueueKind.E0) && recentlyConfirmed) {
                if (pkt.charUuid == CONTROL_CHAR_UUID && targetAddr == currentActive) {
                    rollbackControlSentBytes(pkt.value.size.toLong())
                }
                val deque = if (queueKind == QueueKind.C0) c0 else e0
                deque.addFirst(pkt)
                if (fcEnabled) {
                    val minWin = (currentG0 * 2).toLong()
                    flowWindowBytes = maxOf(flowWindowBytes / 2L, minWin)
                }
                burstPacingBps = maxOf(burstPacingBps / 2, 80)
                ratePacingBps = if (ratePacingBps != 0) maxOf(ratePacingBps / 2, 80) else 300
                val delayMs = (pkt.value.size.toLong() * 1000L) / ratePacingBps.toLong()
                inFlight.set(false)
                timer.cancelTag(TAG_PACING_DELAY)
                pacingDelayActive = true
                timer.schedule(TAG_PACING_DELAY, delayMs, Runnable {
                    synchronized(schedulerLock) {
                        pacingDelayActive = false
                    }
                    scheduleNext()
                })
                return
            }

            if ((queueKind == QueueKind.C0 || queueKind == QueueKind.E0) && pkt != null) {
                if (pkt.charUuid == CONTROL_CHAR_UUID && targetAddr == currentActive) {
                    rollbackControlSentBytes(pkt.value.size.toLong())
                }
                if (queueKind == QueueKind.C0) {
                    c0.addFirst(pkt)
                }
            }
            unconfirmedCount++
            inFlight.set(false)
            val threshold = if (inCall) 6 else 3
            if (unconfirmedCount < threshold) {
                callScheduleNext = !pacingDelayActive
            } else {
                stuckReason = "$unconfirmedCount unconfirmed"
            }
        }

        if (stuckReason != null) {
            handleStuckNotifications(stuckReason!!)
        } else if (callScheduleNext) {
            scheduleNext()
        }
    }

    private fun handleStuckNotifications(reason: String) {
        synchronized(schedulerLock) {
            unconfirmedCount = 0
            lastReopenWallMs = wallClock()
        }
        tearDownActiveSession(clearQueues = true)
        CrashGuard.runGuarded(ENGINE_TAG, "transport.reopenGattServer") {
            transport.reopenGattServer(reason)
        }
    }

    fun tearDownActiveSession(clearQueues: Boolean = true) {
        cancelHandshakeTimeout()
        synchronized(schedulerLock) {
            timer.cancelTag(TAG_NOTIFY_WATCHDOG)
            timer.cancelTag(TAG_NOTIFY_STALL_GRACE)
            timer.cancelTag(TAG_FLOW_STALL)
            timer.cancelTag(TAG_PACING_DELAY)
            timer.cancelTag(TAG_SEND_RETRY)
            inFlight.set(false)
            inFlightPacket = null
            inFlightQueue = null
            inFlightTargetAddress = null
            notifyStallGrace = false
            pacingDelayActive = false
            unconfirmedCount = 0
            notifyRetryCount = 0
            sendRetrySinceMs = 0L
            lastNotifyConfirmWallMs = 0L
            ratePacingBps = 0
            burstPacingBps = 2400
            fastAckCount = 0
        }
        synchronized(stateLock) {
            activeSession = null
            activeAddress = null
            sessionVerified = false
            forgottenPendingAddress = null
            mtu = 0
            g0 = MessageFragmenter.DEFAULT_G0
        }
        resetFlowControl()
        if (clearQueues) {
            synchronized(c0) { c0.clear() }
            synchronized(d0) { d0.clear() }
            synchronized(e0) { e0.clear() }
            fragmentReassembler.clear()
        }
    }

    fun resetOnGattReopen() {
        synchronized(stateLock) {
            controlSubscribers.clear()
            audioSubscribers.clear()
            preparedWrites.clear()
            pendingSessions.clear()
        }
        tearDownActiveSession(clearQueues = true)
        timer.cancelTag(TAG_ADV_ROTATE)
        timer.cancelTag(TAG_PAIR_ADV_REFRESH)
        timer.cancelTag(TAG_PAIR_DISCONNECT)
    }

    fun resetOnFullStop() {
        synchronized(stateLock) {
            controlSubscribers.clear()
            audioSubscribers.clear()
            knownPeerAddresses.clear()
            preparedWrites.clear()
            pendingSessions.clear()
        }
        tearDownActiveSession(clearQueues = true)
        timer.cancelTag(TAG_ADV_ROTATE)
        timer.cancelTag(TAG_PAIR_ADV_REFRESH)
        timer.cancelTag(TAG_PAIR_DISCONNECT)
    }

    fun resetFlowControl() {
        val currentG0 = synchronized(stateLock) { g0 }
        synchronized(schedulerLock) {
            fcEnabled = false
            zDeflateEnabled = false
            x1SentBytes.set(0L)
            y1AckedBytes = 0L
            flowWindowBytes = (currentG0 * 2).toLong()
            synchronized(flowAckTimestamps) {
                flowAckTimestamps.clear()
            }
            timer.cancelTag(TAG_FLOW_STALL)
            flowStallScheduled = false
        }
    }

    private fun rollbackControlSentBytes(packetBytes: Long) {
        x1SentBytes.updateAndGet { cur -> maxOf(cur - packetBytes, y1AckedBytes) }
    }

    private fun resolveTargetAddress(pkt: PendingPacket): String? {
        synchronized(stateLock) {
            val subs = if (pkt.charUuid == AUDIO_CHAR_UUID) audioSubscribers else controlSubscribers
            if (pkt.targetAddress != null) {
                return if (subs.contains(pkt.targetAddress)) pkt.targetAddress else null
            }
            val active = activeAddress
            if (active != null && subs.contains(active)) {
                return active
            }
            return subs.firstOrNull()
        }
    }

    private fun hasMoreDeliverableWork(): Boolean {
        synchronized(stateLock) {
            if (controlSubscribers.isNotEmpty() && (c0.isNotEmpty() || (!inCall && e0.isNotEmpty()))) {
                return true
            }
            if (audioSubscribers.isNotEmpty() && d0.isNotEmpty()) {
                return true
            }
            return false
        }
    }

    private fun cancelHandshakeTimeout() {
        handshakeTimeoutHandle?.let { timer.cancel(it) }
        handshakeTimeoutHandle = null
        timer.cancelTag(TAG_HANDSHAKE_TIMEOUT)
    }

    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01")
        val CONTROL_CHAR_UUID: UUID = UUID.fromString("7e1b0002-5b8f-4c2a-9d3e-2f6a1b0c9d01")
        val AUDIO_CHAR_UUID: UUID = UUID.fromString("7e1b0003-5b8f-4c2a-9d3e-2f6a1b0c9d01")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        val ENABLE_NOTIFICATION_VALUE: ByteArray = byteArrayOf(0x01, 0x00)

        const val MANUFACTURER_ID_BRIDGE: Int = 0xFFFF // 65535
        const val PREPARED_WRITE_MAX_BYTES: Int = 4096
        const val HANDSHAKE_TIMEOUT_MS: Long = 12_000L
        const val NOTIFY_WATCHDOG_MS: Long = 1_500L
        const val NOTIFY_STALL_GRACE_MS: Long = 8_000L
        const val FLOW_STALL_MS: Long = 3_000L
        const val ADV_ROTATE_MS: Long = 900_000L
        const val QR_WINDOW_CHECK_MS: Long = 300_000L
        const val MAX_NOTIFY_RETRIES: Int = 20
        const val NOTIFY_SEND_RETRY_DELAY_MS: Long = 30L
        const val NOTIFY_SEND_RETRY_CAP_MS: Long = 1_500L
        const val NOTIFY_ERROR_RETRY_DELAY_MS: Long = 150L
        const val MAX_FLOW_WINDOW_BYTES: Long = 24_000L

        private const val ENGINE_TAG = "BleBridgeGattEngine"
        private const val TAG_ADV_ROTATE = "adv_rotate"
        private const val TAG_PAIR_ADV_REFRESH = "pair_adv_refresh"
        private const val TAG_PAIR_DISCONNECT = "pair_disconnect"
        private const val TAG_HANDSHAKE_TIMEOUT = "handshake_timeout"
        private const val TAG_NOTIFY_WATCHDOG = "notify_watchdog"
        private const val TAG_NOTIFY_STALL_GRACE = "notify_stall_grace"
        private const val TAG_FLOW_STALL = "flow_stall"
        private const val TAG_PACING_DELAY = "pacing_delay"
        private const val TAG_SEND_RETRY = "send_retry"
    }
}

/**
 * Android BluetoothGattServer & BluetoothLeAdvertiser adapter delegating all protocol
 * and scheduling decisions to [BleBridgeGattEngine].
 */
class BleGattBridgeServer(
    private val context: Context,
    private val linkKeyManager: LinkKeyManager,
    private val callbacks: BleBridgeGattEngine.EngineCallbacks,
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val btManager = context.getSystemService(BluetoothManager::class.java)

    private val deviceMap = ConcurrentHashMap<String, BluetoothDevice>()
    private val timerHandles = ConcurrentHashMap<String, MutableList<Runnable>>()

    @Volatile
    private var gattServer: BluetoothGattServer? = null

    @Volatile
    private var controlChar: BluetoothGattCharacteristic? = null

    @Volatile
    private var audioChar: BluetoothGattCharacteristic? = null

    @Volatile
    private var advertisingActive: Boolean = false

    @Volatile
    private var lastAdvertisingWithMfrData: Boolean = false

    private val timerAdapter = object : BleBridgeGattEngine.GattSchedulerTimer {
        override fun schedule(tag: String, delayMs: Long, task: Runnable): Any {
            lateinit var wrapped: Runnable
            wrapped = Runnable {
                synchronized(timerHandles) {
                    timerHandles[tag]?.remove(wrapped)
                }
                CrashGuard.runGuarded(TAG, "timer.schedule($tag)") {
                    task.run()
                }
            }
            synchronized(timerHandles) {
                val list = timerHandles.getOrPut(tag) { mutableListOf() }
                list.add(wrapped)
            }
            mainHandler.postDelayed(wrapped, delayMs.coerceAtLeast(0L))
            return tag to wrapped
        }

        override fun cancel(handle: Any) {
            val pair = handle as? Pair<*, *> ?: return
            val tag = pair.first as? String ?: return
            val runnable = pair.second as? Runnable ?: return
            mainHandler.removeCallbacks(runnable)
            synchronized(timerHandles) {
                timerHandles[tag]?.remove(runnable)
            }
        }

        override fun cancelTag(tag: String) {
            val toRemove = synchronized(timerHandles) {
                timerHandles.remove(tag)?.toList().orEmpty()
            }
            for (r in toRemove) {
                mainHandler.removeCallbacks(r)
            }
        }

        override fun post(task: Runnable) {
            mainHandler.post {
                CrashGuard.runGuarded(TAG, "timer.post") {
                    task.run()
                }
            }
        }
    }

    private val transportAdapter = object : BleBridgeGattEngine.GattTransportPort {
        @SuppressLint("MissingPermission")
        override fun notifyCharacteristic(address: String, charUuid: UUID, value: ByteArray): Int {
            val server = gattServer ?: return 257
            val dev = deviceMap[address] ?: findConnectedDevice(address) ?: return 257
            val ch = when (charUuid) {
                BleBridgeGattEngine.CONTROL_CHAR_UUID -> controlChar
                BleBridgeGattEngine.AUDIO_CHAR_UUID -> audioChar
                else -> null
            } ?: return 257
            if (!hasConnectPermission()) return 257
            return synchronized(this@BleGattBridgeServer) {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        server.notifyCharacteristicChanged(dev, ch, false, value)
                    } else {
                        @Suppress("DEPRECATION")
                        ch.value = value
                        @Suppress("DEPRECATION")
                        if (server.notifyCharacteristicChanged(dev, ch, false)) 0 else 257
                    }
                } catch (_: SecurityException) {
                    257
                } catch (_: RuntimeException) {
                    257
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun cancelConnection(address: String) {
            val server = gattServer ?: return
            val dev = deviceMap[address] ?: findConnectedDevice(address) ?: return
            if (!hasConnectPermission()) return
            try {
                server.cancelConnection(dev)
            } catch (_: SecurityException) {
            } catch (_: RuntimeException) {
            }
        }

        override fun refreshAdvertising(
            paired: Boolean,
            pairingOpen: Boolean,
            mfrData: ByteArray?,
            pairingRemainingMs: Long,
        ) {
            startOrRestartAdvertising(mfrData)
        }

        override fun stopAdvertising() {
            stopBleAdvertising()
        }

        override fun reopenGattServer(reason: String) {
            BridgeLogStore.w(TAG, "Scheduling GATT server reopen: reason=$reason")
            mainHandler.post {
                CrashGuard.runGuarded(TAG, "transport.reopenGattServer") {
                    this@BleGattBridgeServer.reopenGattServer()
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun requestHighPhyIfSupported(address: String) {
            val server = gattServer ?: return
            val dev = deviceMap[address] ?: return
            if (!hasConnectPermission()) return
            try {
                server.setPreferredPhy(
                    dev,
                    BluetoothDevice.PHY_LE_2M_MASK,
                    BluetoothDevice.PHY_LE_2M_MASK,
                    BluetoothDevice.PHY_OPTION_NO_PREFERRED,
                )
            } catch (_: SecurityException) {
            } catch (_: RuntimeException) {
            }
        }
    }

    val engine: BleBridgeGattEngine = BleBridgeGattEngine(
        linkKeyManager = linkKeyManager,
        timer = timerAdapter,
        transport = transportAdapter,
        callbacks = callbacks,
        wallClock = { System.currentTimeMillis() },
        elapsedClock = { SystemClock.elapsedRealtime() },
    )

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            CrashGuard.runGuarded(TAG, "advertiseCallback.onStartSuccess") {
                advertisingActive = true
                BridgeLogStore.d(TAG, "BLE advertising started")
            }
        }

        override fun onStartFailure(errorCode: Int) {
            CrashGuard.runGuarded(TAG, "advertiseCallback.onStartFailure") {
                advertisingActive = false
                BridgeLogStore.w(TAG, "BLE advertising failed errorCode=$errorCode")
                if (errorCode == ADVERTISE_FAILED_DATA_TOO_LARGE && lastAdvertisingWithMfrData) {
                    startOrRestartAdvertising(mfrData = null)
                }
            }
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        @SuppressLint("MissingPermission")
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            CrashGuard.runGuarded(TAG, "gattCallback.onConnectionStateChange") {
                deviceMap[device.address] = device
                val connected = newState == BluetoothProfile.STATE_CONNECTED
                val isBonded = try {
                    if (hasConnectPermission()) device.bondState == BluetoothDevice.BOND_BONDED else false
                } catch (t: SecurityException) {
                    BridgeLogStore.w(TAG, "bondState check failed in onConnectionStateChange", t)
                    false
                }
                BridgeLogStore.i(
                    TAG,
                    "GATT connection state changed addr=${device.address} status=$status connected=$connected bonded=$isBonded",
                )
                engine.onConnectionStateChange(device.address, status, connected, isBonded)
                if (!connected) {
                    deviceMap.remove(device.address)
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            CrashGuard.runGuarded(TAG, "gattCallback.onServiceAdded") {
                BridgeLogStore.i(TAG, "GATT service added status=$status uuid=${service.uuid}")
                val peers = getConnectedBridgePeerAddresses()
                engine.onServiceAdded(status, peers)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray,
        ) {
            CrashGuard.runGuarded(TAG, "gattCallback.onCharacteristicWriteRequest") {
                deviceMap[device.address] = device
                var responseSent = false
                val ack = engine.onCharacteristicWriteRequest(
                    address = device.address,
                    charUuid = characteristic.uuid,
                    preparedWrite = preparedWrite,
                    needResponse = responseNeeded,
                    offset = offset,
                    value = value,
                    beforePayloadDispatch = { writeAck ->
                        if (responseNeeded && hasConnectPermission()) {
                            try {
                                gattServer?.sendResponse(device, requestId, writeAck.status, writeAck.offset, writeAck.value)
                                responseSent = true
                            } catch (t: SecurityException) {
                                BridgeLogStore.w(TAG, "sendResponse failed beforePayloadDispatch", t)
                            }
                        }
                    },
                )
                if (!responseSent && ack != null && responseNeeded && hasConnectPermission()) {
                    try {
                        gattServer?.sendResponse(device, requestId, ack.status, ack.offset, ack.value)
                    } catch (t: SecurityException) {
                        BridgeLogStore.w(TAG, "sendResponse failed in onCharacteristicWriteRequest", t)
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
            CrashGuard.runGuarded(TAG, "gattCallback.onExecuteWrite") {
                deviceMap[device.address] = device
                val ack = engine.onExecuteWrite(device.address, execute)
                if (hasConnectPermission()) {
                    try {
                        gattServer?.sendResponse(device, requestId, ack.status, ack.offset, ack.value)
                    } catch (t: SecurityException) {
                        BridgeLogStore.w(TAG, "sendResponse failed in onExecuteWrite", t)
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor?,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            CrashGuard.runGuarded(TAG, "gattCallback.onDescriptorWriteRequest") {
                deviceMap[device.address] = device
                val charUuid = descriptor?.characteristic?.uuid
                val descriptorUuid = descriptor?.uuid
                if (charUuid == null || descriptorUuid == null) {
                    BridgeLogStore.w(
                        TAG,
                        "Ignoring descriptor write with null characteristic/descriptor UUID from ${device.address}",
                    )
                    if (responseNeeded && hasConnectPermission()) {
                        try {
                            gattServer?.sendResponse(
                                device,
                                requestId,
                                android.bluetooth.BluetoothGatt.GATT_FAILURE,
                                0,
                                null,
                            )
                        } catch (t: SecurityException) {
                            BridgeLogStore.w(TAG, "sendResponse failed for null descriptor", t)
                        }
                    }
                    return@runGuarded
                }
                val status = engine.onDescriptorWriteRequest(
                    address = device.address,
                    charUuid = charUuid,
                    descriptorUuid = descriptorUuid,
                    value = value ?: ByteArray(0),
                )
                if (responseNeeded && hasConnectPermission()) {
                    try {
                        gattServer?.sendResponse(device, requestId, status, 0, null)
                    } catch (t: SecurityException) {
                        BridgeLogStore.w(TAG, "sendResponse failed in onDescriptorWriteRequest", t)
                    }
                }
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            CrashGuard.runGuarded(TAG, "gattCallback.onMtuChanged") {
                deviceMap[device.address] = device
                BridgeLogStore.d(TAG, "GATT MTU changed addr=${device.address} mtu=$mtu")
                engine.onMtuChanged(device.address, mtu)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            CrashGuard.runGuarded(TAG, "gattCallback.onNotificationSent") {
                engine.onNotificationSent(device.address, status)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun start() {
        if (!hasConnectPermission()) return
        if (gattServer != null) return

        val control = BluetoothGattCharacteristic(
            BleBridgeGattEngine.CONTROL_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    BleBridgeGattEngine.CCCD_UUID,
                    BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                ),
            )
        }

        val audio = BluetoothGattCharacteristic(
            BleBridgeGattEngine.AUDIO_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
                BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_WRITE,
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    BleBridgeGattEngine.CCCD_UUID,
                    BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
                ),
            )
        }

        val service = BluetoothGattService(
            BleBridgeGattEngine.SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY,
        ).apply {
            addCharacteristic(control)
            addCharacteristic(audio)
        }

        controlChar = control
        audioChar = audio

        try {
            val server = btManager?.openGattServer(context, gattCallback)
            gattServer = server
            server?.addService(service)
        } catch (_: SecurityException) {
            gattServer = null
        }
    }

    @SuppressLint("MissingPermission")
    fun stop() {
        stopBleAdvertising()
        engine.resetOnFullStop()
        mainHandler.removeCallbacksAndMessages(null)
        synchronized(timerHandles) {
            timerHandles.clear()
        }
        try {
            if (hasConnectPermission()) {
                gattServer?.close()
            }
        } catch (_: SecurityException) {
        } catch (_: RuntimeException) {
        }
        gattServer = null
        controlChar = null
        audioChar = null
        deviceMap.clear()
    }

    @SuppressLint("MissingPermission")
    fun reopenGattServer() {
        CrashGuard.runGuarded(TAG, "reopenGattServer") {
            BridgeLogStore.i(TAG, "Reopening GATT server")
            stopBleAdvertising()
            engine.resetOnGattReopen()
            mainHandler.removeCallbacksAndMessages(null)
            synchronized(timerHandles) {
                timerHandles.clear()
            }
            try {
                if (hasConnectPermission()) {
                    gattServer?.close()
                }
            } catch (t: SecurityException) {
                BridgeLogStore.w(TAG, "reopenGattServer close SecurityException", t)
            } catch (t: RuntimeException) {
                BridgeLogStore.w(TAG, "reopenGattServer close RuntimeException", t)
            }
            gattServer = null
            controlChar = null
            audioChar = null
            deviceMap.clear()
            start()
        }
    }

    fun refreshAdvertising() {
        engine.refreshAdvertising()
    }

    @SuppressLint("MissingPermission")
    private fun startOrRestartAdvertising(mfrData: ByteArray?) {
        if (!hasAdvertisePermission()) return
        val adapter: BluetoothAdapter = btManager?.adapter ?: return
        if (!adapter.isEnabled) return
        val advertiser: BluetoothLeAdvertiser = adapter.bluetoothLeAdvertiser ?: return

        try {
            advertiser.stopAdvertising(advertiseCallback)
        } catch (_: SecurityException) {
        } catch (_: RuntimeException) {
        }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .build()

        val dataBuilder = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(BleBridgeGattEngine.SERVICE_UUID))
            .setIncludeDeviceName(false)
        if (mfrData != null) {
            dataBuilder.addManufacturerData(BleBridgeGattEngine.MANUFACTURER_ID_BRIDGE, mfrData)
        }
        lastAdvertisingWithMfrData = (mfrData != null)

        try {
            advertiser.startAdvertising(settings, dataBuilder.build(), advertiseCallback)
        } catch (_: SecurityException) {
        } catch (_: RuntimeException) {
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopBleAdvertising() {
        advertisingActive = false
        if (!hasAdvertisePermission()) return
        val advertiser = btManager?.adapter?.bluetoothLeAdvertiser ?: return
        try {
            advertiser.stopAdvertising(advertiseCallback)
        } catch (_: SecurityException) {
        } catch (_: RuntimeException) {
        }
    }

    @SuppressLint("MissingPermission")
    private fun findConnectedDevice(address: String): BluetoothDevice? {
        if (!hasConnectPermission()) return null
        val devices = try {
            btManager?.getConnectedDevices(BluetoothProfile.GATT_SERVER) ?: emptyList()
        } catch (_: SecurityException) {
            emptyList()
        }
        val found = devices.firstOrNull { it.address == address }
        if (found != null) {
            deviceMap[address] = found
        }
        return found
    }

    @SuppressLint("MissingPermission")
    private fun getConnectedBridgePeerAddresses(): List<String> {
        if (!hasConnectPermission()) return emptyList()
        val devices = try {
            btManager?.getConnectedDevices(BluetoothProfile.GATT_SERVER) ?: emptyList()
        } catch (_: SecurityException) {
            emptyList()
        }
        val result = ArrayList<String>()
        for (dev in devices) {
            deviceMap[dev.address] = dev
            val bonded = try {
                dev.bondState == BluetoothDevice.BOND_BONDED
            } catch (_: SecurityException) {
                false
            }
            if (engine.isBridgePeer(dev.address, bonded)) {
                result.add(dev.address)
            }
        }
        return result
    }

    private fun hasConnectPermission(): Boolean {
        return context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) ==
            PackageManager.PERMISSION_GRANTED
    }

    private fun hasAdvertisePermission(): Boolean {
        return context.checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE) ==
            PackageManager.PERMISSION_GRANTED
    }

    companion object {
        private const val TAG = "BleGattBridgeServer"
        val SERVICE_UUID: UUID = BleBridgeGattEngine.SERVICE_UUID
        val CONTROL_CHAR_UUID: UUID = BleBridgeGattEngine.CONTROL_CHAR_UUID
        val AUDIO_CHAR_UUID: UUID = BleBridgeGattEngine.AUDIO_CHAR_UUID
        val CCCD_UUID: UUID = BleBridgeGattEngine.CCCD_UUID
    }
}
