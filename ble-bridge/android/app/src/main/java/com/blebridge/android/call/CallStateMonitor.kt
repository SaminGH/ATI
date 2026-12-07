package com.blebridge.android.call

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import android.telephony.PhoneStateListener
import android.telephony.SubscriptionManager
import android.telephony.TelephonyCallback
import android.telephony.TelephonyManager
import com.blebridge.android.BridgeService
import com.blebridge.android.CallBridgeDelegate
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.Executor

/**
 * Pure platform abstraction for unit-testing [CallStateMonitor] without Android instrumentation.
 */
interface CallPlatformAdapter {
    fun isEmergencyNumber(number: String): Boolean
    fun placeCall(number: String, simSlot: Int): CallDialAttemptResult
    fun acceptRingingCall(): Boolean
    fun endActiveCall(): Boolean
    fun sendDtmf(digit: Char): Boolean
    fun lookupContactName(number: String): String?
}

sealed class CallDialAttemptResult {
    data object Placed : CallDialAttemptResult()
    data class Failed(val reason: String) : CallDialAttemptResult()
}

/**
 * Implements the BLE Call Signaling state machine (`dial`, `answer`, `hangup`, `dtmf`, `ring`,
 * `connected`, `end`, `call_failed`, `answered`, `answer_unknown`, `call_state`) wired into
 * [BridgeService.setCallBridgeDelegate].
 */
class CallStateMonitor(
    private val platform: CallPlatformAdapter,
    private val sendControl: (JSONObject) -> Boolean,
    private val onCallActiveChanged: (Boolean, Int) -> Unit,
    private val idGenerator: () -> String = { UUID.randomUUID().toString() },
    private val scheduleTimeout: (Runnable, Long) -> Unit = { _, _ -> },
    private val cancelTimeout: (Runnable) -> Unit = { _ -> },
) : CallBridgeDelegate {

    private val stateLock = Any()

    @Volatile
    var currentState: Int = TelephonyManager.CALL_STATE_IDLE
        private set

    @Volatile
    var currentCallId: String? = null
        private set

    @Volatile
    var currentRouteKind: Int = 0
        private set

    private var pendingDialId: String? = null
    private var pendingDialTimeout: Runnable? = null
    private var pendingIncomingNumber: String? = null
    private var ringingNumber: String? = null
    private var ringingName: String? = null
    private var answeredCommandSent: Boolean = false
    private var registeredTelephony: TelephonyManager? = null
    private var telephonyCallback: Any? = null
    private var bridgeIncomingListener: ((String) -> Unit)? = null
    @Suppress("DEPRECATION")
    private var legacyPhoneStateListener: PhoneStateListener? = null

    /**
     * Secondary constructor wiring directly to Android [TelecomManager], [TelephonyManager],
     * [SubscriptionManager], and [BridgeInCallService].
     */
    constructor(
        service: BridgeService,
        onCallActiveChanged: (Boolean, Int) -> Unit = { _, _ -> },
    ) : this(
        platform = AndroidCallPlatformAdapter(service),
        sendControl = { msg -> service.sendControl(msg) },
        onCallActiveChanged = { active, rk ->
            service.setCallActive(active)
            onCallActiveChanged(active, rk)
        },
        scheduleTimeout = { task, delayMs ->
            CrashGuard.runGuarded(TAG, "scheduleTimeout") {
                mainHandler.postDelayed(task, delayMs)
            }
        },
        cancelTimeout = { task ->
            CrashGuard.runGuarded(TAG, "cancelTimeout") {
                mainHandler.removeCallbacks(task)
            }
        },
    ) {
        CrashGuard.runGuarded(TAG, "init.registerInCallListener") {
            val listener: (String) -> Unit = { num -> onIncomingNumberObserved(num) }
            bridgeIncomingListener = listener
            BridgeInCallService.setIncomingNumberListener(listener)
            BridgeInCallService.latestIncomingNumber?.let { onIncomingNumberObserved(it) }
        }
        CrashGuard.runGuarded(TAG, "init.registerTelephonyListener") {
            registerTelephonyListener(service)
        }
    }

    @SuppressLint("MissingPermission")
    fun registerTelephonyListener(context: Context) {
        CrashGuard.runGuarded(TAG, "registerTelephonyListener") {
            if (context.checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
                BridgeLogStore.w(TAG, "READ_PHONE_STATE missing; telephony state listener deferred")
                return@runGuarded
            }
            val telephony = context.getSystemService(TelephonyManager::class.java) ?: return@runGuarded
            registeredTelephony = telephony
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val cb = object : TelephonyCallback(), TelephonyCallback.CallStateListener {
                    override fun onCallStateChanged(state: Int) {
                        CrashGuard.runGuarded(TAG, "telephonyCallback.onCallStateChanged") {
                            val number = if (state == TelephonyManager.CALL_STATE_RINGING) {
                                BridgeInCallService.latestIncomingNumber.orEmpty()
                            } else {
                                null
                            }
                            onSystemCallStateChanged(state, number)
                        }
                    }
                }
                val executor = Executor { command ->
                    CrashGuard.runGuarded(TAG, "telephonyExecutor.execute") {
                        mainHandler.post(command)
                    }
                }
                try {
                    telephony.registerTelephonyCallback(executor, cb)
                    telephonyCallback = cb
                } catch (t: Throwable) {
                    BridgeLogStore.w(TAG, "registerTelephonyCallback failed", t)
                }
            }
            // Keep PhoneStateListener only when TelephonyCallback unavailable
            if (telephonyCallback == null) {
                @Suppress("DEPRECATION")
                val listener = object : PhoneStateListener() {
                    @Deprecated("Deprecated in Java")
                    override fun onCallStateChanged(state: Int, phoneNumber: String?) {
                        CrashGuard.runGuarded(TAG, "phoneStateListener.onCallStateChanged") {
                            onSystemCallStateChanged(state, phoneNumber)
                        }
                    }
                }
                try {
                    @Suppress("DEPRECATION")
                    telephony.listen(listener, PhoneStateListener.LISTEN_CALL_STATE)
                    legacyPhoneStateListener = listener
                } catch (t: Throwable) {
                    BridgeLogStore.w(TAG, "legacyPhoneStateListener.listen failed", t)
                }
            }
        }
    }

    fun unregisterTelephonyListener() {
        val telephony = registeredTelephony ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val cb = telephonyCallback as? TelephonyCallback
            if (cb != null) {
                CrashGuard.runGuarded(TAG, "unregisterTelephonyCallback") {
                    telephony.unregisterTelephonyCallback(cb)
                }
            }
        }
        @Suppress("DEPRECATION")
        val legacy = legacyPhoneStateListener
        if (legacy != null) {
            @Suppress("DEPRECATION")
            CrashGuard.runGuarded(TAG, "unregisterPhoneStateListener") {
                telephony.listen(legacy, PhoneStateListener.LISTEN_NONE)
            }
        }
        telephonyCallback = null
        legacyPhoneStateListener = null
        registeredTelephony = null
    }

    override fun onDial(id: String, to: String, simSlot: Int, routeKind: Int) {
        val cleanId = id.trim()
        val trimmedTo = to.trim()
        if (trimmedTo.isEmpty()) {
            sendCallFailed(cleanId, "empty number")
            return
        }
        val isEmergency = CrashGuard.runGuarded(
            TAG,
            "isEmergencyNumber",
            fallback = trimmedTo.filter { it.isDigit() } in FALLBACK_EMERGENCY_NUMBERS,
        ) {
            platform.isEmergencyNumber(trimmedTo)
        }
        if (isEmergency) {
            sendCallFailed(cleanId, "emergency numbers must be dialed on the phone itself")
            return
        }
        synchronized(stateLock) {
            if (currentState != TelephonyManager.CALL_STATE_IDLE || pendingDialId != null) {
                sendCallFailed(cleanId, "another call is active")
                return
            }
            currentRouteKind = routeKind
            val assignedId = cleanId.ifEmpty { idGenerator() }
            pendingDialId = assignedId
            val timeoutRunnable = Runnable {
                CrashGuard.runGuarded(TAG, "dialTimeoutRunnable") {
                    val timedOutId = synchronized(stateLock) {
                        if (pendingDialId == assignedId && currentState == TelephonyManager.CALL_STATE_IDLE) {
                            pendingDialId = null
                            pendingDialTimeout = null
                            assignedId
                        } else {
                            null
                        }
                    }
                    if (timedOutId != null) {
                        sendCallFailed(timedOutId, "dial timeout")
                    }
                }
            }
            pendingDialTimeout = timeoutRunnable
            CrashGuard.runGuarded(TAG, "scheduleTimeout") {
                scheduleTimeout(timeoutRunnable, DIAL_TIMEOUT_MS)
            }
        }

        val res = try {
            platform.placeCall(trimmedTo, simSlot)
        } catch (t: Throwable) {
            CrashGuard.recordGuardedFailure(TAG, "placeCall", t)
            CallDialAttemptResult.Failed(
                t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName,
            )
        }
        when (res) {
            is CallDialAttemptResult.Placed -> {
                BridgeLogStore.i(TAG, "Placed outgoing call len=${trimmedTo.length} on sim=$simSlot")
            }
            is CallDialAttemptResult.Failed -> {
                synchronized(stateLock) {
                    pendingDialTimeout?.let {
                        CrashGuard.runGuarded(TAG, "cancelTimeoutOnDialFail") { cancelTimeout(it) }
                    }
                    pendingDialTimeout = null
                    pendingDialId = null
                }
                sendCallFailed(cleanId, res.reason)
            }
        }
    }

    override fun onAnswer(id: String, routeKind: Int) {
        val activeId: String?
        val alreadyAnswered: Boolean
        val stateSnapshot: Int
        synchronized(stateLock) {
            currentRouteKind = routeKind
            stateSnapshot = currentState
            activeId = currentCallId
            alreadyAnswered = answeredCommandSent
            if (stateSnapshot == TelephonyManager.CALL_STATE_RINGING && activeId != null && activeId == id) {
                if (alreadyAnswered) {
                    return
                }
                answeredCommandSent = true
            }
        }
        if (stateSnapshot != TelephonyManager.CALL_STATE_RINGING || activeId == null || activeId != id) {
            CrashGuard.runGuarded(TAG, "sendControl(answer_unknown)") {
                sendControl(JSONObject().put("t", "answer_unknown").put("id", id))
            }
            return
        }
        val accepted = CrashGuard.runGuarded(TAG, "acceptRingingCall", fallback = false) {
            platform.acceptRingingCall()
        }
        if (accepted) {
            CrashGuard.runGuarded(TAG, "sendControl(answered)") {
                sendControl(JSONObject().put("t", "answered").put("id", id))
            }
        } else {
            synchronized(stateLock) {
                answeredCommandSent = false
            }
            sendCallFailed(id, "unable to answer call")
        }
    }

    override fun onHangup(id: String) {
        val shouldEnd: Boolean = synchronized(stateLock) {
            val activeId = currentCallId ?: pendingDialId
            val isActive = currentState != TelephonyManager.CALL_STATE_IDLE || pendingDialId != null
            if (!isActive) {
                false
            } else {
                id.isEmpty() || activeId == null || id == activeId
            }
        }
        if (!shouldEnd) {
            return
        }
        CrashGuard.runGuarded(TAG, "endActiveCall") {
            platform.endActiveCall()
        }
    }

    override fun onDtmf(digit: Char) {
        val normalized = digit.uppercaseChar()
        if (!BridgeInCallService.isValidDtmfDigit(normalized)) {
            return
        }
        if (currentState == TelephonyManager.CALL_STATE_IDLE) {
            return
        }
        CrashGuard.runGuarded(TAG, "sendDtmf") {
            platform.sendDtmf(normalized)
        }
    }

    override fun getRingingEvent(): JSONObject? {
        synchronized(stateLock) {
            if (currentState != TelephonyManager.CALL_STATE_RINGING) {
                return null
            }
            val id = currentCallId ?: return null
            val obj = JSONObject()
                .put("t", "call_state")
                .put("id", id)
                .put("s", "ringing")
            if (!ringingNumber.isNullOrEmpty()) {
                obj.put("num", ringingNumber)
            }
            if (!ringingName.isNullOrEmpty()) {
                obj.put("name", ringingName)
            }
            return obj
        }
    }

    /**
     * Receives the incoming caller number forwarded from [BridgeInCallService.onCallAdded]
     * on API 31+ where [TelephonyCallback.CallStateListener] omits phone numbers.
     */
    fun onIncomingNumberObserved(number: String?) {
        val cleanNum = number?.trim().orEmpty()
        if (cleanNum.isEmpty()) return
        var emitRingUpdate: JSONObject? = null
        synchronized(stateLock) {
            pendingIncomingNumber = cleanNum
            if (currentState == TelephonyManager.CALL_STATE_RINGING && currentCallId != null) {
                if (ringingNumber.isNullOrEmpty()) {
                    ringingNumber = cleanNum
                    ringingName = CrashGuard.runGuarded(TAG, "lookupContactName", fallback = null) {
                        platform.lookupContactName(cleanNum)
                    }
                    emitRingUpdate = JSONObject()
                        .put("t", "ring")
                        .put("id", currentCallId)
                        .put("num", cleanNum).apply {
                            if (!ringingName.isNullOrEmpty()) put("name", ringingName)
                        }
                }
            }
        }
        emitRingUpdate?.let { msg ->
            CrashGuard.runGuarded(TAG, "sendControl(ring.update)") { sendControl(msg) }
        }
    }

    /**
     * Handles Android Telephony / InCallService state transitions:
     * `0 = IDLE`, `1 = RINGING`, `2 = OFFHOOK`.
     */
    fun onSystemCallStateChanged(newState: Int, incomingNumber: String?) {
        var emitRing: JSONObject? = null
        var emitConnected: JSONObject? = null
        var emitEnd: JSONObject? = null
        var notifyActive: Boolean? = null
        val routeKindSnapshot: Int

        synchronized(stateLock) {
            val prevState = currentState
            routeKindSnapshot = currentRouteKind

            when (newState) {
                TelephonyManager.CALL_STATE_RINGING -> {
                    if (prevState == TelephonyManager.CALL_STATE_RINGING && currentCallId != null) {
                        // Update caller metadata if second callback brings non-empty number
                        val cleanUpdate = incomingNumber?.trim().orEmpty()
                        if (ringingNumber.isNullOrEmpty() && cleanUpdate.isNotEmpty()) {
                            ringingNumber = cleanUpdate
                            ringingName = CrashGuard.runGuarded(TAG, "lookupContactName", fallback = null) {
                                platform.lookupContactName(cleanUpdate)
                            }
                            emitRing = JSONObject()
                                .put("t", "ring")
                                .put("id", currentCallId)
                                .put("num", cleanUpdate).apply {
                                    if (!ringingName.isNullOrEmpty()) put("name", ringingName)
                                }
                        } else {
                            return
                        }
                    } else {
                        val callId = pendingDialId ?: idGenerator()
                        pendingDialTimeout?.let {
                            CrashGuard.runGuarded(TAG, "cancelTimeoutOnRinging") { cancelTimeout(it) }
                        }
                        pendingDialTimeout = null
                        pendingDialId = null
                        currentCallId = callId
                        currentState = TelephonyManager.CALL_STATE_RINGING
                        answeredCommandSent = false
                        val cleanNum = incomingNumber?.trim()?.takeIf { it.isNotEmpty() }
                            ?: pendingIncomingNumber.orEmpty()
                        pendingIncomingNumber = null
                        ringingNumber = cleanNum
                        ringingName = if (cleanNum.isNotEmpty()) {
                            CrashGuard.runGuarded(TAG, "lookupContactName", fallback = null) {
                                platform.lookupContactName(cleanNum)
                            }
                        } else {
                            null
                        }
                        emitRing = JSONObject()
                            .put("t", "ring")
                            .put("id", callId).apply {
                                if (cleanNum.isNotEmpty()) put("num", cleanNum)
                                if (!ringingName.isNullOrEmpty()) put("name", ringingName)
                            }
                        notifyActive = true
                    }
                }

                TelephonyManager.CALL_STATE_OFFHOOK -> {
                    pendingDialTimeout?.let {
                        CrashGuard.runGuarded(TAG, "cancelTimeoutOnOffhook") { cancelTimeout(it) }
                    }
                    pendingDialTimeout = null
                    pendingIncomingNumber = null
                    val callId = currentCallId ?: pendingDialId ?: idGenerator()
                    pendingDialId = null
                    val wasConnected = (prevState == TelephonyManager.CALL_STATE_OFFHOOK && currentCallId == callId)
                    currentCallId = callId
                    currentState = TelephonyManager.CALL_STATE_OFFHOOK
                    if (!wasConnected) {
                        emitConnected = JSONObject()
                            .put("t", "connected")
                            .put("id", callId)
                    }
                    if (prevState == TelephonyManager.CALL_STATE_IDLE) {
                        notifyActive = true
                    }
                }

                TelephonyManager.CALL_STATE_IDLE -> {
                    pendingDialTimeout?.let {
                        CrashGuard.runGuarded(TAG, "cancelTimeoutOnIdle") { cancelTimeout(it) }
                    }
                    pendingDialTimeout = null
                    pendingIncomingNumber = null
                    val endedId = currentCallId ?: pendingDialId
                    pendingDialId = null
                    currentCallId = null
                    currentState = TelephonyManager.CALL_STATE_IDLE
                    ringingNumber = null
                    ringingName = null
                    answeredCommandSent = false
                    if (prevState != TelephonyManager.CALL_STATE_IDLE && endedId != null) {
                        emitEnd = JSONObject()
                            .put("t", "end")
                            .put("id", endedId)
                        notifyActive = false
                    }
                }
            }
        }

        notifyActive?.let { active ->
            CrashGuard.runGuarded(TAG, "onCallActiveChanged($active)") {
                onCallActiveChanged(active, routeKindSnapshot)
            }
        }
        emitRing?.let { msg ->
            CrashGuard.runGuarded(TAG, "sendControl(ring)") { sendControl(msg) }
        }
        emitConnected?.let { msg ->
            CrashGuard.runGuarded(TAG, "sendControl(connected)") { sendControl(msg) }
        }
        emitEnd?.let { msg ->
            CrashGuard.runGuarded(TAG, "sendControl(end)") { sendControl(msg) }
        }
    }

    override fun onServiceDestroy() {
        CrashGuard.runGuarded(TAG, "onServiceDestroy.removeInCallListener") {
            bridgeIncomingListener?.let { BridgeInCallService.removeIncomingNumberListener(it) }
            bridgeIncomingListener = null
        }
        CrashGuard.runGuarded(TAG, "onServiceDestroy.unregister") {
            unregisterTelephonyListener()
        }
        synchronized(stateLock) {
            pendingDialTimeout?.let {
                CrashGuard.runGuarded(TAG, "onServiceDestroy.cancelTimeout") { cancelTimeout(it) }
            }
            pendingDialTimeout = null
            pendingDialId = null
            pendingIncomingNumber = null
        }
    }

    private fun sendCallFailed(id: String, reason: String) {
        CrashGuard.runGuarded(TAG, "sendCallFailed") {
            sendControl(
                JSONObject()
                    .put("t", "call_failed")
                    .put("id", id)
                    .put("err", reason),
            )
        }
    }

    companion object {
        private const val TAG = "CallStateMonitor"
        private const val DIAL_TIMEOUT_MS = 10_000L

        private val mainHandler by lazy { Handler(Looper.getMainLooper()) }

        internal val FALLBACK_EMERGENCY_NUMBERS = setOf(
            "112", "911", "999", "000", "110", "115", "119", "125",
        )
    }
}

private class AndroidCallPlatformAdapter(
    private val service: BridgeService,
) : CallPlatformAdapter {

    private val telecomManager: TelecomManager? =
        service.getSystemService(TelecomManager::class.java)
    private val telephonyManager: TelephonyManager? =
        service.getSystemService(TelephonyManager::class.java)
    private val subscriptionManager: SubscriptionManager? =
        service.getSystemService(SubscriptionManager::class.java)

    override fun isEmergencyNumber(number: String): Boolean {
        val tm = telephonyManager
        if (tm != null) {
            try {
                if (tm.isEmergencyNumber(number)) {
                    return true
                }
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "TelephonyManager.isEmergencyNumber failed", t)
            }
        }
        val digits = number.filter { it.isDigit() }
        return digits in CallStateMonitor.FALLBACK_EMERGENCY_NUMBERS
    }

    @SuppressLint("MissingPermission")
    override fun placeCall(number: String, simSlot: Int): CallDialAttemptResult {
        val tm = telecomManager ?: return CallDialAttemptResult.Failed("telecom unavailable")
        if (service.checkSelfPermission(Manifest.permission.CALL_PHONE) != PackageManager.PERMISSION_GRANTED) {
            return CallDialAttemptResult.Failed("no CALL_PHONE permission")
        }
        return try {
            val accounts: List<PhoneAccountHandle> = tm.getCallCapablePhoneAccounts() ?: emptyList()
            val selectedHandle = selectPhoneAccountHandle(accounts, simSlot)
                ?: return CallDialAttemptResult.Failed("no SIM available for calls")
            val extras = Bundle().apply {
                putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, selectedHandle)
            }
            val cleanNumber = number.removePrefix("tel:")
            tm.placeCall(Uri.parse("tel:" + Uri.encode(cleanNumber, "#*+")), extras)
            CallDialAttemptResult.Placed
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "TelecomManager.placeCall failed (simSlot=$simSlot)", t)
            CallDialAttemptResult.Failed(t.message ?: t.javaClass.simpleName)
        }
    }

    @SuppressLint("MissingPermission")
    private fun selectPhoneAccountHandle(
        accounts: List<PhoneAccountHandle>,
        desiredSlot: Int,
    ): PhoneAccountHandle? {
        if (accounts.isEmpty()) return null
        if (desiredSlot >= 0) {
            for (handle in accounts) {
                val slotIdx = resolveSimSlotIndex(handle)
                if (slotIdx == desiredSlot) {
                    return handle
                }
            }
        }
        return accounts.firstOrNull()
    }

    @SuppressLint("MissingPermission")
    private fun resolveSimSlotIndex(handle: PhoneAccountHandle): Int {
        val subMgr = subscriptionManager
        val telMgr = telephonyManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && telMgr != null && subMgr != null) {
            try {
                val subId = telMgr.getSubscriptionId(handle)
                if (subId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                    val info = subMgr.getActiveSubscriptionInfo(subId)
                    if (info != null) {
                        return info.simSlotIndex
                    }
                }
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "resolveSimSlotIndex failed", t)
            }
        }
        return -1
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    override fun acceptRingingCall(): Boolean {
        if (BridgeInCallService.instance?.answerCall() == true) {
            return true
        }
        val tm = telecomManager ?: return false
        return try {
            if (service.checkSelfPermission(Manifest.permission.ANSWER_PHONE_CALLS) == PackageManager.PERMISSION_GRANTED) {
                tm.acceptRingingCall()
                true
            } else {
                false
            }
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "TelecomManager.acceptRingingCall failed", t)
            false
        }
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    override fun endActiveCall(): Boolean {
        if (BridgeInCallService.instance?.disconnectCall() == true) {
            return true
        }
        val tm = telecomManager ?: return false
        return try {
            if (service.checkSelfPermission(Manifest.permission.ANSWER_PHONE_CALLS) == PackageManager.PERMISSION_GRANTED) {
                tm.endCall()
            } else {
                false
            }
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "TelecomManager.endCall failed", t)
            false
        }
    }

    override fun sendDtmf(digit: Char): Boolean {
        return CrashGuard.runGuarded(TAG, "sendDtmf", fallback = false) {
            BridgeInCallService.instance?.playDtmfTone(digit) == true
        }
    }

    override fun lookupContactName(number: String): String? {
        return CrashGuard.runGuarded(TAG, "lookupContactName", fallback = null) {
            service.lookupContactName(number)
        }
    }

    companion object {
        private const val TAG = "AndroidCallPlatform"
    }
}
