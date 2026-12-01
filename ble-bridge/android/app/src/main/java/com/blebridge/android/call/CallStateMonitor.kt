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
import android.util.Log
import com.blebridge.android.BridgeService
import com.blebridge.android.CallBridgeDelegate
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
    private var ringingNumber: String? = null
    private var ringingName: String? = null
    private var answeredCommandSent: Boolean = false
    private var registeredTelephony: TelephonyManager? = null
    private var telephonyCallback: Any? = null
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
            Handler(Looper.getMainLooper()).postDelayed(task, delayMs)
        },
        cancelTimeout = { task ->
            Handler(Looper.getMainLooper()).removeCallbacks(task)
        },
    ) {
        registerTelephonyListener(service)
    }

    @SuppressLint("MissingPermission")
    fun registerTelephonyListener(context: Context) {
        if (context.checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            Log.w(TAG, "READ_PHONE_STATE missing; telephony state listener deferred")
            return
        }
        val telephony = context.getSystemService(TelephonyManager::class.java) ?: return
        registeredTelephony = telephony
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val cb = object : TelephonyCallback(), TelephonyCallback.CallStateListener {
                override fun onCallStateChanged(state: Int) {
                    val number = if (state == TelephonyManager.CALL_STATE_RINGING) {
                        @Suppress("DEPRECATION")
                        ""
                    } else {
                        null
                    }
                    onSystemCallStateChanged(state, number)
                }
            }
            val executor = Executor { command -> Handler(Looper.getMainLooper()).post(command) }
            try {
                telephony.registerTelephonyCallback(executor, cb)
                telephonyCallback = cb
            } catch (t: Throwable) {
                Log.w(TAG, "registerTelephonyCallback failed: ${t.message}")
            }
        }
        // Keep PhoneStateListener only when TelephonyCallback unavailable
        if (telephonyCallback == null) {
            @Suppress("DEPRECATION")
            val listener = object : PhoneStateListener() {
                @Deprecated("Deprecated in Java")
                override fun onCallStateChanged(state: Int, phoneNumber: String?) {
                    onSystemCallStateChanged(state, phoneNumber)
                }
            }
            @Suppress("DEPRECATION")
            telephony.listen(listener, PhoneStateListener.LISTEN_CALL_STATE)
            legacyPhoneStateListener = listener
        }
    }

    fun unregisterTelephonyListener() {
        val telephony = registeredTelephony ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val cb = telephonyCallback as? TelephonyCallback
            if (cb != null) {
                try {
                    telephony.unregisterTelephonyCallback(cb)
                } catch (_: Throwable) {
                }
            }
        }
        @Suppress("DEPRECATION")
        val legacy = legacyPhoneStateListener
        if (legacy != null) {
            @Suppress("DEPRECATION")
            try {
                telephony.listen(legacy, PhoneStateListener.LISTEN_NONE)
            } catch (_: Throwable) {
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
        if (platform.isEmergencyNumber(trimmedTo)) {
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
            pendingDialTimeout = timeoutRunnable
            scheduleTimeout(timeoutRunnable, DIAL_TIMEOUT_MS)
        }

        when (val res = platform.placeCall(trimmedTo, simSlot)) {
            is CallDialAttemptResult.Placed -> {
                logInfo("Placed outgoing call len=${trimmedTo.length} on sim=$simSlot")
            }
            is CallDialAttemptResult.Failed -> {
                synchronized(stateLock) {
                    pendingDialTimeout?.let { cancelTimeout(it) }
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
            sendControl(JSONObject().put("t", "answer_unknown").put("id", id))
            return
        }
        if (platform.acceptRingingCall()) {
            sendControl(JSONObject().put("t", "answered").put("id", id))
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
        platform.endActiveCall()
    }

    override fun onDtmf(digit: Char) {
        val normalized = digit.uppercaseChar()
        if (!BridgeInCallService.isValidDtmfDigit(normalized)) {
            return
        }
        if (currentState == TelephonyManager.CALL_STATE_IDLE) {
            return
        }
        platform.sendDtmf(normalized)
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
                        if (ringingNumber.isNullOrEmpty() && !incomingNumber.isNullOrBlank()) {
                            ringingNumber = incomingNumber
                            ringingName = platform.lookupContactName(incomingNumber)
                        }
                        return
                    }
                    val callId = pendingDialId ?: idGenerator()
                    pendingDialTimeout?.let { cancelTimeout(it) }
                    pendingDialTimeout = null
                    pendingDialId = null
                    currentCallId = callId
                    currentState = TelephonyManager.CALL_STATE_RINGING
                    answeredCommandSent = false
                    val cleanNum = incomingNumber?.trim().orEmpty()
                    ringingNumber = cleanNum
                    ringingName = if (cleanNum.isNotEmpty()) platform.lookupContactName(cleanNum) else null
                    emitRing = JSONObject()
                        .put("t", "ring")
                        .put("id", callId).apply {
                            if (cleanNum.isNotEmpty()) put("num", cleanNum)
                            if (!ringingName.isNullOrEmpty()) put("name", ringingName)
                        }
                    notifyActive = true
                }

                TelephonyManager.CALL_STATE_OFFHOOK -> {
                    pendingDialTimeout?.let { cancelTimeout(it) }
                    pendingDialTimeout = null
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
                    pendingDialTimeout?.let { cancelTimeout(it) }
                    pendingDialTimeout = null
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

        notifyActive?.let { onCallActiveChanged(it, routeKindSnapshot) }
        emitRing?.let { sendControl(it) }
        emitConnected?.let { sendControl(it) }
        emitEnd?.let { sendControl(it) }
    }

    override fun onServiceDestroy() {
        unregisterTelephonyListener()
        synchronized(stateLock) {
            pendingDialTimeout?.let { cancelTimeout(it) }
            pendingDialTimeout = null
            pendingDialId = null
        }
    }

    private fun sendCallFailed(id: String, reason: String) {
        sendControl(
            JSONObject()
                .put("t", "call_failed")
                .put("id", id)
                .put("err", reason),
        )
    }

    companion object {
        private const val TAG = "CallStateMonitor"
        private const val DIAL_TIMEOUT_MS = 10_000L

        private fun logInfo(msg: String) {
            try {
                Log.i(TAG, msg)
            } catch (_: Throwable) {
            }
        }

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
            } catch (_: Throwable) {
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
            } catch (_: Throwable) {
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
        } catch (_: Throwable) {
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
        } catch (_: Throwable) {
            false
        }
    }

    override fun sendDtmf(digit: Char): Boolean {
        return BridgeInCallService.instance?.playDtmfTone(digit) == true
    }

    override fun lookupContactName(number: String): String? {
        return service.lookupContactName(number)
    }
}
