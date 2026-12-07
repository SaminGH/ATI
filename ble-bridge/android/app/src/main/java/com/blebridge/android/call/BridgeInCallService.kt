package com.blebridge.android.call

import android.os.Handler
import android.os.Looper
import android.telecom.Call
import android.telecom.InCallService
import android.telecom.VideoProfile
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Bound Telecom InCallService enabling offline call answer, disconnect, and DTMF control
 * from the paired iOS companion without requiring root or cloud signaling.
 */
class BridgeInCallService : InCallService() {

    private val callLock = Any()
    private val trackedCalls = CopyOnWriteArrayList<Call>()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val callCallback = object : Call.Callback() {
        override fun onStateChanged(call: Call, state: Int) {
            CrashGuard.runGuarded(TAG, "callCallback.onStateChanged") {
                if (state == Call.STATE_DISCONNECTED) {
                    synchronized(callLock) {
                        trackedCalls.remove(call)
                        if (activeCall === call) {
                            activeCall = trackedCalls.lastOrNull()
                        }
                        if (trackedCalls.isEmpty()) {
                            latestIncomingNumber = null
                        }
                    }
                    CrashGuard.runGuarded(TAG, "callCallback.unregisterCallback") {
                        call.unregisterCallback(this)
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        CrashGuard.runGuarded(TAG, "onCreate") {
            instance = this
            BridgeLogStore.i(TAG, "BridgeInCallService bound")
        }
    }

    override fun onDestroy() {
        try {
            CrashGuard.runGuarded(TAG, "onDestroy") {
                for (call in trackedCalls) {
                    try {
                        call.unregisterCallback(callCallback)
                    } catch (t: Throwable) {
                        BridgeLogStore.w(TAG, "Failed to unregister call callback during destroy", t)
                    }
                }
                synchronized(callLock) {
                    trackedCalls.clear()
                    if (instance === this) {
                        activeCall = null
                        latestIncomingNumber = null
                        instance = null
                    }
                }
                mainHandler.removeCallbacksAndMessages(null)
                BridgeLogStore.i(TAG, "BridgeInCallService unbound")
            }
        } finally {
            super.onDestroy()
        }
    }

    override fun onCallAdded(call: Call) {
        super.onCallAdded(call)
        CrashGuard.runGuarded(TAG, "onCallAdded") {
            synchronized(callLock) {
                trackedCalls.addIfAbsent(call)
                activeCall = call
            }
            call.registerCallback(callCallback)
            val details = call.details
            val callState = details?.state ?: @Suppress("DEPRECATION") call.state
            val incomingNumber = extractIncomingNumber(
                callState = callState,
                callDirection = details?.callDirection,
                handleSchemeSpecificPart = details?.handle?.schemeSpecificPart,
            )
            if (incomingNumber != null) {
                latestIncomingNumber = incomingNumber
                val listener = incomingNumberListener
                if (listener != null) {
                    CrashGuard.runGuarded(TAG, "onCallAdded.forwardIncomingNumber") {
                        listener(incomingNumber)
                    }
                }
            }
        }
    }

    override fun onCallRemoved(call: Call) {
        try {
            CrashGuard.runGuarded(TAG, "onCallRemoved") {
                synchronized(callLock) {
                    trackedCalls.remove(call)
                    if (activeCall === call) {
                        activeCall = trackedCalls.lastOrNull()
                    }
                    if (trackedCalls.isEmpty()) {
                        latestIncomingNumber = null
                    }
                }
                try {
                    call.unregisterCallback(callCallback)
                } catch (t: Throwable) {
                    BridgeLogStore.w(TAG, "Failed to unregister call callback on removal", t)
                }
            }
        } finally {
            super.onCallRemoved(call)
        }
    }

    /** Answers the current ringing call as audio-only. */
    fun answerCall(): Boolean {
        return CrashGuard.runGuarded(TAG, "answerCall", fallback = false) {
            val target = findCallInState(Call.STATE_RINGING) ?: activeCall ?: return@runGuarded false
            target.answer(VideoProfile.STATE_AUDIO_ONLY)
            true
        }
    }

    /** Rejects a ringing call or disconnects an active/dialing/holding call. */
    fun disconnectCall(): Boolean {
        return CrashGuard.runGuarded(TAG, "disconnectCall", fallback = false) {
            val target = trackedCalls.lastOrNull() ?: activeCall ?: return@runGuarded false
            @Suppress("DEPRECATION")
            val state = target.state
            if (state == Call.STATE_RINGING) {
                target.reject(false, null)
            } else {
                target.disconnect()
            }
            true
        }
    }

    /** Plays a DTMF tone on the active call and stops it after 180 ms. */
    fun playDtmfTone(digit: Char): Boolean {
        return CrashGuard.runGuarded(TAG, "playDtmfTone", fallback = false) {
            val normalized = digit.uppercaseChar()
            if (!isValidDtmfDigit(normalized)) {
                return@runGuarded false
            }
            val target = findCallInState(Call.STATE_ACTIVE)
                ?: findCallInState(Call.STATE_DIALING)
                ?: activeCall
                ?: return@runGuarded false
            target.playDtmfTone(normalized)
            mainHandler.postDelayed({
                CrashGuard.runGuarded(TAG, "stopDtmfTone") {
                    target.stopDtmfTone()
                }
            }, DTMF_DURATION_MS)
            true
        }
    }

    private fun findCallInState(desiredState: Int): Call? {
        for (call in trackedCalls) {
            val matched = CrashGuard.runGuarded(TAG, "findCallInState.readState", fallback = false) {
                @Suppress("DEPRECATION")
                call.state == desiredState
            }
            if (matched) {
                return call
            }
        }
        return null
    }

    companion object {
        private const val TAG = "BridgeInCallService"
        private const val DTMF_DURATION_MS = 180L

        @Volatile
        var instance: BridgeInCallService? = null

        @Volatile
        var activeCall: Call? = null

        @Volatile
        var latestIncomingNumber: String? = null

        @Volatile
        private var incomingNumberListener: ((String) -> Unit)? = null

        fun setIncomingNumberListener(listener: ((String) -> Unit)?) {
            incomingNumberListener = listener
        }

        fun removeIncomingNumberListener(listener: (String) -> Unit) {
            if (incomingNumberListener === listener) {
                incomingNumberListener = null
            }
        }

        internal fun extractIncomingNumber(
            callState: Int?,
            callDirection: Int?,
            handleSchemeSpecificPart: String?,
        ): String? {
            val isIncoming = callState == Call.STATE_RINGING ||
                callDirection == Call.Details.DIRECTION_INCOMING
            if (!isIncoming) return null
            return handleSchemeSpecificPart?.trim()?.takeIf { it.isNotEmpty() }
        }

        fun isValidDtmfDigit(digit: Char): Boolean =
            digit in '0'..'9' || digit == '*' || digit == '#' || digit in 'A'..'D'
    }
}
