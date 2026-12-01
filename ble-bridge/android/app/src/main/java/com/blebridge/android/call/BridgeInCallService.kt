package com.blebridge.android.call

import android.os.Handler
import android.os.Looper
import android.telecom.Call
import android.telecom.InCallService
import android.telecom.VideoProfile
import android.util.Log
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Bound Telecom InCallService enabling offline call answer, disconnect, and DTMF control
 * from the paired iOS companion without requiring root or cloud signaling.
 */
class BridgeInCallService : InCallService() {

    private val trackedCalls = CopyOnWriteArrayList<Call>()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val callCallback = object : Call.Callback() {
        override fun onStateChanged(call: Call, state: Int) {
            if (state == Call.STATE_DISCONNECTED) {
                trackedCalls.remove(call)
                call.unregisterCallback(this)
                if (activeCall === call) {
                    activeCall = trackedCalls.lastOrNull()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        Log.i(TAG, "BridgeInCallService bound")
    }

    override fun onDestroy() {
        for (call in trackedCalls) {
            try {
                call.unregisterCallback(callCallback)
            } catch (_: Throwable) {
            }
        }
        trackedCalls.clear()
        if (activeCall != null) {
            activeCall = null
        }
        if (instance === this) {
            instance = null
        }
        mainHandler.removeCallbacksAndMessages(null)
        Log.i(TAG, "BridgeInCallService unbound")
        super.onDestroy()
    }

    override fun onCallAdded(call: Call) {
        super.onCallAdded(call)
        trackedCalls.addIfAbsent(call)
        activeCall = call
        call.registerCallback(callCallback)
    }

    override fun onCallRemoved(call: Call) {
        trackedCalls.remove(call)
        try {
            call.unregisterCallback(callCallback)
        } catch (_: Throwable) {
        }
        if (activeCall === call) {
            activeCall = trackedCalls.lastOrNull()
        }
        super.onCallRemoved(call)
    }

    /** Answers the current ringing call as audio-only. */
    fun answerCall(): Boolean {
        val target = findCallInState(Call.STATE_RINGING) ?: activeCall ?: return false
        return try {
            target.answer(VideoProfile.STATE_AUDIO_ONLY)
            true
        } catch (t: Throwable) {
            Log.w(TAG, "answerCall failed: ${t.message}")
            false
        }
    }

    /** Rejects a ringing call or disconnects an active/dialing/holding call. */
    fun disconnectCall(): Boolean {
        val target = trackedCalls.lastOrNull() ?: activeCall ?: return false
        return try {
            @Suppress("DEPRECATION")
            val state = target.state
            if (state == Call.STATE_RINGING) {
                target.reject(false, null)
            } else {
                target.disconnect()
            }
            true
        } catch (t: Throwable) {
            Log.w(TAG, "disconnectCall failed: ${t.message}")
            false
        }
    }

    /** Plays a DTMF tone on the active call and stops it after 180 ms. */
    fun playDtmfTone(digit: Char): Boolean {
        val normalized = digit.uppercaseChar()
        if (!isValidDtmfDigit(normalized)) {
            return false
        }
        val target = findCallInState(Call.STATE_ACTIVE)
            ?: findCallInState(Call.STATE_DIALING)
            ?: activeCall
            ?: return false
        return try {
            target.playDtmfTone(normalized)
            mainHandler.postDelayed({
                try {
                    target.stopDtmfTone()
                } catch (_: Throwable) {
                }
            }, DTMF_DURATION_MS)
            true
        } catch (t: Throwable) {
            Log.w(TAG, "playDtmfTone failed: ${t.message}")
            false
        }
    }

    private fun findCallInState(desiredState: Int): Call? {
        for (call in trackedCalls) {
            @Suppress("DEPRECATION")
            if (call.state == desiredState) {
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

        fun isValidDtmfDigit(digit: Char): Boolean =
            digit in '0'..'9' || digit == '*' || digit == '#' || digit in 'A'..'D'
    }
}
