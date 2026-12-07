package com.blebridge.android.call

import android.telecom.Call
import android.telephony.TelephonyManager
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CallStateMonitorTest {

    private class FakeCallPlatform : CallPlatformAdapter {
        var emergencyNumbers = mutableSetOf("911", "112")
        val placedCalls = mutableListOf<Pair<String, Int>>()
        var nextPlaceCallResult: CallDialAttemptResult = CallDialAttemptResult.Placed
        var acceptCount = 0
        var acceptResult = true
        var endCount = 0
        var endResult = true
        val dtmfDigits = mutableListOf<Char>()
        val contacts = mutableMapOf<String, String>()

        override fun isEmergencyNumber(number: String): Boolean = number in emergencyNumbers

        override fun placeCall(number: String, simSlot: Int): CallDialAttemptResult {
            placedCalls.add(number to simSlot)
            return nextPlaceCallResult
        }

        override fun acceptRingingCall(): Boolean {
            acceptCount++
            return acceptResult
        }

        override fun endActiveCall(): Boolean {
            endCount++
            return endResult
        }

        override fun sendDtmf(digit: Char): Boolean {
            dtmfDigits.add(digit)
            return true
        }

        override fun lookupContactName(number: String): String? = contacts[number]
    }

    @Test
    fun outgoingDialLifecycleEmitsConnectedAndEndAndBlocksEmergency() {
        val platform = FakeCallPlatform()
        val sent = mutableListOf<JSONObject>()
        val activeEvents = mutableListOf<Pair<Boolean, Int>>()
        val scheduled = mutableListOf<Runnable>()

        val monitor = CallStateMonitor(
            platform = platform,
            sendControl = { msg -> sent.add(msg); true },
            onCallActiveChanged = { active, rk -> activeEvents.add(active to rk) },
            idGenerator = { "gen-uuid-1" },
            scheduleTimeout = { r, _ -> scheduled.add(r) },
            cancelTimeout = { r -> scheduled.remove(r) },
        )

        // Emergency number blocked
        monitor.onDial(id = "call-911", to = "911", simSlot = 0, routeKind = 0)
        assertTrue(platform.placedCalls.isEmpty())
        assertEquals("call_failed", sent.last().getString("t"))
        assertEquals("call-911", sent.last().getString("id"))

        // Normal dial -> placeCall called
        sent.clear()
        monitor.onDial(id = "call-1", to = "+15551234567", simSlot = 1, routeKind = 2)
        assertEquals(listOf("+15551234567" to 1), platform.placedCalls)
        assertEquals(2, monitor.currentRouteKind)

        // Dialing another call while pending must fail cleanly
        monitor.onDial(id = "call-2", to = "+15559876543", simSlot = 0, routeKind = 0)
        assertEquals("call_failed", sent.last().getString("t"))
        assertEquals("another call is active", sent.last().getString("err"))
        sent.clear()

        // Telephony goes OFFHOOK -> connected + audio active
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_OFFHOOK, null)
        assertEquals(listOf(true to 2), activeEvents)
        assertEquals("connected", sent.single().getString("t"))
        assertEquals("call-1", sent.single().getString("id"))

        // DTMF valid vs invalid
        monitor.onDtmf('5')
        monitor.onDtmf('*')
        monitor.onDtmf('X')
        assertEquals(listOf('5', '*'), platform.dtmfDigits)

        // Hangup -> endCall invoked; telephony IDLE -> end emitted + audio off
        monitor.onHangup("wrong-id")
        assertEquals(0, platform.endCount)
        monitor.onHangup("call-1")
        assertEquals(1, platform.endCount)

        sent.clear()
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_IDLE, null)
        assertEquals("end", sent.single().getString("t"))
        assertEquals("call-1", sent.single().getString("id"))
        assertFalse(activeEvents.last().first)
    }

    @Test
    fun incomingRingAnswerIdempotencyAndMismatchHandled() {
        val platform = FakeCallPlatform().apply {
            contacts["+15550001111"] = "Alice"
        }
        val sent = mutableListOf<JSONObject>()
        val monitor = CallStateMonitor(
            platform = platform,
            sendControl = { msg -> sent.add(msg); true },
            onCallActiveChanged = { _, _ -> },
            idGenerator = { "ring-uuid-1" },
        )

        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_RINGING, "+15550001111")
        assertEquals(1, sent.size)
        val ringMsg = sent.single()
        assertEquals("ring", ringMsg.getString("t"))
        assertEquals("ring-uuid-1", ringMsg.getString("id"))
        assertEquals("+15550001111", ringMsg.getString("num"))
        assertEquals("Alice", ringMsg.getString("name"))

        // Late-connecting iOS query sees current ringing event
        val stateObj = monitor.getRingingEvent()
        assertNotNull(stateObj)
        assertEquals("call_state", stateObj!!.getString("t"))
        assertEquals("ringing", stateObj.getString("s"))

        // Mismatched ID answer -> answer_unknown
        sent.clear()
        monitor.onAnswer("wrong-uuid", routeKind = 1)
        assertEquals(0, platform.acceptCount)
        assertEquals("answer_unknown", sent.single().getString("t"))
        assertEquals("wrong-uuid", sent.single().getString("id"))

        // Correct ID answer -> answered, second duplicate ignored idempotently
        sent.clear()
        monitor.onAnswer("ring-uuid-1", routeKind = 1)
        monitor.onAnswer("ring-uuid-1", routeKind = 1)
        assertEquals(1, platform.acceptCount)
        assertEquals("answered", sent.single().getString("t"))

        // Transitions to OFFHOOK then IDLE
        sent.clear()
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_OFFHOOK, null)
        assertEquals("connected", sent.single().getString("t"))
        assertNull(monitor.getRingingEvent())

        sent.clear()
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_IDLE, null)
        assertEquals("end", sent.single().getString("t"))
        assertEquals("ring-uuid-1", sent.single().getString("id"))
    }

    @Test
    fun incomingNumberForwardingPopulatesRingMetadataInBothCallbackOrderingsAndIgnoresOutgoing() {
        val platform = FakeCallPlatform().apply {
            contacts["+15557778888"] = "Bob"
        }
        val sent = mutableListOf<JSONObject>()
        var nextId = 0
        val monitor = CallStateMonitor(
            platform = platform,
            sendControl = { msg -> sent.add(msg); true },
            onCallActiveChanged = { _, _ -> },
            idGenerator = { "ring-fwd-${++nextId}" },
        )

        // Ordering A: BridgeInCallService observes incoming number BEFORE TelephonyCallback fires RINGING with ""
        monitor.onIncomingNumberObserved("  ") // ignored
        monitor.onIncomingNumberObserved(" +15557778888 ")
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_RINGING, "")
        assertEquals(1, sent.size)
        assertEquals("ring", sent[0].getString("t"))
        assertEquals("+15557778888", sent[0].getString("num"))
        assertEquals("Bob", sent[0].getString("name"))
        assertEquals("+15557778888", monitor.getRingingEvent()?.getString("num"))

        // IDLE clears cached caller metadata so subsequent call doesn't inherit Bob's number
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_IDLE, null)
        sent.clear()

        // Ordering B: TelephonyCallback fires RINGING with "" FIRST, then BridgeInCallService forwards number
        monitor.onSystemCallStateChanged(TelephonyManager.CALL_STATE_RINGING, "")
        assertEquals(1, sent.size)
        assertFalse(sent[0].has("num"))

        monitor.onIncomingNumberObserved("+15557778888")
        assertEquals(2, sent.size)
        assertEquals("ring", sent[1].getString("t"))
        assertEquals(sent[0].getString("id"), sent[1].getString("id"))
        assertEquals("+15557778888", sent[1].getString("num"))
        assertEquals("Bob", sent[1].getString("name"))
        assertEquals("+15557778888", monitor.getRingingEvent()?.getString("num"))
        assertEquals("Bob", monitor.getRingingEvent()?.getString("name"))

        // BridgeInCallService helper extracts only incoming/ringing numbers
        assertEquals(
            "+15557778888",
            BridgeInCallService.extractIncomingNumber(
                callState = Call.STATE_RINGING,
                callDirection = Call.Details.DIRECTION_INCOMING,
                handleSchemeSpecificPart = " +15557778888 ",
            ),
        )
        assertNull(
            BridgeInCallService.extractIncomingNumber(
                callState = Call.STATE_DIALING,
                callDirection = Call.Details.DIRECTION_OUTGOING,
                handleSchemeSpecificPart = "+15557778888",
            ),
        )
        assertNull(
            BridgeInCallService.extractIncomingNumber(
                callState = Call.STATE_RINGING,
                callDirection = Call.Details.DIRECTION_INCOMING,
                handleSchemeSpecificPart = "   ",
            ),
        )
    }
}
