package com.blebridge.android.sms

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class SmsBridgeManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class FakeSmsGateway : SmsManagerGateway {
        data class SendCall(
            val id: String,
            val to: String,
            val parts: List<String>,
            val subId: Int?,
            val action: String,
        )

        val sends = ArrayList<SendCall>()
        val slotToSubId = HashMap<Int, Int>()
        val divideSubIds = ArrayList<Int?>()
        var throwOnSend: Throwable? = null
        var partSizeChars: Int = 160

        override fun resolveSubscriptionId(slotIndex: Int): Int? = slotToSubId[slotIndex]

        override fun divideMessage(body: String, subId: Int?): List<String> {
            divideSubIds.add(subId)
            if (body.length <= partSizeChars) return listOf(body)
            return body.chunked(partSizeChars)
        }

        override fun sendMultipart(
            id: String,
            to: String,
            parts: List<String>,
            subId: Int?,
            action: String,
        ) {
            throwOnSend?.let { throw it }
            sends.add(SendCall(id, to, parts, subId, action))
        }
    }

    @Test
    fun pendingSmsQueuePersistsAcrossReloadsAndRecoversFromCorruptJson() {
        val file = File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME)
        val store1 = SmsQueueStore(file)

        assertTrue(store1.enqueueIncoming(JSONObject().put("t", "sms").put("id", "s1").put("from", "+1").put("body", "hi").put("ts", 10L).put("sim", 0)))
        assertTrue(store1.enqueueIncoming(JSONObject().put("t", "sms").put("id", "s2").put("from", "+2").put("body", "yo").put("ts", 20L).put("sim", 1)))
        // Duplicate id rejected
        assertFalse(store1.enqueueIncoming(JSONObject().put("t", "sms").put("id", "s1").put("from", "+1").put("body", "hi").put("ts", 10L).put("sim", 0)))

        val store2 = SmsQueueStore(file)
        assertEquals(2, store2.pendingCount())
        val snap = store2.snapshotPending()
        assertEquals("s1", snap[0].getString("id"))
        assertEquals("s2", snap[1].getString("id"))

        // Corrupt JSON recovers cleanly to empty list
        file.writeText("{corrupt_json[", Charsets.UTF_8)
        val store3 = SmsQueueStore(file)
        assertEquals(0, store3.pendingCount())
    }

    @Test
    fun queueEnforcesMax6InFlightThrottleAckBackfillAndReconnectRedrain() {
        val file = File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME)
        val store = SmsQueueStore(file)
        for (i in 1..10) {
            store.enqueueIncoming(
                JSONObject()
                    .put("t", "sms")
                    .put("id", "m-$i")
                    .put("from", "+1555")
                    .put("body", "body-$i")
                    .put("ts", i.toLong())
                    .put("sim", 0),
            )
        }

        val batch1 = store.resetInflightAndDrain()
        assertEquals(6, batch1.size)
        assertEquals(6, store.inFlightCount())
        assertTrue(store.drainInflight().isEmpty())

        // Reconnect without ack re-drains the same 6
        val redrain = store.resetInflightAndDrain()
        assertEquals(6, redrain.size)
        assertEquals("m-1", redrain[0].getString("id"))

        // Ack 1 -> backfills 1 (m-7)
        val backfill1 = store.ack("m-1")
        assertEquals(1, backfill1.size)
        assertEquals("m-7", backfill1[0].getString("id"))

        // Ack remaining 5 from batch1 -> backfills remaining 3 (m-8..m-10)
        val collected = ArrayList<String>()
        for (i in 2..6) {
            collected.addAll(store.ack("m-$i").map { it.getString("id") })
        }
        assertEquals(listOf("m-8", "m-9", "m-10"), collected)

        for (i in 7..10) {
            assertTrue(store.ack("m-$i").isEmpty())
        }
        assertEquals(0, store.pendingCount())
        assertEquals(JSONArray().toString(), file.readText(Charsets.UTF_8))

        // clearAll empties file on unpair
        store.enqueueIncoming(JSONObject().put("t", "sms").put("id", "x1").put("from", "+1").put("body", "x").put("ts", 1L).put("sim", 0))
        assertEquals(1, store.pendingCount())
        store.clearAll()
        assertEquals(0, store.pendingCount())
        assertEquals("[]", file.readText(Charsets.UTF_8))
    }

    @Test
    fun outboundIdempotencyMultipartAggregationAndErrorCodesWork() {
        var persistedJson = "{}"
        val tracker = SmsOutboundTracker(
            maxEntries = 100,
            persistResults = { persistedJson = it },
        )
        val gateway = FakeSmsGateway().apply {
            slotToSubId[1] = 42
            partSizeChars = 10
        }
        val sent = ArrayList<JSONObject>()
        val core = SmsBridgeCore(
            queueStore = SmsQueueStore(File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME)),
            outboundTracker = tracker,
            gateway = gateway,
            sendControl = { sent.add(it); true },
            lookupContactName = { null },
        )

        // 25-char body -> 3 parts on SIM slot 1 (subId=42)
        core.handleSendSmsCommand(
            JSONObject()
                .put("t", "send_sms")
                .put("id", "out-1")
                .put("to", "+15551234")
                .put("body", "1234567890123456789012345")
                .put("sim", 1),
        )
        assertEquals(1, gateway.sends.size)
        assertEquals(3, gateway.sends[0].parts.size)
        assertEquals(42, gateway.sends[0].subId)
        assertEquals(SmsBridgeCore.ACTION_SMS_SENT_VALUE, gateway.sends[0].action)
        // "sending" must NOT be persisted
        assertFalse(JSONObject(persistedJson).has("out-1"))

        // Duplicate while in flight -> ignored
        core.handleSendSmsCommand(
            JSONObject().put("t", "send_sms").put("id", "out-1").put("to", "+15551234").put("body", "dup").put("sim", 1),
        )
        assertEquals(1, gateway.sends.size)

        // 2 parts succeed, 3rd fails with NO_SERVICE (4) -> single sms_status on 3rd callback
        core.handleSentResult("out-1", SmsOutboundTracker.ANDROID_RESULT_OK)
        core.handleSentResult("out-1", SmsOutboundTracker.ANDROID_RESULT_OK)
        assertTrue(sent.isEmpty())
        core.handleSentResult("out-1", SmsOutboundTracker.ERR_CODE_NO_SERVICE)
        assertEquals(1, sent.size)
        assertEquals("sms_status", sent[0].getString("t"))
        assertEquals("out-1", sent[0].getString("id"))
        assertFalse(sent[0].getBoolean("ok"))
        assertEquals("no service", sent[0].getString("err"))

        // Retry after failure is allowed
        core.handleSendSmsCommand(
            JSONObject().put("t", "send_sms").put("id", "out-1").put("to", "+15551234").put("body", "short").put("sim", 0),
        )
        assertEquals(2, gateway.sends.size)
        core.handleSentResult("out-1", SmsOutboundTracker.ANDROID_RESULT_OK)
        assertEquals(2, sent.size)
        assertTrue(sent[1].getBoolean("ok"))
        assertFalse(sent[1].has("err"))

        // Repeat after ok -> immediately replies ok without invoking gateway again
        core.handleSendSmsCommand(
            JSONObject().put("t", "send_sms").put("id", "out-1").put("to", "+15551234").put("body", "short").put("sim", 0),
        )
        assertEquals(2, gateway.sends.size)
        assertEquals(3, sent.size)
        assertTrue(sent[2].getBoolean("ok"))

        // Verify all error code mappings
        assertNull(SmsOutboundTracker.mapResultCodeToError(-1))
        assertEquals("generic failure", SmsOutboundTracker.mapResultCodeToError(1))
        assertEquals("radio off", SmsOutboundTracker.mapResultCodeToError(2))
        assertEquals("null PDU", SmsOutboundTracker.mapResultCodeToError(3))
        assertEquals("no service", SmsOutboundTracker.mapResultCodeToError(4))
        assertEquals("error 99", SmsOutboundTracker.mapResultCodeToError(99))
    }

    @Test
    fun outboundCacheIsBoundedAt100AndExceptionCleansUp() {
        val tracker = SmsOutboundTracker(maxEntries = 100)
        for (i in 1..120) {
            assertEquals(SmsOutboundTracker.SendDecision.SEND_NOW, tracker.beginSend("id-$i"))
            tracker.registerParts("id-$i", 1)
            tracker.onPartResult("id-$i", SmsOutboundTracker.ANDROID_RESULT_OK)
        }
        val persisted = tracker.snapshotPersistedResults()
        assertEquals(100, persisted.size)
        assertFalse(persisted.containsKey("id-1"))
        assertTrue(persisted.containsKey("id-120"))

        val gateway = FakeSmsGateway().apply { throwOnSend = IllegalStateException("modem down") }
        val sent = ArrayList<JSONObject>()
        val core = SmsBridgeCore(
            queueStore = SmsQueueStore(File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME)),
            outboundTracker = tracker,
            gateway = gateway,
            sendControl = { sent.add(it); true },
            lookupContactName = { null },
        )
        core.handleSendSmsCommand(JSONObject().put("t", "send_sms").put("id", "err-1").put("to", "+1555").put("body", "hi"))
        assertEquals(1, sent.size)
        assertFalse(sent[0].getBoolean("ok"))
        assertEquals("modem down", sent[0].getString("err"))
    }

    @Test
    fun incomingMultipartPduAssemblyDeduplicationAndFallbackAddress() {
        var nowMs = 50_000L
        val sent = ArrayList<JSONObject>()
        val core = SmsBridgeCore(
            queueStore = SmsQueueStore(File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME)),
            outboundTracker = SmsOutboundTracker(),
            gateway = FakeSmsGateway(),
            sendControl = { sent.add(it); true },
            lookupContactName = { if (it == "+1555111") "Alice" else null },
            wallClock = { nowMs },
        )

        // Multipart assembly with contact name
        val msg = core.handleIncomingParts(
            parts = listOf(
                IncomingSmsPart("+1555111", "Hello ", 1000L),
                IncomingSmsPart("+1555111", "World", 1001L),
            ),
            slotIndex = 0,
            idOverride = "in-1",
        )
        assertNotNull(msg)
        assertEquals("Hello World", msg!!.getString("body"))
        assertEquals("Alice", msg.getString("name"))
        assertEquals(1, sent.size)

        // Duplicate within 15s -> dropped
        nowMs += 5_000L
        assertNull(
            core.handleIncomingParts(
                parts = listOf(IncomingSmsPart("+1555111", "Hello World", 1002L)),
                slotIndex = 0,
                idOverride = "in-dup",
            ),
        )
        assertEquals(1, sent.size)

        // Past 15s window -> accepted; blank address falls back to "?" and omits "name"
        nowMs += 16_000L
        val msg2 = core.handleIncomingParts(
            parts = listOf(IncomingSmsPart("  ", "Ping", 2000L)),
            slotIndex = -1,
            idOverride = "in-2",
        )
        assertNotNull(msg2)
        assertEquals("?", msg2!!.getString("from"))
        assertFalse(msg2.has("name"))
        assertEquals(2, sent.size)

        // Empty parts safely ignored
        assertNull(core.handleIncomingParts(emptyList(), 0))
    }

    @Test
    fun queueStoreEvictsOldestWhenMaxPendingExceeded() {
        val file = File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME)
        val store = SmsQueueStore(file, maxInFlight = 2, maxPending = 3)
        for (i in 1..5) {
            assertTrue(
                store.enqueueIncoming(
                    JSONObject().put("t", "sms").put("id", "q-$i").put("from", "+1").put("body", "b$i").put("ts", i.toLong()).put("sim", 0),
                ),
            )
        }
        assertEquals(3, store.pendingCount())
        assertEquals(listOf("q-3", "q-4", "q-5"), store.snapshotPending().map { it.getString("id") })
    }

    @Test
    fun sendSmsHandlesBlankIdBlankToSubIdDivisionAndAckEdgeCases() {
        val gateway = FakeSmsGateway().apply {
            slotToSubId[1] = 42
            partSizeChars = 10
        }
        val sent = ArrayList<JSONObject>()
        val store = SmsQueueStore(File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME))
        val core = SmsBridgeCore(
            queueStore = store,
            outboundTracker = SmsOutboundTracker(),
            gateway = gateway,
            sendControl = { sent.add(it); true },
            lookupContactName = { null },
        )

        // Blank id ignored
        core.handleSendSmsCommand(JSONObject().put("t", "send_sms").put("id", "  ").put("to", "+1555").put("body", "hi"))
        assertTrue(gateway.sends.isEmpty())
        assertTrue(sent.isEmpty())

        // Blank destination emits failImmediately("empty destination")
        core.handleSendSmsCommand(JSONObject().put("t", "send_sms").put("id", "b-1").put("to", " ").put("body", "hi"))
        assertEquals(1, sent.size)
        assertFalse(sent[0].getBoolean("ok"))
        assertEquals("empty destination", sent[0].getString("err"))

        // sim = -1 and unmapped slot pass subId = null; mapped slot passes subId = 42 to divideMessage & sendMultipart
        core.handleSendSmsCommand(JSONObject().put("t", "send_sms").put("id", "s-neg").put("to", "+1555").put("body", "hi").put("sim", -1))
        core.handleSendSmsCommand(JSONObject().put("t", "send_sms").put("id", "s-unmap").put("to", "+1555").put("body", "hi").put("sim", 3))
        core.handleSendSmsCommand(JSONObject().put("t", "send_sms").put("id", "s-map").put("to", "+1555").put("body", "hi").put("sim", 1))
        assertEquals(listOf(null, null, 42), gateway.divideSubIds)
        assertEquals(listOf(null, null, 42), gateway.sends.map { it.subId })

        // handleAckCommand ignores non-"ack", blank id, unknown id
        store.enqueueIncoming(JSONObject().put("t", "sms").put("id", "keep-1").put("from", "+1").put("body", "x").put("ts", 1L).put("sim", 0))
        core.handleAckCommand(JSONObject().put("t", "not_ack").put("id", "keep-1"))
        core.handleAckCommand(JSONObject().put("t", "ack").put("id", " "))
        core.handleAckCommand(JSONObject().put("t", "ack").put("id", "unknown-id"))
        assertEquals(1, store.pendingCount())
    }

    @Test
    fun coreOnSessionReadyReleasesInflightOnSendFailureAndOnUnpairedClearsAll() {
        var allowSend = false
        val sent = ArrayList<JSONObject>()
        val store = SmsQueueStore(File(tempFolder.newFolder(), SmsQueueStore.PENDING_FILE_NAME))
        val dedup = SmsIncomingDeduplicator()
        val tracker = SmsOutboundTracker()
        val core = SmsBridgeCore(
            queueStore = store,
            outboundTracker = tracker,
            gateway = FakeSmsGateway(),
            sendControl = { msg ->
                if (allowSend) {
                    sent.add(msg)
                    true
                } else {
                    false
                }
            },
            lookupContactName = { null },
            deduplicator = dedup,
            wallClock = { 10_000L },
        )

        // Incoming when BLE disconnected (sendControl returns false) -> persisted, NOT stuck in inFlightIds
        core.handleIncomingParts(listOf(IncomingSmsPart("+1555", "offline-msg", 100L)), 0, idOverride = "off-1")
        assertEquals(1, store.pendingCount())
        assertEquals(0, store.inFlightCount())
        assertTrue(sent.isEmpty())

        // Session becomes ready -> drains off-1 cleanly
        allowSend = true
        core.onSessionReady()
        assertEquals(1, sent.size)
        assertEquals("off-1", sent[0].getString("id"))
        assertEquals(1, store.inFlightCount())

        // onUnpaired clears queue, outboundTracker, and deduplicator
        tracker.failImmediately("out-x", "err")
        core.onUnpaired()
        assertEquals(0, store.pendingCount())
        assertTrue(tracker.snapshotResults().isEmpty())
        assertTrue(dedup.shouldAccept("+1555", "offline-msg", 10_500L))
    }

    @Test
    fun outboundTrackerReloadAndDeduplicatorCapAndSkewWorkCleanly() {
        val initial = JSONObject()
            .put("inflight-old", SmsOutboundTracker.STATUS_SENDING)
            .put("done-ok", SmsOutboundTracker.STATUS_OK)
            .put("done-err", "radio off")
            .toString()
        val reloaded = SmsOutboundTracker(initialResultsJson = initial)
        assertFalse(reloaded.snapshotResults().containsKey("inflight-old"))
        assertEquals(SmsOutboundTracker.STATUS_OK, reloaded.snapshotResults()["done-ok"])
        assertEquals("radio off", reloaded.snapshotResults()["done-err"])

        // Corrupt JSON recovers cleanly
        val corrupt = SmsOutboundTracker(initialResultsJson = "{bad_json")
        assertTrue(corrupt.snapshotResults().isEmpty())

        // Extra onPartResult beyond totalParts returns null
        assertEquals(SmsOutboundTracker.SendDecision.SEND_NOW, reloaded.beginSend("p-1"))
        reloaded.registerParts("p-1", 1)
        assertNotNull(reloaded.onPartResult("p-1", SmsOutboundTracker.ANDROID_RESULT_OK))
        assertNull(reloaded.onPartResult("p-1", SmsOutboundTracker.ANDROID_RESULT_OK))

        // SmsIncomingDeduplicator maxEntries=3 eviction and backward clock skew
        val dedup = SmsIncomingDeduplicator(windowMs = 15_000L, maxEntries = 3)
        assertTrue(dedup.shouldAccept("A", "1", 10_000L))
        assertTrue(dedup.shouldAccept("B", "2", 10_100L))
        assertTrue(dedup.shouldAccept("C", "3", 10_200L))
        assertTrue(dedup.shouldAccept("D", "4", 10_300L)) // evicts A
        assertTrue(dedup.shouldAccept("A", "1", 10_400L)) // A accepted again
        // Backward clock skew clears stale future timestamps
        assertTrue(dedup.shouldAccept("A", "1", 5_000L))
    }
}