package com.blebridge.android

import com.blebridge.android.crypto.LinkKeyManager
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class BridgeControlRouterTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class InMemoryPrefs : BridgePrefsStore {
        val map = HashMap<String, Any>()
        override fun getString(key: String, default: String?): String? = map[key] as? String ?: default
        override fun putString(key: String, value: String) { map[key] = value }
        override fun getInt(key: String, default: Int): Int = map[key] as? Int ?: default
        override fun putInt(key: String, value: Int) { map[key] = value }
        override fun getLong(key: String, default: Long): Long = map[key] as? Long ?: default
        override fun putLong(key: String, value: Long) { map[key] = value }
        override fun getBoolean(key: String, default: Boolean): Boolean = map[key] as? Boolean ?: default
        override fun putBoolean(key: String, value: Boolean) { map[key] = value }
        override fun remove(key: String) { map.remove(key) }
    }

    private class RecordingSmsPort : SmsCommandPort {
        val sendSmsCalls = ArrayList<JSONObject>()
        val ackCalls = ArrayList<JSONObject>()
        var readyCount = 0
        var unpairedCount = 0

        override fun handleSendSms(msg: JSONObject) { sendSmsCalls.add(msg) }
        override fun handleAck(msg: JSONObject) { ackCalls.add(msg) }
        override fun onSessionReady() { readyCount++ }
        override fun onUnpaired() { unpairedCount++ }
    }

    private class RecordingCallDelegate : CallBridgeDelegate {
        val dials = ArrayList<String>()
        val answers = ArrayList<String>()
        val hangups = ArrayList<String>()
        val dtmfs = ArrayList<Char>()
        var pendingRingingEvent: JSONObject? = null

        override fun onDial(id: String, to: String, simSlot: Int, routeKind: Int) {
            dials.add("$id:$to:$simSlot:$routeKind")
        }

        override fun onAnswer(id: String, routeKind: Int) {
            answers.add("$id:$routeKind")
        }

        override fun onHangup(id: String) {
            hangups.add(id)
        }

        override fun onDtmf(digit: Char) {
            dtmfs.add(digit)
        }

        override fun getRingingEvent(): JSONObject? = pendingRingingEvent
    }

    @Test
    fun readyEmitsStatusDeviceWithoutFileTransferAndFlushesPendingSms() {
        val linkMgr = LinkKeyManager(tempFolder.newFolder())
        val prefs = InMemoryPrefs()
        val sentControl = ArrayList<JSONObject>()
        val smsPort = RecordingSmsPort()
        var fcState = false
        var zState = false
        var mtuRestored = false
        val callDelegate = RecordingCallDelegate().apply {
            pendingRingingEvent = JSONObject().put("t", "ring").put("id", "c-1").put("num", "+1555")
        }

        val syncPort = object : SyncCommandPort {
            override fun handleSmsLogReq(msg: JSONObject) = Unit
            override fun handleContactsReq(msg: JSONObject) = Unit
            override fun handleCallsReq(msg: JSONObject) = Unit
            override fun handleAddContact(msg: JSONObject) = Unit
        }
        val devicePort = object : DeviceInfoPort {
            override fun buildDevicePayload(): JSONObject {
                return JSONObject()
                    .put("t", "device")
                    .put("name", "Pixel")
                    .put("fc", 1)
                    .put("z", 1)
            }
        }
        val readyPort = object : ReadySessionPort {
            override fun onReadyFlags(fcEnabled: Boolean, deflateEnabled: Boolean) {
                fcState = fcEnabled
                zState = deflateEnabled
            }
            override fun restorePersistedMtuIfUnset() { mtuRestored = true }
            override fun requestHighPhyIfSupported(address: String) = Unit
            override fun resetSessionAfterUnpair() = Unit
        }
        val audioDelegate = object : AudioBridgeDelegate {
            override fun isAudioReady(): Pair<Boolean, String> = true to ""
            override fun onAudioRx(decryptedFrame: ByteArray) = Unit
            override fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int) = Unit
            override fun close() = Unit
        }

        val router = BridgeControlRouter(
            linkKeyManager = linkMgr,
            prefs = prefs,
            sendControl = { sentControl.add(it); true },
            smsPort = smsPort,
            syncPort = syncPort,
            deviceInfoPort = devicePort,
            readyPort = readyPort,
            getCallDelegate = { callDelegate },
            getAudioDelegate = { audioDelegate },
        )

        router.handleDecryptedMessage("AA:BB:CC:DD:EE:01", JSONObject().put("t", "ready").put("fc", 1).put("z", 1).put("ha", 1))

        assertTrue(mtuRestored)
        assertTrue(fcState)
        assertTrue(zState)
        assertTrue(prefs.getBoolean(BridgeControlRouter.KEY_IPHONE_ASKS_HEARD))
        assertEquals(1, smsPort.readyCount)
        assertEquals(3, sentControl.size)
        assertEquals("status", sentControl[0].getString("t"))
        assertTrue(sentControl[0].getBoolean("audio"))
        assertEquals("device", sentControl[1].getString("t"))
        assertFalse(sentControl[1].has("ft"))
        assertEquals("ring", sentControl[2].getString("t"))
    }

    @Test
    fun pingDeviceUnpairedSmsAndCallDelegationRouteCleanly() {
        val linkMgr = LinkKeyManager(tempFolder.newFolder())
        val prefs = InMemoryPrefs()
        val sentControl = ArrayList<JSONObject>()
        val smsPort = RecordingSmsPort()
        var sessionReset = false
        var activeCallDelegate: CallBridgeDelegate? = null

        val router = BridgeControlRouter(
            linkKeyManager = linkMgr,
            prefs = prefs,
            sendControl = { sentControl.add(it); true },
            smsPort = smsPort,
            syncPort = object : SyncCommandPort {
                override fun handleSmsLogReq(msg: JSONObject) = Unit
                override fun handleContactsReq(msg: JSONObject) = Unit
                override fun handleCallsReq(msg: JSONObject) = Unit
                override fun handleAddContact(msg: JSONObject) = Unit
            },
            deviceInfoPort = object : DeviceInfoPort {
                override fun buildDevicePayload(): JSONObject = JSONObject().put("t", "device")
            },
            readyPort = object : ReadySessionPort {
                override fun onReadyFlags(fcEnabled: Boolean, deflateEnabled: Boolean) = Unit
                override fun restorePersistedMtuIfUnset() = Unit
                override fun requestHighPhyIfSupported(address: String) = Unit
                override fun resetSessionAfterUnpair() { sessionReset = true }
            },
            getCallDelegate = { activeCallDelegate },
            getAudioDelegate = { null },
        )

        router.handleDecryptedMessage("AA", JSONObject().put("t", "ping").put("ts", 987654321L))
        assertEquals("pong", sentControl.last().getString("t"))
        assertEquals(987654321L, sentControl.last().getLong("ts"))

        router.handleDecryptedMessage("AA", JSONObject().put("t", "device").put("model", "iPhone16,1").put("name", "Sam").put("os", "iOS 18"))
        assertEquals("iPhone16,1", prefs.getString(BridgeControlRouter.KEY_IPHONE_MODEL))
        assertEquals("Sam", prefs.getString(BridgeControlRouter.KEY_IPHONE_NAME))
        assertEquals("iOS 18", prefs.getString(BridgeControlRouter.KEY_IPHONE_OS))

        // Dial when callDelegate == null -> returns call_failed so iOS never hangs
        router.handleDecryptedMessage("AA", JSONObject().put("t", "dial").put("id", "d1").put("to", "+1555"))
        assertEquals("call_failed", sentControl.last().getString("t"))
        assertEquals("d1", sentControl.last().getString("id"))

        // Wire callDelegate -> dial/answer/hangup/dtmf routed
        val callDel = RecordingCallDelegate()
        activeCallDelegate = callDel
        router.handleDecryptedMessage("AA", JSONObject().put("t", "dial").put("id", "d2").put("to", "+1666").put("sim", 1).put("rk", 2))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "answer").put("id", "c2").put("rk", 1))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "hangup").put("id", "c2"))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "dtmf").put("d", "#"))
        assertEquals(listOf("d2:+1666:1:2"), callDel.dials)
        assertEquals(listOf("c2:1"), callDel.answers)
        assertEquals(listOf("c2"), callDel.hangups)
        assertEquals(listOf('#'), callDel.dtmfs)

        // Unknown message type is ignored without error
        val countBeforeUnknown = sentControl.size
        router.handleDecryptedMessage("AA", JSONObject().put("t", "unknown_ignored_msg"))
        assertEquals(countBeforeUnknown, sentControl.size)

        // Unpaired clears prefs, SMS queue, and session
        router.handleDecryptedMessage("AA", JSONObject().put("t", "unpaired"))
        assertTrue(sessionReset)
        assertEquals(1, smsPort.unpairedCount)
        assertNull(prefs.getString(BridgeControlRouter.KEY_IPHONE_MODEL))
    }

    @Test
    fun smsLogSyncEngineSupportsSameIncrementalAddAllFallbackAndPagination() {
        val rows = ArrayList<SmsLogSyncEngine.SmsLogRow>()
        for (i in 1..35) {
            rows.add(
                SmsLogSyncEngine.SmsLogRow(
                    id = i.toLong(),
                    address = "+155500$i",
                    body = "msg-$i",
                    dateMs = 1000L * i,
                    dateSentMs = 1000L * i,
                    type = if (i % 2 == 0) 2 else 1,
                ),
            )
        }
        var permissionGranted = true
        val ds = object : SmsLogSyncEngine.SmsLogDataSource {
            override fun hasPermission(): Boolean = permissionGranted
            override fun queryMaxIdAndCount(): Pair<Long, Int> {
                val maxId = rows.maxOfOrNull { it.id } ?: 0L
                return maxId to rows.size
            }
            override fun countUpToId(maxId: Long): Int = rows.count { it.id <= maxId }
            override fun queryRows(minExclusiveId: Long, limit: Int): List<SmsLogSyncEngine.SmsLogRow> {
                return rows.filter { it.id > minExclusiveId }.sortedByDescending { it.dateMs }.take(limit)
            }
        }
        val engine = SmsLogSyncEngine(ds)
        val ctrl = ArrayList<JSONObject>()
        val bulk = ArrayList<JSONObject>()

        // Permission denied -> smslog_err
        permissionGranted = false
        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("smslog_err", ctrl.last().getString("t"))

        // Initial full sync -> 35 items split into 2 pages (30 + 5), mode="all"
        permissionGranted = true
        ctrl.clear()
        bulk.clear()
        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertTrue(ctrl.isEmpty())
        assertEquals(2, bulk.size)
        assertEquals("all", bulk[0].getString("mode"))
        assertEquals(0, bulk[0].getInt("pg"))
        assertEquals(2, bulk[0].getInt("pgs"))
        assertEquals(30, bulk[0].getJSONArray("list").length())
        assertEquals(5, bulk[1].getJSONArray("list").length())
        val v1 = bulk[0].getString("v")
        assertEquals("35:35", v1)

        // Matching version -> smslog_same
        bulk.clear()
        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", v1), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("smslog_same", ctrl.last().getString("t"))
        assertTrue(bulk.isEmpty())

        // Append 2 new messages -> incremental mode="add"
        rows.add(SmsLogSyncEngine.SmsLogRow(36L, "+1999", "new-1", 36_000L, 36_000L, 1))
        rows.add(SmsLogSyncEngine.SmsLogRow(37L, "+1999", "new-2", 37_000L, 37_000L, 2))
        ctrl.clear()
        bulk.clear()
        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", v1), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals(1, bulk.size)
        assertEquals("add", bulk[0].getString("mode"))
        assertEquals(2, bulk[0].getJSONArray("list").length())
        val v2 = bulk[0].getString("v")

        // Delete an older row -> countUpToId(37) mismatches -> fallback mode="all"
        rows.removeAt(0)
        bulk.clear()
        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", v2), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("all", bulk[0].getString("mode"))
    }

    @Test
    fun contactsAndCallsSyncEnginesEnforcePaginationAndMeAttachment() {
        val contactsList = (1..25).map { idx ->
            ContactsSyncEngine.ContactRecord(
                id = idx.toString(),
                name = "Contact $idx",
                phones = listOf("+1555000$idx" to "Mobile"),
            )
        }
        val contactsEngine = ContactsSyncEngine(object : ContactsSyncEngine.ContactsDataSource {
            override fun hasReadPermission(): Boolean = true
            override fun hasWritePermission(): Boolean = false
            override fun loadSnapshot() = ContactsSyncEngine.ContactsSnapshot(
                contacts = contactsList,
                me = ContactsSyncEngine.ProfileRecord("Me", listOf("+1000" to "SIM 1")),
            )
            override fun addContact(name: String, phone: String): Boolean = false
        })

        val ctrl = ArrayList<JSONObject>()
        val bulk = ArrayList<JSONObject>()
        contactsEngine.handleContactsRequest(JSONObject().put("t", "contacts_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals(2, bulk.size)
        assertEquals(20, bulk[0].getJSONArray("list").length())
        assertTrue(bulk[0].has("me"))
        assertEquals(5, bulk[1].getJSONArray("list").length())
        assertFalse(bulk[1].has("me"))

        // Pair tuple order [number, label]
        val firstPhoneTuple = bulk[0].getJSONArray("list").getJSONObject(0).getJSONArray("p").getJSONArray(0)
        assertEquals("+15550001", firstPhoneTuple.getString(0))
        assertEquals("Mobile", firstPhoneTuple.getString(1))

        // Same version -> contacts_same
        val vContacts = bulk[0].getString("v")
        bulk.clear()
        contactsEngine.handleContactsRequest(JSONObject().put("t", "contacts_req").put("v", vContacts), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("contacts_same", ctrl.last().getString("t"))
        assertTrue(bulk.isEmpty())

        // add_contact failure without permission -> contacts_err
        contactsEngine.handleAddContact(JSONObject().put("t", "add_contact").put("name", "Bob").put("to", "+123"), { ctrl.add(it); true })
        assertEquals("contacts_err", ctrl.last().getString("t"))

        // Calls pagination 40/page
        val callsRows = (1..45).map { idx ->
            CallsSyncEngine.CallLogRow(idx.toString(), "+1777$idx", 1, 1000L * idx, 15L, "Caller $idx")
        }
        val callsEngine = CallsSyncEngine(object : CallsSyncEngine.CallsDataSource {
            override fun hasPermission(): Boolean = true
            override fun queryCalls(limit: Int): List<CallsSyncEngine.CallLogRow> = callsRows.take(limit)
        })
        bulk.clear()
        callsEngine.handleCallsRequest(JSONObject().put("t", "calls_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals(2, bulk.size)
        assertEquals(40, bulk[0].getJSONArray("list").length())
        assertEquals(5, bulk[1].getJSONArray("list").length())
    }

    @Test
    fun connectionStatusComputationCoversAllStates() {
        assertEquals(ConnectionStatus.SETUP, BridgeControlRouter.computeConnectionStatus(false, true, true, true, true))
        assertEquals(ConnectionStatus.BT_OFF, BridgeControlRouter.computeConnectionStatus(true, false, true, true, true))
        assertEquals(ConnectionStatus.UNPAIRED, BridgeControlRouter.computeConnectionStatus(true, true, false, true, true))
        assertEquals(ConnectionStatus.WAITING, BridgeControlRouter.computeConnectionStatus(true, true, true, false, false))
        assertEquals(ConnectionStatus.CONNECTING, BridgeControlRouter.computeConnectionStatus(true, true, true, true, false))
        assertEquals(ConnectionStatus.CONNECTED, BridgeControlRouter.computeConnectionStatus(true, true, true, true, true))
    }

    @Test
    fun smsLogSyncEngineSplitsOn12000BodyCharsSupportsTiersAndHandlesEmptyLog() {
        val rows = ArrayList<SmsLogSyncEngine.SmsLogRow>()
        var lastLimit = -1
        val ds = object : SmsLogSyncEngine.SmsLogDataSource {
            override fun hasPermission(): Boolean = true
            override fun queryMaxIdAndCount(): Pair<Long, Int> =
                (rows.maxOfOrNull { it.id } ?: 0L) to rows.size
            override fun countUpToId(maxId: Long): Int = rows.count { it.id <= maxId }
            override fun queryRows(minExclusiveId: Long, limit: Int): List<SmsLogSyncEngine.SmsLogRow> {
                lastLimit = limit
                return rows.filter { it.id > minExclusiveId }.take(limit)
            }
        }
        val engine = SmsLogSyncEngine(ds)
        val ctrl = ArrayList<JSONObject>()
        val bulk = ArrayList<JSONObject>()

        // Empty log -> 1 page with empty list
        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals(1, bulk.size)
        assertEquals(0, bulk[0].getInt("pg"))
        assertEquals(1, bulk[0].getInt("pgs"))
        assertEquals(0, bulk[0].getJSONArray("list").length())

        // Two 7000-char rows (> 12000 body chars) -> split into 2 pages
        rows.add(SmsLogSyncEngine.SmsLogRow(1L, "+1", "A".repeat(7_000), 100L, 100L, 1))
        rows.add(SmsLogSyncEngine.SmsLogRow(2L, "+2", "B".repeat(7_000), 200L, 200L, 2))
        bulk.clear()
        engine.handleRequest(
            JSONObject().put("t", "smslog_req").put("v", "").put("tier", 1),
            { ctrl.add(it); true },
            { bulk.add(it); true },
        )
        assertEquals(150, lastLimit)
        assertEquals(2, bulk.size)
        assertEquals("2:2:1", bulk[0].getString("v"))
        assertEquals(1, bulk[0].getJSONArray("list").length())
        assertEquals(1, bulk[1].getJSONArray("list").length())

        // Tier 2 limit = 500
        bulk.clear()
        engine.handleRequest(
            JSONObject().put("t", "smslog_req").put("v", "").put("tier", 2),
            { ctrl.add(it); true },
            { bulk.add(it); true },
        )
        assertEquals(500, lastLimit)
        assertEquals("2:2:2", bulk[0].getString("v"))
    }

    @Test
    fun contactsAndCallsSyncEnginesCoverPermissionsEmptyPhotoHashAndAddContact() {
        var contactsReadPerm = false
        var contactsWritePerm = true
        val added = ArrayList<Pair<String, String>>()
        var contactsList = emptyList<ContactsSyncEngine.ContactRecord>()
        var meProfile: ContactsSyncEngine.ProfileRecord? = null

        val contactsEngine = ContactsSyncEngine(object : ContactsSyncEngine.ContactsDataSource {
            override fun hasReadPermission(): Boolean = contactsReadPerm
            override fun hasWritePermission(): Boolean = contactsWritePerm
            override fun loadSnapshot() = ContactsSyncEngine.ContactsSnapshot(contactsList, meProfile)
            override fun addContact(name: String, phone: String): Boolean {
                added.add(name to phone)
                return true
            }
        })
        val ctrl = ArrayList<JSONObject>()
        val bulk = ArrayList<JSONObject>()

        // Contacts permission denied -> contacts_err
        contactsEngine.handleContactsRequest(JSONObject().put("t", "contacts_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("contacts_err", ctrl.last().getString("t"))

        // Empty contacts -> 1 page, empty list
        contactsReadPerm = true
        ctrl.clear()
        contactsEngine.handleContactsRequest(JSONObject().put("t", "contacts_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals(1, bulk.size)
        assertEquals(0, bulk[0].getJSONArray("list").length())

        // Photo hash emitted when present
        contactsList = listOf(ContactsSyncEngine.ContactRecord("1", "Bob", listOf("+1555" to "Mobile"), photoHash = "0123456789abcdef"))
        meProfile = ContactsSyncEngine.ProfileRecord("Owner", listOf("+1999" to "SIM 1"), photoHash = "fedcba9876543210")
        bulk.clear()
        contactsEngine.handleContactsRequest(JSONObject().put("t", "contacts_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("0123456789abcdef", bulk[0].getJSONArray("list").getJSONObject(0).getString("ph"))
        assertEquals("fedcba9876543210", bulk[0].getJSONObject("me").getString("ph"))

        // add_contact success vs blank fields
        ctrl.clear()
        contactsEngine.handleAddContact(JSONObject().put("t", "add_contact").put("name", "Alice").put("to", "+12345"), { ctrl.add(it); true })
        assertEquals(listOf("Alice" to "+12345"), added)
        assertTrue(ctrl.isEmpty())
        contactsEngine.handleAddContact(JSONObject().put("t", "add_contact").put("name", "  ").put("to", "+12345"), { ctrl.add(it); true })
        assertEquals("contacts_err", ctrl.last().getString("t"))

        // CallsSyncEngine: permission denied, empty, calls_same, tier limits
        var callsPerm = false
        var callsRows = emptyList<CallsSyncEngine.CallLogRow>()
        var lastCallsLimit = -1
        val callsEngine = CallsSyncEngine(object : CallsSyncEngine.CallsDataSource {
            override fun hasPermission(): Boolean = callsPerm
            override fun queryCalls(limit: Int): List<CallsSyncEngine.CallLogRow> {
                lastCallsLimit = limit
                return callsRows.take(limit)
            }
        })
        ctrl.clear()
        bulk.clear()
        callsEngine.handleCallsRequest(JSONObject().put("t", "calls_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("calls_err", ctrl.last().getString("t"))

        callsPerm = true
        callsEngine.handleCallsRequest(JSONObject().put("t", "calls_req").put("v", "").put("tier", 2), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals(500, lastCallsLimit)
        assertEquals(1, bulk.size)
        val vCalls = bulk[0].getString("v")
        bulk.clear()
        ctrl.clear()
        callsEngine.handleCallsRequest(JSONObject().put("t", "calls_req").put("v", vCalls), { ctrl.add(it); true }, { bulk.add(it); true })
        assertEquals("calls_same", ctrl.last().getString("t"))
        assertTrue(bulk.isEmpty())
    }

    @Test
    fun routerRoutesSmsSyncCommandsHandlesReadyWithoutHaOrAudioAndIgnoresEmptyDtmf() {
        val linkMgr = LinkKeyManager(tempFolder.newFolder())
        val prefs = InMemoryPrefs()
        val sentControl = ArrayList<JSONObject>()
        val smsPort = RecordingSmsPort()
        val syncCalls = ArrayList<String>()
        val callDel = RecordingCallDelegate()

        val router = BridgeControlRouter(
            linkKeyManager = linkMgr,
            prefs = prefs,
            sendControl = { sentControl.add(it); true },
            smsPort = smsPort,
            syncPort = object : SyncCommandPort {
                override fun handleSmsLogReq(msg: JSONObject) { syncCalls.add("smslog") }
                override fun handleContactsReq(msg: JSONObject) { syncCalls.add("contacts") }
                override fun handleCallsReq(msg: JSONObject) { syncCalls.add("calls") }
                override fun handleAddContact(msg: JSONObject) { syncCalls.add("add_contact") }
            },
            deviceInfoPort = object : DeviceInfoPort {
                override fun buildDevicePayload(): JSONObject = JSONObject().put("t", "device")
            },
            readyPort = object : ReadySessionPort {
                override fun onReadyFlags(fcEnabled: Boolean, deflateEnabled: Boolean) = Unit
                override fun restorePersistedMtuIfUnset() = Unit
                override fun requestHighPhyIfSupported(address: String) = Unit
                override fun resetSessionAfterUnpair() = Unit
            },
            getCallDelegate = { callDel },
            getAudioDelegate = { null },
        )

        router.handleDecryptedMessage("AA", JSONObject().put("t", "send_sms").put("id", "1"))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "ack").put("id", "1"))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "smslog_req"))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "contacts_req"))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "calls_req"))
        router.handleDecryptedMessage("AA", JSONObject().put("t", "add_contact"))
        assertEquals(1, smsPort.sendSmsCalls.size)
        assertEquals(1, smsPort.ackCalls.size)
        assertEquals(listOf("smslog", "contacts", "calls", "add_contact"), syncCalls)

        // ready without ha and with audioDelegate == null
        router.handleDecryptedMessage("AA", JSONObject().put("t", "ready"))
        assertFalse(prefs.getBoolean(BridgeControlRouter.KEY_IPHONE_ASKS_HEARD, false))
        val statusMsg = sentControl.first { it.getString("t") == "status" }
        assertFalse(statusMsg.getBoolean("audio"))
        assertEquals("audio bridge initializing", statusMsg.getString("err"))

        // empty dtmf ignored
        router.handleDecryptedMessage("AA", JSONObject().put("t", "dtmf").put("d", ""))
        assertTrue(callDel.dtmfs.isEmpty())
    }

    @Test
    fun smsLogSyncEngineExcludesNonInboxSentTypesSuchAsDrafts() {
        val rows = listOf(
            SmsLogSyncEngine.SmsLogRow(1L, "+1555001", "inbox", 1_000L, 1_000L, 1),
            SmsLogSyncEngine.SmsLogRow(2L, "+1555002", "sent", 2_000L, 2_000L, 2),
            SmsLogSyncEngine.SmsLogRow(3L, "+1555003", "draft", 3_000L, 3_000L, 3),
            SmsLogSyncEngine.SmsLogRow(4L, "+1555004", "outbox", 4_000L, 4_000L, 4),
            SmsLogSyncEngine.SmsLogRow(5L, "+1555005", "failed", 5_000L, 5_000L, 5),
            SmsLogSyncEngine.SmsLogRow(6L, "+1555006", "queued", 6_000L, 6_000L, 6),
        )
        val ds = object : SmsLogSyncEngine.SmsLogDataSource {
            override fun hasPermission(): Boolean = true
            override fun queryMaxIdAndCount(): Pair<Long, Int> = 6L to rows.size
            override fun countUpToId(maxId: Long): Int = rows.count { it.id <= maxId }
            override fun queryRows(minExclusiveId: Long, limit: Int): List<SmsLogSyncEngine.SmsLogRow> {
                return rows.filter { it.id > minExclusiveId }.take(limit)
            }
        }
        val engine = SmsLogSyncEngine(ds)
        val ctrl = ArrayList<JSONObject>()
        val bulk = ArrayList<JSONObject>()

        engine.handleRequest(JSONObject().put("t", "smslog_req").put("v", ""), { ctrl.add(it); true }, { bulk.add(it); true })
        assertTrue(ctrl.isEmpty())
        assertEquals(1, bulk.size)
        val list = bulk[0].getJSONArray("list")
        assertEquals(2, list.length())
        assertEquals("1", list.getJSONObject(0).getString("id"))
        assertFalse(list.getJSONObject(0).getBoolean("out"))
        assertEquals("2", list.getJSONObject(1).getString("id"))
        assertTrue(list.getJSONObject(1).getBoolean("out"))
    }
}