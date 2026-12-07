package com.blebridge.android

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.ContentProviderOperation
import android.content.ContentUris
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.provider.CallLog
import android.provider.ContactsContract
import android.provider.Settings
import android.provider.Telephony
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.blebridge.android.ble.BleBridgeGattEngine
import com.blebridge.android.ble.BleGattBridgeServer
import com.blebridge.android.call.CallStateMonitor
import com.blebridge.android.crypto.LinkKeyManager
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import com.blebridge.android.shell.ShellAudioBridge
import com.blebridge.android.shell.ShellBinderProvider
import com.blebridge.android.sms.SmsBridgeManager
import com.blebridge.android.ui.MainActivity
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

enum class ConnectionStatus {
    SETUP,
    BT_OFF,
    UNPAIRED,
    WAITING,
    CONNECTING,
    CONNECTED,
}

data class DashboardSnapshot(
    val status: ConnectionStatus,
    val isPaired: Boolean,
    val connectedAddress: String?,
    val linkEncrypted: Boolean,
    val mtu: Int,
    val g0: Int,
    val ratePacingBps: Int,
    val fcEnabled: Boolean,
    val deflateEnabled: Boolean,
    val pendingSmsCount: Int,
    val inCall: Boolean,
    val iphoneName: String?,
    val iphoneModel: String?,
    val iphoneOs: String?,
)

interface CallBridgeDelegate {
    fun onDial(id: String, to: String, simSlot: Int, routeKind: Int)
    fun onAnswer(id: String, routeKind: Int)
    fun onHangup(id: String)
    fun onDtmf(digit: Char)
    fun getRingingEvent(): JSONObject? = null
    fun onServiceDestroy() {}
}

interface AudioBridgeDelegate {
    fun isAudioReady(): Pair<Boolean, String>
    fun onAudioRx(decryptedFrame: ByteArray)
    fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int)
    fun close()
}

interface BridgePrefsStore {
    fun getString(key: String, default: String? = null): String?
    fun putString(key: String, value: String)
    fun getInt(key: String, default: Int = 0): Int
    fun putInt(key: String, value: Int)
    fun getLong(key: String, default: Long = 0L): Long
    fun putLong(key: String, value: Long)
    fun getBoolean(key: String, default: Boolean = false): Boolean
    fun putBoolean(key: String, value: Boolean)
    fun remove(key: String)
}

interface SmsCommandPort {
    fun handleSendSms(msg: JSONObject)
    fun handleAck(msg: JSONObject)
    fun onSessionReady()
    fun onUnpaired()
}

interface SyncCommandPort {
    fun handleSmsLogReq(msg: JSONObject)
    fun handleContactsReq(msg: JSONObject)
    fun handleCallsReq(msg: JSONObject)
    fun handleAddContact(msg: JSONObject)
}

interface DeviceInfoPort {
    fun buildDevicePayload(): JSONObject
}

interface ReadySessionPort {
    fun onReadyFlags(fcEnabled: Boolean, deflateEnabled: Boolean)
    fun restorePersistedMtuIfUnset()
    fun requestHighPhyIfSupported(address: String)
    fun resetSessionAfterUnpair()
}

/**
 * Pure-JVM SMS history sync engine implementing version matching, incremental "add"
 * vs full "all" fallback, and 30-item / 12,000-body-char pagination on Ch 5 ("xb").
 */
class SmsLogSyncEngine(
    private val dataSource: SmsLogDataSource,
) {
    data class SmsLogRow(
        val id: Long,
        val address: String,
        val body: String,
        val dateMs: Long,
        val dateSentMs: Long,
        val type: Int,
    )

    interface SmsLogDataSource {
        fun hasPermission(): Boolean
        fun queryMaxIdAndCount(): Pair<Long, Int>
        fun countUpToId(maxId: Long): Int
        fun queryRows(minExclusiveId: Long, limit: Int): List<SmsLogRow>
    }

    fun handleRequest(
        msg: JSONObject,
        sendControl: (JSONObject) -> Boolean,
        sendBulk: (JSONObject) -> Boolean,
    ) {
        if (!dataSource.hasPermission()) {
            sendControl(
                JSONObject()
                    .put("t", "smslog_err")
                    .put("err", "no SMS permission on the bridge"),
            )
            return
        }

        val clientV = (msg.opt("v") as? String).orEmpty()
        val parts = if (clientV.isNotEmpty()) clientV.split(":") else emptyList()
        val prevMaxId = parts.getOrNull(0)?.toLongOrNull() ?: -1L
        val prevCount = parts.getOrNull(1)?.toIntOrNull() ?: -1
        val prevTier = parts.getOrNull(2)?.toIntOrNull() ?: 0
        val tier = (if (msg.has("tier")) msg.optInt("tier", prevTier) else prevTier).coerceIn(0, TIER_LIMITS.lastIndex)

        val (maxId, totalCount) = dataSource.queryMaxIdAndCount()
        val currentV = if (tier == 0) "$maxId:$totalCount" else "$maxId:$totalCount:$tier"
        if (clientV == currentV) {
            sendControl(JSONObject().put("t", "smslog_same").put("v", currentV))
            return
        }

        val canIncrementalAdd = prevMaxId in 1..maxId &&
            prevTier == tier &&
            prevCount >= 0 &&
            dataSource.countUpToId(prevMaxId) == prevCount

        val mode = if (canIncrementalAdd) "add" else "all"
        val limit = TIER_LIMITS[tier]
        val rows = if (canIncrementalAdd) {
            dataSource.queryRows(minExclusiveId = prevMaxId, limit = limit)
        } else {
            dataSource.queryRows(minExclusiveId = 0L, limit = limit)
        }.filter { it.type == 1 || it.type == 2 }

        val pages = paginate(rows)
        val pgs = pages.size
        for (pg in pages.indices) {
            val payload = JSONObject()
                .put("t", "smslog")
                .put("v", currentV)
                .put("pg", pg)
                .put("pgs", pgs)
                .put("mode", mode)
                .put("list", pages[pg])
            sendBulk(payload)
        }
    }

    private fun paginate(rows: List<SmsLogRow>): List<JSONArray> {
        if (rows.isEmpty()) {
            return listOf(JSONArray())
        }
        val pages = ArrayList<JSONArray>()
        var currentList = JSONArray()
        var currentBodyChars = 0

        for (row in rows) {
            val bodyLen = row.body.length
            if (currentList.length() > 0 &&
                (currentList.length() >= MAX_ITEMS_PER_PAGE || currentBodyChars + bodyLen > MAX_BODY_CHARS_PER_PAGE)
            ) {
                pages.add(currentList)
                currentList = JSONArray()
                currentBodyChars = 0
            }
            currentList.put(
                JSONObject()
                    .put("id", row.id.toString())
                    .put("num", row.address)
                    .put("body", row.body)
                    .put("ts", row.dateMs)
                    .put("sent", row.dateSentMs)
                    .put("out", row.type == 2),
            )
            currentBodyChars += bodyLen
        }
        if (currentList.length() > 0) {
            pages.add(currentList)
        }
        return pages
    }

    companion object {
        val TIER_LIMITS = intArrayOf(50, 150, 500)
        const val MAX_ITEMS_PER_PAGE = 30
        const val MAX_BODY_CHARS_PER_PAGE = 12_000
    }
}

/**
 * Pure-JVM Contacts sync engine implementing 16-hex SHA-256 versioning, 20-item
 * pagination, [number, label] tuple order, and pg==0 "me" profile attachment.
 */
class ContactsSyncEngine(
    private val dataSource: ContactsDataSource,
) {
    data class ContactRecord(
        val id: String,
        val name: String,
        val phones: List<Pair<String, String>>,
        val photoHash: String? = null,
    )

    data class ProfileRecord(
        val name: String,
        val phones: List<Pair<String, String>>,
        val photoHash: String? = null,
    )

    data class ContactsSnapshot(
        val contacts: List<ContactRecord>,
        val me: ProfileRecord?,
    )

    interface ContactsDataSource {
        fun hasReadPermission(): Boolean
        fun hasWritePermission(): Boolean
        fun loadSnapshot(): ContactsSnapshot
        fun addContact(name: String, phone: String): Boolean
    }

    fun handleContactsRequest(
        msg: JSONObject,
        sendControl: (JSONObject) -> Boolean,
        sendBulk: (JSONObject) -> Boolean,
    ) {
        if (!dataSource.hasReadPermission()) {
            sendControl(
                JSONObject()
                    .put("t", "contacts_err")
                    .put("err", "no contacts permission on the bridge"),
            )
            return
        }

        val snap = dataSource.loadSnapshot()
        val allContacts = JSONArray()
        for (c in snap.contacts) {
            val phonesArr = JSONArray()
            for ((num, label) in c.phones) {
                phonesArr.put(JSONArray().put(num).put(label))
            }
            val item = JSONObject()
                .put("id", c.id)
                .put("n", c.name)
                .put("p", phonesArr)
            if (!c.photoHash.isNullOrBlank()) {
                item.put("ph", c.photoHash)
            }
            allContacts.put(item)
        }

        val meObj = snap.me?.let { me ->
            val phonesArr = JSONArray()
            for ((num, label) in me.phones) {
                phonesArr.put(JSONArray().put(num).put(label))
            }
            val obj = JSONObject()
                .put("n", me.name)
                .put("p", phonesArr)
            if (!me.photoHash.isNullOrBlank()) {
                obj.put("ph", me.photoHash)
            }
            obj
        }

        val digestInput = (allContacts.toString() + (meObj?.toString() ?: "null")).toByteArray(Charsets.UTF_8)
        val version = sha256Hex16(digestInput)
        val clientV = (msg.opt("v") as? String).orEmpty()
        if (clientV == version) {
            sendControl(JSONObject().put("t", "contacts_same").put("v", version))
            return
        }

        val total = allContacts.length()
        val pgs = if (total == 0) 1 else (total + CONTACTS_PER_PAGE - 1) / CONTACTS_PER_PAGE
        for (pg in 0 until pgs) {
            val start = pg * CONTACTS_PER_PAGE
            val end = minOf(start + CONTACTS_PER_PAGE, total)
            val pageList = JSONArray()
            for (idx in start until end) {
                pageList.put(allContacts.getJSONObject(idx))
            }
            val payload = JSONObject()
                .put("t", "contacts")
                .put("v", version)
                .put("pg", pg)
                .put("pgs", pgs)
                .put("list", pageList)
            if (pg == 0 && meObj != null) {
                payload.put("me", meObj)
            }
            sendBulk(payload)
        }
    }

    fun handleAddContact(
        msg: JSONObject,
        sendControl: (JSONObject) -> Boolean,
    ) {
        val name = (msg.opt("name") as? String)?.trim().orEmpty()
        val phone = (msg.opt("to") as? String)?.trim().orEmpty()
        if (!dataSource.hasWritePermission() || name.isEmpty() || phone.isEmpty() ||
            !dataSource.addContact(name, phone)
        ) {
            sendControl(
                JSONObject()
                    .put("t", "contacts_err")
                    .put("err", "cannot add contact (permission or empty)"),
            )
        }
    }

    companion object {
        const val CONTACTS_PER_PAGE = 20

        fun sha256Hex16(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            val sb = StringBuilder(16)
            for (i in 0 until 8) {
                sb.append("%02x".format(digest[i]))
            }
            return sb.toString()
        }
    }
}

/**
 * Pure-JVM Call-Log sync engine implementing 16-hex SHA-256 versioning and 40-item pagination.
 */
class CallsSyncEngine(
    private val dataSource: CallsDataSource,
) {
    data class CallLogRow(
        val id: String,
        val number: String,
        val type: Int,
        val dateMs: Long,
        val durationSec: Long,
        val name: String?,
    )

    interface CallsDataSource {
        fun hasPermission(): Boolean
        fun queryCalls(limit: Int): List<CallLogRow>
    }

    fun handleCallsRequest(
        msg: JSONObject,
        sendControl: (JSONObject) -> Boolean,
        sendBulk: (JSONObject) -> Boolean,
    ) {
        if (!dataSource.hasPermission()) {
            sendControl(
                JSONObject()
                    .put("t", "calls_err")
                    .put("err", "no call-log permission on the bridge"),
            )
            return
        }

        val tier = msg.optInt("tier", 0).coerceIn(0, TIER_LIMITS.lastIndex)
        val rows = dataSource.queryCalls(TIER_LIMITS[tier])
        val allCalls = JSONArray()
        for (row in rows) {
            val obj = JSONObject()
                .put("id", row.id)
                .put("num", row.number)
                .put("type", row.type)
                .put("ts", row.dateMs)
                .put("dur", row.durationSec)
            if (!row.name.isNullOrBlank()) {
                obj.put("name", row.name)
            }
            allCalls.put(obj)
        }

        val version = ContactsSyncEngine.sha256Hex16(allCalls.toString().toByteArray(Charsets.UTF_8))
        val clientV = (msg.opt("v") as? String).orEmpty()
        if (clientV == version) {
            sendControl(JSONObject().put("t", "calls_same").put("v", version))
            return
        }

        val total = allCalls.length()
        val pgs = if (total == 0) 1 else (total + CALLS_PER_PAGE - 1) / CALLS_PER_PAGE
        for (pg in 0 until pgs) {
            val start = pg * CALLS_PER_PAGE
            val end = minOf(start + CALLS_PER_PAGE, total)
            val pageList = JSONArray()
            for (idx in start until end) {
                pageList.put(allCalls.getJSONObject(idx))
            }
            val payload = JSONObject()
                .put("t", "calls")
                .put("v", version)
                .put("pg", pg)
                .put("pgs", pgs)
                .put("list", pageList)
            sendBulk(payload)
        }
    }

    companion object {
        val TIER_LIMITS = intArrayOf(100, 250, 500)
        const val CALLS_PER_PAGE = 40
    }
}

/**
 * Pure-JVM control message router for decrypted Channel 1 JSON messages.
 * Zero android.* imports.
 */
class BridgeControlRouter(
    private val linkKeyManager: LinkKeyManager,
    private val prefs: BridgePrefsStore,
    private val sendControl: (JSONObject) -> Boolean,
    private val smsPort: SmsCommandPort,
    private val syncPort: SyncCommandPort,
    private val deviceInfoPort: DeviceInfoPort,
    private val readyPort: ReadySessionPort,
    private val getCallDelegate: () -> CallBridgeDelegate?,
    private val getAudioDelegate: () -> AudioBridgeDelegate?,
    private val onStateChanged: () -> Unit = {},
) {
    fun handleDecryptedMessage(address: String, msg: JSONObject) {
        when (msg.optString("t")) {
            "ready" -> handleReady(address, msg)
            "ping" -> {
                val pong = JSONObject().put("t", "pong")
                if (msg.has("ts")) {
                    pong.put("ts", msg.opt("ts"))
                }
                sendControl(pong)
            }
            "device" -> {
                val model = (msg.opt("model") as? String).orEmpty()
                val name = (msg.opt("name") as? String).orEmpty()
                val os = (msg.opt("os") as? String).orEmpty()
                if (model.isNotEmpty()) prefs.putString(KEY_IPHONE_MODEL, model)
                if (name.isNotEmpty()) prefs.putString(KEY_IPHONE_NAME, name)
                if (os.isNotEmpty()) prefs.putString(KEY_IPHONE_OS, os)
                onStateChanged()
            }
            "unpaired" -> {
                linkKeyManager.forget(notifyPhone = false)
                smsPort.onUnpaired()
                clearPeerMetadataPrefs(prefs)
                readyPort.resetSessionAfterUnpair()
                onStateChanged()
            }
            "send_sms" -> smsPort.handleSendSms(msg)
            "ack" -> smsPort.handleAck(msg)
            "smslog_req" -> syncPort.handleSmsLogReq(msg)
            "contacts_req" -> syncPort.handleContactsReq(msg)
            "calls_req" -> syncPort.handleCallsReq(msg)
            "add_contact" -> syncPort.handleAddContact(msg)
            "dial" -> {
                val id = (msg.opt("id") as? String).orEmpty()
                val to = (msg.opt("to") as? String).orEmpty()
                val sim = msg.optInt("sim", -1)
                val rk = msg.optInt("rk", 0)
                val delegate = getCallDelegate()
                if (delegate != null) {
                    delegate.onDial(id, to, sim, rk)
                } else {
                    sendControl(
                        JSONObject()
                            .put("t", "call_failed")
                            .put("id", id)
                            .put("err", "call bridge not ready"),
                    )
                }
            }
            "answer" -> {
                val id = (msg.opt("id") as? String).orEmpty()
                val rk = msg.optInt("rk", 0)
                getCallDelegate()?.onAnswer(id, rk)
            }
            "hangup" -> {
                val id = (msg.opt("id") as? String).orEmpty()
                getCallDelegate()?.onHangup(id)
            }
            "dtmf" -> {
                val d = (msg.opt("d") as? String).orEmpty()
                val ch = d.firstOrNull()
                if (ch != null) {
                    getCallDelegate()?.onDtmf(ch)
                }
            }
            else -> {
                // Ignore unsupported or unknown control messages
            }
        }
    }

    private fun handleReady(address: String, msg: JSONObject) {
        if (msg.optInt("ha", 0) == 1 && !prefs.getBoolean(KEY_IPHONE_ASKS_HEARD, false)) {
            prefs.putBoolean(KEY_IPHONE_ASKS_HEARD, true)
        }
        val fcEnabled = msg.optInt("fc", 0) == 1
        val deflateEnabled = msg.optInt("z", 0) == 1
        readyPort.restorePersistedMtuIfUnset()
        readyPort.onReadyFlags(fcEnabled = fcEnabled, deflateEnabled = deflateEnabled)
        readyPort.requestHighPhyIfSupported(address)

        val (audioOk, audioErr) = getAudioDelegate()?.isAudioReady() ?: (false to "audio bridge initializing")
        sendControl(
            JSONObject()
                .put("t", "status")
                .put("audio", audioOk)
                .put("err", audioErr),
        )
        sendControl(deviceInfoPort.buildDevicePayload())
        smsPort.onSessionReady()

        val ringing = getCallDelegate()?.getRingingEvent()
        if (ringing != null) {
            sendControl(ringing)
        }
        onStateChanged()
    }

    companion object {
        const val KEY_LAST_SEEN = "last_seen"
        const val KEY_IPHONE_MODEL = "iphone_model"
        const val KEY_IPHONE_NAME = "iphone_name"
        const val KEY_IPHONE_OS = "iphone_os"
        const val KEY_LINK_MTU = "link_mtu"
        const val KEY_IPHONE_ASKS_HEARD = "iphone_asks_heard"

        fun clearPeerMetadataPrefs(prefs: BridgePrefsStore) {
            prefs.remove(KEY_LAST_SEEN)
            prefs.remove(KEY_IPHONE_MODEL)
            prefs.remove(KEY_IPHONE_NAME)
            prefs.remove(KEY_IPHONE_OS)
            prefs.remove(KEY_LINK_MTU)
        }

        fun computeConnectionStatus(
            hasRequiredBlePermissions: Boolean,
            bluetoothEnabled: Boolean,
            isPaired: Boolean,
            hasSubscribers: Boolean,
            sessionVerified: Boolean,
        ): ConnectionStatus {
            return when {
                !hasRequiredBlePermissions -> ConnectionStatus.SETUP
                !bluetoothEnabled -> ConnectionStatus.BT_OFF
                !isPaired -> ConnectionStatus.UNPAIRED
                sessionVerified && hasSubscribers -> ConnectionStatus.CONNECTED
                hasSubscribers -> ConnectionStatus.CONNECTING
                else -> ConnectionStatus.WAITING
            }
        }
    }
}

/**
 * Android Foreground Service hosting the BLE GATT Server, SMS Bridge, ContentObservers,
 * and M4 Call/Audio delegate interfaces.
 */
class BridgeService : Service() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var syncThread: HandlerThread
    private lateinit var syncHandler: Handler

    private lateinit var linkKeyManager: LinkKeyManager
    private lateinit var prefsStore: SharedPrefsBridgeStore
    private lateinit var gattServer: BleGattBridgeServer
    private lateinit var smsBridgeManager: SmsBridgeManager
    private lateinit var smsLogSyncEngine: SmsLogSyncEngine
    private lateinit var contactsSyncEngine: ContactsSyncEngine
    private lateinit var callsSyncEngine: CallsSyncEngine
    private lateinit var router: BridgeControlRouter

    private var wakeLock: PowerManager.WakeLock? = null

    @Volatile
    private var stoppedEarly = false

    @Volatile
    private var callActive = false

    @Volatile
    private var callDelegate: CallBridgeDelegate? = null

    @Volatile
    private var audioDelegate: AudioBridgeDelegate? = null
    private var shellAttachListener: ((com.blebridge.android.shell.IShellAudioBridge?) -> Unit)? = null

    @Volatile
    private var lastBatteryLevel: Int = -1

    @Volatile
    private var lastBatteryCharging: Boolean = false

    @Volatile
    private var wasSessionVerified: Boolean = false

    private val unpairGeneration = AtomicInteger(0)
    private var unpairCleanupRunnable: Runnable? = null

    private val btStateReceiverRegistered = AtomicBoolean(false)
    private val batteryReceiverRegistered = AtomicBoolean(false)
    private val subListenerRegistered = AtomicBoolean(false)
    private val contactsObserverRegistered = AtomicBoolean(false)
    private val callsObserverRegistered = AtomicBoolean(false)

    private val contactsChangedRunnable = Runnable {
        CrashGuard.runGuarded(TAG, "contactsChangedRunnable") {
            sendControl(JSONObject().put("t", "contacts_changed"))
        }
    }
    private val callsChangedRunnable = Runnable {
        CrashGuard.runGuarded(TAG, "callsChangedRunnable") {
            sendControl(JSONObject().put("t", "calls_changed"))
        }
    }

    private val contactsObserver by lazy {
        object : ContentObserver(syncHandler) {
            override fun onChange(selfChange: Boolean) {
                CrashGuard.runGuarded(TAG, "contactsObserver.onChange") {
                    syncHandler.removeCallbacks(contactsChangedRunnable)
                    syncHandler.postDelayed(contactsChangedRunnable, CONTACTS_OBSERVER_DEBOUNCE_MS)
                }
            }
        }
    }

    private val callsObserver by lazy {
        object : ContentObserver(syncHandler) {
            override fun onChange(selfChange: Boolean) {
                CrashGuard.runGuarded(TAG, "callsObserver.onChange") {
                    syncHandler.removeCallbacks(callsChangedRunnable)
                    syncHandler.postDelayed(callsChangedRunnable, CALLS_OBSERVER_DEBOUNCE_MS)
                }
            }
        }
    }

    private val btStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            CrashGuard.runGuarded(TAG, "btStateReceiver.onReceive") {
                if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return@runGuarded
                val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                when (state) {
                    BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_TURNING_OFF -> {
                        BridgeLogStore.i(TAG, "Bluetooth state turning off ($state); stopping GATT server")
                        gattServer.stop()
                        notifyStatusChanged()
                    }
                    BluetoothAdapter.STATE_ON -> {
                        BridgeLogStore.i(TAG, "Bluetooth state ON; starting GATT server and refreshing advertising")
                        gattServer.start()
                        gattServer.refreshAdvertising()
                        notifyStatusChanged()
                    }
                }
            }
        }
    }

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            CrashGuard.runGuarded(TAG, "batteryReceiver.onReceive") {
                if (intent?.action != Intent.ACTION_BATTERY_CHANGED) return@runGuarded
                val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
                val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100).coerceAtLeast(1)
                val pct = if (level >= 0) (level * 100) / scale else -1
                val plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0)
                val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
                val charging = plugged != 0 ||
                    status == BatteryManager.BATTERY_STATUS_CHARGING ||
                    status == BatteryManager.BATTERY_STATUS_FULL

                val changed = (lastBatteryLevel < 0) ||
                    (charging != lastBatteryCharging) ||
                    (pct >= 0 && kotlin.math.abs(pct - lastBatteryLevel) >= 5)
                lastBatteryLevel = pct
                lastBatteryCharging = charging
                if (changed && gattServer.engine.sessionVerified) {
                    sendControl(buildDevicePayloadInternal())
                }
            }
        }
    }

    private val subscriptionsChangedListener by lazy {
        object : SubscriptionManager.OnSubscriptionsChangedListener() {
            override fun onSubscriptionsChanged() {
                CrashGuard.runGuarded(TAG, "subscriptionsChangedListener.onSubscriptionsChanged") {
                    if (gattServer.engine.sessionVerified) {
                        BridgeLogStore.d(TAG, "Subscriptions changed; sending updated device payload")
                        sendControl(buildDevicePayloadInternal())
                    }
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        BridgeLogStore.init(this)
        BridgeLogStore.i(TAG, "BridgeService onCreate")
        ensureBridgeNotificationChannel()
        val hasBlePerms = hasRequiredBlePermissions(this)
        val initialNotif = buildForegroundNotification(
            if (hasBlePerms) getString(R.string.bridge_status_idle) else "Permissions required",
        )
        try {
            val fgType = resolveForegroundServiceType(hasBlePerms, Build.VERSION.SDK_INT)
            startForeground(
                NOTIFICATION_ID,
                initialNotif,
                fgType,
            )
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "BridgeService startForeground failed (hasBlePerms=$hasBlePerms)", t)
            stoppedEarly = true
            CrashGuard.runGuarded(TAG, "onCreate.stopForegroundOnError") {
                stopForeground(STOP_FOREGROUND_REMOVE)
            }
            stopSelf()
            return
        }

        if (!hasBlePerms) {
            BridgeLogStore.w(TAG, "Required BLE permissions missing; stopping BridgeService early")
            stoppedEarly = true
            CrashGuard.runGuarded(TAG, "onCreate.stopForegroundMissingPerms") {
                stopForeground(STOP_FOREGROUND_REMOVE)
            }
            stopSelf()
            return
        }

        val initialized = CrashGuard.runGuarded(TAG, "onCreate.initialize", fallback = false) {
            instance = this
            syncThread = HandlerThread("blebridge-sync").apply { start() }
            syncHandler = Handler(syncThread.looper)

            linkKeyManager = LinkKeyManager(this)
            prefsStore = SharedPrefsBridgeStore(getSharedPreferences(PREFS_BRIDGE, Context.MODE_PRIVATE))

            initSyncEngines()
            initGattAndRouter()
            initSmsBridge()
            initCallAndAudioBridges()
            registerSystemListeners()

            gattServer.start()
            notifyStatusChanged()
            true
        }
        if (!initialized) {
            stoppedEarly = true
            if (instance === this) {
                instance = null
            }
            CrashGuard.runGuarded(TAG, "onCreate.stopSelfOnInitFailure") {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (stoppedEarly) {
            BridgeLogStore.d(TAG, "onStartCommand ignored after early stop (action=${intent?.action ?: "null"})")
            return START_NOT_STICKY
        }
        return CrashGuard.runGuarded(TAG, "onStartCommand", fallback = START_STICKY) {
            when (intent?.action) {
                ACTION_STOP -> {
                    BridgeLogStore.i(TAG, "BridgeService stopping via ACTION_STOP")
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    START_NOT_STICKY
                }
                ACTION_REFRESH_ADV -> {
                    BridgeLogStore.d(TAG, "BridgeService refreshing advertising")
                    gattServer.refreshAdvertising()
                    notifyStatusChanged()
                    START_STICKY
                }
                else -> START_STICKY
            }
        }
    }

    override fun onDestroy() {
        try {
            if (stoppedEarly) {
                BridgeLogStore.d(TAG, "BridgeService onDestroy after early stop")
                return
            }
            CrashGuard.runGuarded(TAG, "onDestroy") {
                BridgeLogStore.i(TAG, "BridgeService onDestroy")
                instance = null
                setCallActive(false)
                unregisterSystemListeners()

                if (::smsBridgeManager.isInitialized) {
                    CrashGuard.runGuarded(TAG, "onDestroy.smsBridgeManager") { smsBridgeManager.unregister() }
                }
                if (::gattServer.isInitialized) {
                    CrashGuard.runGuarded(TAG, "onDestroy.gattServer") { gattServer.stop() }
                }
                CrashGuard.runGuarded(TAG, "onDestroy.callDelegate") { callDelegate?.onServiceDestroy() }
                CrashGuard.runGuarded(TAG, "onDestroy.audioDelegate") { audioDelegate?.close() }
                shellAttachListener?.let { listener ->
                    CrashGuard.runGuarded(TAG, "onDestroy.removeAttachListener") {
                        ShellBinderProvider.removeAttachListener(listener)
                    }
                }
                shellAttachListener = null

                if (::syncHandler.isInitialized) {
                    syncHandler.removeCallbacksAndMessages(null)
                }
                if (::syncThread.isInitialized) {
                    syncThread.quitSafely()
                }
                mainHandler.removeCallbacksAndMessages(null)
                unpairCleanupRunnable = null
                getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
                val finalStatus = computeCurrentStatus()
                for (listener in statusListeners) {
                    CrashGuard.runGuarded(TAG, "onDestroy.statusListener") {
                        listener(finalStatus)
                    }
                }
            }
        } finally {
            super.onDestroy()
        }
    }

    fun sendControl(msg: JSONObject): Boolean {
        if (!::gattServer.isInitialized) return false
        return gattServer.engine.sendControl(msg)
    }

    fun sendBulk(msg: JSONObject): Boolean {
        if (!::gattServer.isInitialized) return false
        return gattServer.engine.sendBulk(msg)
    }

    fun sendAudioPayload(plaintext: ByteArray, batchCount: Int = 1): Boolean {
        if (!::gattServer.isInitialized) return false
        return gattServer.engine.sendAudioPayload(plaintext, batchCount)
    }

    fun isCallActive(): Boolean = callActive

    fun setCallActive(active: Boolean) {
        callActive = active
        if (::gattServer.isInitialized) {
            gattServer.engine.setCallActive(active)
        }
        if (active) {
            acquireCallWakeLock()
        } else {
            releaseCallWakeLock()
        }
    }

    fun setCallBridgeDelegate(delegate: CallBridgeDelegate?) {
        callDelegate = delegate
    }

    fun setAudioBridgeDelegate(delegate: AudioBridgeDelegate?) {
        audioDelegate = delegate
    }

    fun openQrPairing(): String {
        val qr = linkKeyManager.openQrPairing()
        if (::gattServer.isInitialized) {
            gattServer.refreshAdvertising()
        }
        notifyStatusChanged()
        return qr
    }

    fun unpair(notifyPhone: Boolean = true) {
        val gen = unpairGeneration.incrementAndGet()
        unpairCleanupRunnable?.let { mainHandler.removeCallbacks(it) }
        unpairCleanupRunnable = null

        val notified = notifyPhone &&
            ::gattServer.isInitialized &&
            gattServer.engine.sendUnpairedNoticeAndForget {
                linkKeyManager.clearForgotten()
                mainHandler.postDelayed({
                    finishUnpairTransportCleanup(gen)
                }, UNPAIR_SENT_DISCONNECT_DELAY_MS)
            }

        linkKeyManager.forget(notifyPhone = notifyPhone)
        completeLocalUnpairStateCleanup()

        if (notified) {
            val fallback = Runnable {
                finishUnpairTransportCleanup(gen)
            }
            unpairCleanupRunnable = fallback
            mainHandler.postDelayed(fallback, UNPAIR_FALLBACK_TIMEOUT_MS)
        } else {
            finishUnpairTransportCleanup(gen)
        }
    }

    private fun completeLocalUnpairStateCleanup() {
        wasSessionVerified = false
        if (::smsBridgeManager.isInitialized) {
            smsBridgeManager.onUnpaired()
        }
        if (::prefsStore.isInitialized) {
            BridgeControlRouter.clearPeerMetadataPrefs(prefsStore)
        }
        notifyStatusChanged()
    }

    private fun finishUnpairTransportCleanup(gen: Int) {
        if (unpairGeneration.get() != gen || (::linkKeyManager.isInitialized && linkKeyManager.isPaired())) {
            return
        }
        unpairCleanupRunnable?.let { mainHandler.removeCallbacks(it) }
        unpairCleanupRunnable = null
        if (::gattServer.isInitialized) {
            gattServer.engine.tearDownActiveSession(clearQueues = true)
            gattServer.refreshAdvertising()
        }
        notifyStatusChanged()
    }

    fun lookupContactName(number: String): String? {
        if (number.isBlank()) return null
        if (checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) {
            return null
        }
        val uri = Uri.withAppendedPath(
            ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
            Uri.encode(number),
        )
        return try {
            contentResolver.query(
                uri,
                arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    cursor.getString(0)?.takeIf { it.isNotBlank() }
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    fun getDashboardSnapshot(): DashboardSnapshot {
        val status = computeCurrentStatus()
        val eng = if (::gattServer.isInitialized) gattServer.engine else null
        return DashboardSnapshot(
            status = status,
            isPaired = if (::linkKeyManager.isInitialized) linkKeyManager.isPaired() else false,
            connectedAddress = eng?.activeAddress,
            linkEncrypted = eng?.sessionVerified == true,
            mtu = eng?.mtu ?: 0,
            g0 = eng?.g0 ?: 182,
            ratePacingBps = eng?.ratePacingBps ?: 0,
            fcEnabled = eng?.fcEnabled ?: false,
            deflateEnabled = eng?.zDeflateEnabled ?: false,
            pendingSmsCount = if (::smsBridgeManager.isInitialized) smsBridgeManager.pendingCount() else 0,
            inCall = callActive,
            iphoneName = if (::prefsStore.isInitialized) prefsStore.getString(BridgeControlRouter.KEY_IPHONE_NAME) else null,
            iphoneModel = if (::prefsStore.isInitialized) prefsStore.getString(BridgeControlRouter.KEY_IPHONE_MODEL) else null,
            iphoneOs = if (::prefsStore.isInitialized) prefsStore.getString(BridgeControlRouter.KEY_IPHONE_OS) else null,
        )
    }

    private fun computeCurrentStatus(): ConnectionStatus {
        val btMgr = getSystemService(BluetoothManager::class.java)
        val btOn = btMgr?.adapter?.isEnabled == true
        val paired = if (::linkKeyManager.isInitialized) linkKeyManager.isPaired() else false
        val eng = if (::gattServer.isInitialized) gattServer.engine else null
        return BridgeControlRouter.computeConnectionStatus(
            hasRequiredBlePermissions = hasRequiredBlePermissions(this),
            bluetoothEnabled = btOn,
            isPaired = paired,
            hasSubscribers = eng?.hasControlSubscribers() == true,
            sessionVerified = eng?.sessionVerified == true,
        )
    }

    private fun initSyncEngines() {
        val smsDataSource = object : SmsLogSyncEngine.SmsLogDataSource {
            override fun hasPermission(): Boolean =
                checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED

            override fun queryMaxIdAndCount(): Pair<Long, Int> {
                var maxId = 0L
                var count = 0
                try {
                    contentResolver.query(
                        Telephony.Sms.CONTENT_URI,
                        arrayOf("_id"),
                        "type IN (1, 2)",
                        null,
                        "_id DESC",
                    )?.use { cursor ->
                        count = cursor.count
                        if (cursor.moveToFirst()) {
                            maxId = cursor.getLong(0)
                        }
                    }
                } catch (_: Exception) {
                }
                return maxId to count
            }

            override fun countUpToId(maxId: Long): Int {
                return try {
                    contentResolver.query(
                        Telephony.Sms.CONTENT_URI,
                        arrayOf("_id"),
                        "type IN (1, 2) AND _id <= ?",
                        arrayOf(maxId.toString()),
                        null,
                    )?.use { it.count } ?: 0
                } catch (_: Exception) {
                    0
                }
            }

            override fun queryRows(minExclusiveId: Long, limit: Int): List<SmsLogSyncEngine.SmsLogRow> {
                val out = ArrayList<SmsLogSyncEngine.SmsLogRow>()
                val sel = if (minExclusiveId > 0L) "type IN (1, 2) AND _id > ?" else "type IN (1, 2)"
                val args = if (minExclusiveId > 0L) arrayOf(minExclusiveId.toString()) else null
                try {
                    contentResolver.query(
                        Telephony.Sms.CONTENT_URI,
                        arrayOf("_id", "address", "body", "date", "date_sent", "type"),
                        sel,
                        args,
                        "date DESC",
                    )?.use { cursor ->
                        while (cursor.moveToNext() && out.size < limit) {
                            out.add(
                                SmsLogSyncEngine.SmsLogRow(
                                    id = cursor.getLong(0),
                                    address = cursor.getString(1).orEmpty(),
                                    body = cursor.getString(2).orEmpty(),
                                    dateMs = cursor.getLong(3),
                                    dateSentMs = cursor.getLong(4),
                                    type = cursor.getInt(5),
                                ),
                            )
                        }
                    }
                } catch (_: Exception) {
                }
                return out
            }
        }
        smsLogSyncEngine = SmsLogSyncEngine(smsDataSource)

        val contactsDataSource = object : ContactsSyncEngine.ContactsDataSource {
            override fun hasReadPermission(): Boolean =
                checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED

            override fun hasWritePermission(): Boolean =
                checkSelfPermission(Manifest.permission.WRITE_CONTACTS) == PackageManager.PERMISSION_GRANTED

            override fun loadSnapshot(): ContactsSyncEngine.ContactsSnapshot {
                val map = LinkedHashMap<String, Pair<String, MutableList<Pair<String, String>>>>()
                val seenDigits = HashMap<String, MutableSet<String>>()
                val hasPhotoIds = HashSet<String>()
                try {
                    contentResolver.query(
                        ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                        arrayOf("contact_id", "display_name", "data1", "data2", "data3", "photo_id"),
                        null,
                        null,
                        "display_name ASC",
                    )?.use { cursor ->
                        while (cursor.moveToNext()) {
                            val cid = cursor.getLong(0).toString()
                            val rawNum = cursor.getString(2)?.trim().orEmpty()
                            if (rawNum.isEmpty()) continue
                            val name = cursor.getString(1)?.takeIf { it.isNotBlank() } ?: rawNum
                            val label = mapPhoneLabel(cursor.getInt(3), cursor.getString(4))
                            val digits = rawNum.filter { it.isDigit() }.takeLast(10)
                            val bucket = seenDigits.getOrPut(cid) { LinkedHashSet() }
                            if (digits.isEmpty() || bucket.add(digits)) {
                                val entry = map.getOrPut(cid) { name to ArrayList() }
                                entry.second.add(rawNum to label)
                                if (!cursor.isNull(5) && cursor.getLong(5) > 0L) {
                                    hasPhotoIds.add(cid)
                                }
                            }
                        }
                    }
                } catch (_: Exception) {
                }

                val records = map.entries.map { (cid, pair) ->
                    ContactsSyncEngine.ContactRecord(
                        id = cid,
                        name = pair.first,
                        phones = pair.second,
                        photoHash = if (hasPhotoIds.contains(cid)) computeContactPhotoHash(cid.toLongOrNull()) else null,
                    )
                }
                val me = loadProfileRecord()
                return ContactsSyncEngine.ContactsSnapshot(contacts = records, me = me)
            }

            override fun addContact(name: String, phone: String): Boolean {
                return try {
                    val ops = ArrayList<ContentProviderOperation>().apply {
                        add(
                            ContentProviderOperation.newInsert(ContactsContract.RawContacts.CONTENT_URI)
                                .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, null)
                                .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, null)
                                .build(),
                        )
                        add(
                            ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                                .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                                .withValue(
                                    ContactsContract.Data.MIMETYPE,
                                    ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE,
                                )
                                .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, name)
                                .build(),
                        )
                        add(
                            ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                                .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                                .withValue(
                                    ContactsContract.Data.MIMETYPE,
                                    ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE,
                                )
                                .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, phone)
                                .withValue(
                                    ContactsContract.CommonDataKinds.Phone.TYPE,
                                    ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE,
                                )
                                .build(),
                        )
                    }
                    contentResolver.applyBatch(ContactsContract.AUTHORITY, ops)
                    true
                } catch (_: Exception) {
                    false
                }
            }
        }
        contactsSyncEngine = ContactsSyncEngine(contactsDataSource)

        val callsDataSource = object : CallsSyncEngine.CallsDataSource {
            override fun hasPermission(): Boolean =
                checkSelfPermission(Manifest.permission.READ_CALL_LOG) == PackageManager.PERMISSION_GRANTED

            override fun queryCalls(limit: Int): List<CallsSyncEngine.CallLogRow> {
                val out = ArrayList<CallsSyncEngine.CallLogRow>()
                try {
                    contentResolver.query(
                        CallLog.Calls.CONTENT_URI,
                        arrayOf(
                            CallLog.Calls._ID,
                            CallLog.Calls.NUMBER,
                            CallLog.Calls.TYPE,
                            CallLog.Calls.DATE,
                            CallLog.Calls.DURATION,
                            CallLog.Calls.CACHED_NAME,
                        ),
                        null,
                        null,
                        "${CallLog.Calls.DATE} DESC",
                    )?.use { cursor ->
                        while (cursor.moveToNext() && out.size < limit) {
                            out.add(
                                CallsSyncEngine.CallLogRow(
                                    id = cursor.getLong(0).toString(),
                                    number = cursor.getString(1).orEmpty(),
                                    type = cursor.getInt(2),
                                    dateMs = cursor.getLong(3),
                                    durationSec = cursor.getLong(4),
                                    name = cursor.getString(5),
                                ),
                            )
                        }
                    }
                } catch (_: Exception) {
                }
                return out
            }
        }
        callsSyncEngine = CallsSyncEngine(callsDataSource)
    }

    private fun initGattAndRouter() {
        val smsPort = object : SmsCommandPort {
            override fun handleSendSms(msg: JSONObject) {
                smsBridgeManager.handleSendSmsCommand(msg)
            }

            override fun handleAck(msg: JSONObject) {
                smsBridgeManager.handleAckCommand(msg)
            }

            override fun onSessionReady() {
                smsBridgeManager.onSessionReady()
            }

            override fun onUnpaired() {
                smsBridgeManager.onUnpaired()
            }
        }

        val syncPort = object : SyncCommandPort {
            override fun handleSmsLogReq(msg: JSONObject) {
                syncHandler.post {
                    CrashGuard.runGuarded(TAG, "sync.smsLogReq") {
                        smsLogSyncEngine.handleRequest(msg, ::sendControl, ::sendBulk)
                    }
                }
            }

            override fun handleContactsReq(msg: JSONObject) {
                syncHandler.post {
                    CrashGuard.runGuarded(TAG, "sync.contactsReq") {
                        contactsSyncEngine.handleContactsRequest(msg, ::sendControl, ::sendBulk)
                    }
                }
            }

            override fun handleCallsReq(msg: JSONObject) {
                syncHandler.post {
                    CrashGuard.runGuarded(TAG, "sync.callsReq") {
                        callsSyncEngine.handleCallsRequest(msg, ::sendControl, ::sendBulk)
                    }
                }
            }

            override fun handleAddContact(msg: JSONObject) {
                syncHandler.post {
                    CrashGuard.runGuarded(TAG, "sync.addContact") {
                        contactsSyncEngine.handleAddContact(msg, ::sendControl)
                    }
                }
            }
        }

        val deviceInfoPort = object : DeviceInfoPort {
            override fun buildDevicePayload(): JSONObject = buildDevicePayloadInternal()
        }

        lateinit var localGattServer: BleGattBridgeServer

        val readyPort = object : ReadySessionPort {
            override fun onReadyFlags(fcEnabled: Boolean, deflateEnabled: Boolean) {
                localGattServer.engine.resetFlowControl()
                localGattServer.engine.fcEnabled = fcEnabled
                localGattServer.engine.zDeflateEnabled = deflateEnabled
            }

            override fun restorePersistedMtuIfUnset() {
                localGattServer.engine.restoreMtuIfUnset()
            }

            override fun requestHighPhyIfSupported(address: String) {
                localGattServer.engine.requestHighPhyIfSupported(address)
            }

            override fun resetSessionAfterUnpair() {
                localGattServer.engine.tearDownActiveSession(clearQueues = true)
                localGattServer.refreshAdvertising()
            }
        }

        router = BridgeControlRouter(
            linkKeyManager = linkKeyManager,
            prefs = prefsStore,
            sendControl = ::sendControl,
            smsPort = smsPort,
            syncPort = syncPort,
            deviceInfoPort = deviceInfoPort,
            readyPort = readyPort,
            getCallDelegate = { callDelegate },
            getAudioDelegate = { audioDelegate },
            onStateChanged = { notifyStatusChanged() },
        )

        val engineCallbacks = object : BleBridgeGattEngine.EngineCallbacks {
            override fun onEncryptedControlMessage(address: String, msg: JSONObject) {
                router.handleDecryptedMessage(address, msg)
            }

            override fun onAudioRxFrame(plaintext: ByteArray) {
                audioDelegate?.onAudioRx(plaintext)
            }

            override fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int) {
                audioDelegate?.onVoiceQualityTelemetry(metric0, metric1, routeKind)
            }

            override fun onPeerReplaced() {
                smsBridgeManager.onUnpaired()
                BridgeControlRouter.clearPeerMetadataPrefs(prefsStore)
                notifyStatusChanged()
            }

            override fun onLinkStateChanged() {
                if (::gattServer.isInitialized) {
                    val verified = gattServer.engine.sessionVerified
                    if (verified) {
                        wasSessionVerified = true
                        prefsStore.putLong(BridgeControlRouter.KEY_LAST_SEEN, System.currentTimeMillis())
                    } else if (wasSessionVerified) {
                        wasSessionVerified = false
                        if (linkKeyManager.isPaired()) {
                            prefsStore.putLong(BridgeControlRouter.KEY_LAST_SEEN, System.currentTimeMillis())
                        } else {
                            prefsStore.remove(BridgeControlRouter.KEY_LAST_SEEN)
                        }
                    }
                }
                notifyStatusChanged()
            }

            override fun onUnpairedNoticeSent() {
                BridgeControlRouter.clearPeerMetadataPrefs(prefsStore)
                smsBridgeManager.onUnpaired()
                notifyStatusChanged()
            }

            override fun onPersistMtu(mtu: Int) {
                prefsStore.putInt(BridgeControlRouter.KEY_LINK_MTU, mtu)
            }

            override fun readPersistedMtu(): Int = prefsStore.getInt(BridgeControlRouter.KEY_LINK_MTU, 0)
        }

        localGattServer = BleGattBridgeServer(this, linkKeyManager, engineCallbacks)
        gattServer = localGattServer
    }

    private fun initSmsBridge() {
        smsBridgeManager = SmsBridgeManager(
            context = this,
            sendControl = ::sendControl,
            lookupContactName = ::lookupContactName,
            observerHandler = syncHandler,
        )
        smsBridgeManager.register()
    }

    private fun initCallAndAudioBridges() {
        val shellAudio = ShellAudioBridge(this)
        setAudioBridgeDelegate(shellAudio)
        val callMonitor = CallStateMonitor(this) { active, _ ->
            if (active) {
                shellAudio.startCallAudio()
            } else {
                shellAudio.close()
            }
            notifyStatusChanged()
        }
        setCallBridgeDelegate(callMonitor)
        val listener: (com.blebridge.android.shell.IShellAudioBridge?) -> Unit = {
            notifyStatusChanged()
        }
        shellAttachListener = listener
        ShellBinderProvider.addAttachListener(listener)
    }

    @SuppressLint("MissingPermission")
    private fun registerSystemListeners() {
        CrashGuard.runGuarded(TAG, "registerSystemListeners.btStateReceiver") {
            ContextCompat.registerReceiver(
                this,
                btStateReceiver,
                IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            btStateReceiverRegistered.set(true)
        }

        CrashGuard.runGuarded(TAG, "registerSystemListeners.batteryReceiver") {
            ContextCompat.registerReceiver(
                this,
                batteryReceiver,
                IntentFilter(Intent.ACTION_BATTERY_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            batteryReceiverRegistered.set(true)
        }

        CrashGuard.runGuarded(TAG, "registerSystemListeners.subscriptions") {
            val subMgr = getSystemService(SubscriptionManager::class.java)
            subMgr?.addOnSubscriptionsChangedListener(mainExecutor, subscriptionsChangedListener)
            subListenerRegistered.set(true)
        }

        if (checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED) {
            CrashGuard.runGuarded(TAG, "registerSystemListeners.contactsObserver") {
                contentResolver.registerContentObserver(ContactsContract.Contacts.CONTENT_URI, true, contactsObserver)
                contentResolver.registerContentObserver(ContactsContract.Profile.CONTENT_URI, true, contactsObserver)
                contactsObserverRegistered.set(true)
            }
        }
        if (checkSelfPermission(Manifest.permission.READ_CALL_LOG) == PackageManager.PERMISSION_GRANTED) {
            CrashGuard.runGuarded(TAG, "registerSystemListeners.callsObserver") {
                contentResolver.registerContentObserver(CallLog.Calls.CONTENT_URI, true, callsObserver)
                callsObserverRegistered.set(true)
            }
        }
    }

    private fun unregisterSystemListeners() {
        if (btStateReceiverRegistered.compareAndSet(true, false)) {
            CrashGuard.runGuarded(TAG, "unregisterSystemListeners.btStateReceiver") {
                unregisterReceiver(btStateReceiver)
            }
        }
        if (batteryReceiverRegistered.compareAndSet(true, false)) {
            CrashGuard.runGuarded(TAG, "unregisterSystemListeners.batteryReceiver") {
                unregisterReceiver(batteryReceiver)
            }
        }
        if (subListenerRegistered.compareAndSet(true, false)) {
            CrashGuard.runGuarded(TAG, "unregisterSystemListeners.subscriptions") {
                getSystemService(SubscriptionManager::class.java)
                    ?.removeOnSubscriptionsChangedListener(subscriptionsChangedListener)
            }
        }
        if (contactsObserverRegistered.compareAndSet(true, false)) {
            CrashGuard.runGuarded(TAG, "unregisterSystemListeners.contactsObserver") {
                contentResolver.unregisterContentObserver(contactsObserver)
            }
        }
        if (callsObserverRegistered.compareAndSet(true, false)) {
            CrashGuard.runGuarded(TAG, "unregisterSystemListeners.callsObserver") {
                contentResolver.unregisterContentObserver(callsObserver)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun buildDevicePayloadInternal(): JSONObject {
        val deviceName = try {
            Settings.Global.getString(contentResolver, "device_name")
        } catch (_: Throwable) {
            null
        }?.takeIf { it.isNotBlank() } ?: Build.MODEL

        val manufacturer = Build.MANUFACTURER.orEmpty()
        val model = if (Build.MODEL.startsWith(manufacturer, ignoreCase = true) || manufacturer.isEmpty()) {
            Build.MODEL
        } else {
            val cap = manufacturer.replaceFirstChar {
                if (it.isLowerCase()) it.titlecase(Locale.ROOT) else it.toString()
            }
            "$cap ${Build.MODEL}"
        }

        val telMgr = getSystemService(TelephonyManager::class.java)
        val carrier = try {
            telMgr?.networkOperatorName.orEmpty()
        } catch (_: Throwable) {
            ""
        }
        val cc = try {
            val simIso = telMgr?.simCountryIso.orEmpty().uppercase(Locale.ROOT)
            simIso.ifEmpty { telMgr?.networkCountryIso.orEmpty().uppercase(Locale.ROOT) }
        } catch (_: Throwable) {
            ""
        }

        val batteryMgr = getSystemService(BatteryManager::class.java)
        val battery = if (lastBatteryLevel >= 0) {
            lastBatteryLevel
        } else {
            batteryMgr?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
        }
        val charging = if (lastBatteryLevel >= 0) {
            lastBatteryCharging
        } else {
            batteryMgr?.isCharging == true
        }

        val sims = JSONArray()
        try {
            val subMgr = getSystemService(SubscriptionManager::class.java)
            if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED) {
                val activeList = subMgr?.activeSubscriptionInfoList.orEmpty()
                    .filter { it.simSlotIndex >= 0 }
                    .sortedBy { it.simSlotIndex }
                for (info in activeList) {
                    val simNum = if (checkSelfPermission(Manifest.permission.READ_PHONE_NUMBERS) == PackageManager.PERMISSION_GRANTED) {
                        try {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                subMgr?.getPhoneNumber(info.subscriptionId)
                            } else {
                                @Suppress("DEPRECATION")
                                info.number
                            }
                        } catch (_: Throwable) {
                            ""
                        }.orEmpty()
                    } else {
                        ""
                    }
                    val simName = info.carrierName?.toString()?.takeIf { it.isNotBlank() }
                        ?: info.displayName?.toString().orEmpty()
                    sims.put(
                        JSONObject()
                            .put("slot", info.simSlotIndex)
                            .put("name", simName)
                            .put("num", simNum),
                    )
                }
            }
        } catch (_: Throwable) {
        }

        return JSONObject()
            .put("t", "device")
            .put("name", deviceName)
            .put("model", model)
            .put("os", "Android ${Build.VERSION.RELEASE}")
            .put("carrier", carrier)
            .put("battery", battery)
            .put("charging", charging)
            .put("sims", sims)
            .put("cc", cc)
            .put("fc", 1)
            .put("ks", 1)
            .put("sd", 1)
            .put("ans", 1)
            .put("z", 1)
            .put("off", JSONArray())
    }

    private fun computeContactPhotoHash(contactId: Long?): String? {
        if (contactId == null) return null
        val uri = ContentUris.withAppendedId(ContactsContract.Contacts.CONTENT_URI, contactId)
        return try {
            ContactsContract.Contacts.openContactPhotoInputStream(contentResolver, uri, false)?.use { stream ->
                val bytes = stream.readBytes()
                if (bytes.isEmpty()) null else ContactsSyncEngine.sha256Hex16(bytes)
            }
        } catch (_: Exception) {
            null
        }
    }

    @SuppressLint("MissingPermission")
    private fun loadProfileRecord(): ContactsSyncEngine.ProfileRecord? {
        val displayName = try {
            contentResolver.query(
                ContactsContract.Profile.CONTENT_URI,
                arrayOf("display_name"),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        } catch (_: Exception) {
            null
        }

        val myPhones = ArrayList<Pair<String, String>>()
        if (checkSelfPermission(Manifest.permission.READ_PHONE_NUMBERS) == PackageManager.PERMISSION_GRANTED) {
            try {
                val subMgr = getSystemService(SubscriptionManager::class.java)
                val list = subMgr?.activeSubscriptionInfoList.orEmpty()
                for (info in list) {
                    val number = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        subMgr?.getPhoneNumber(info.subscriptionId)
                    } else {
                        @Suppress("DEPRECATION")
                        info.number
                    }
                    if (!number.isNullOrBlank()) {
                        myPhones.add(number to "SIM ${info.simSlotIndex + 1}")
                    }
                }
            } catch (_: Throwable) {
            }
        }
        if (displayName.isNullOrBlank() && myPhones.isEmpty()) {
            return null
        }
        val photoHash = try {
            ContactsContract.Contacts.openContactPhotoInputStream(
                contentResolver,
                ContactsContract.Profile.CONTENT_URI,
                false,
            )?.use { stream ->
                val bytes = stream.readBytes()
                if (bytes.isEmpty()) null else ContactsSyncEngine.sha256Hex16(bytes)
            }
        } catch (_: Exception) {
            null
        }
        return ContactsSyncEngine.ProfileRecord(
            name = displayName.orEmpty(),
            phones = myPhones,
            photoHash = photoHash,
        )
    }

    private fun mapPhoneLabel(type: Int, customLabel: String?): String {
        return when (type) {
            ContactsContract.CommonDataKinds.Phone.TYPE_CUSTOM -> customLabel?.takeIf { it.isNotBlank() } ?: "Other"
            ContactsContract.CommonDataKinds.Phone.TYPE_HOME -> "Home"
            ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE -> "Mobile"
            ContactsContract.CommonDataKinds.Phone.TYPE_WORK -> "Work"
            else -> "Other"
        }
    }

    private fun acquireCallWakeLock() {
        val pm = getSystemService(PowerManager::class.java) ?: return
        val lock = wakeLock ?: pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "blebridge:call").apply {
            setReferenceCounted(false)
        }.also {
            wakeLock = it
        }
        if (!lock.isHeld) {
            lock.acquire(6 * 60 * 60 * 1000L)
        }
    }

    private fun releaseCallWakeLock() {
        val lock = wakeLock ?: return
        if (lock.isHeld) {
            try {
                lock.release()
            } catch (_: RuntimeException) {
            }
        }
    }

    private fun ensureBridgeNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(NOTIFICATION_CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "BLE Bridge Service",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildForegroundNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    private fun notifyStatusChanged() {
        val status = computeCurrentStatus()
        val notifMgr = getSystemService(NotificationManager::class.java)
        val statusText = when (status) {
            ConnectionStatus.SETUP -> "Permissions required"
            ConnectionStatus.BT_OFF -> "Bluetooth is off"
            ConnectionStatus.UNPAIRED -> "Not paired — scan QR to pair"
            ConnectionStatus.WAITING -> "Waiting for paired iPhone"
            ConnectionStatus.CONNECTING -> "Establishing encrypted session"
            ConnectionStatus.CONNECTED -> "Encrypted BLE link active"
        }
        try {
            notifMgr?.notify(NOTIFICATION_ID, buildForegroundNotification(statusText))
        } catch (t: SecurityException) {
            BridgeLogStore.w(TAG, "Notification update rejected (POST_NOTIFICATIONS missing)", t)
        }
        mainHandler.post {
            for (listener in statusListeners) {
                CrashGuard.runGuarded(TAG, "notifyStatusChanged.listener") {
                    listener(status)
                }
            }
        }
    }

    private class SharedPrefsBridgeStore(
        private val sp: SharedPreferences,
    ) : BridgePrefsStore {
        override fun getString(key: String, default: String?): String? = sp.getString(key, default)
        override fun putString(key: String, value: String) { sp.edit().putString(key, value).apply() }
        override fun getInt(key: String, default: Int): Int = sp.getInt(key, default)
        override fun putInt(key: String, value: Int) { sp.edit().putInt(key, value).apply() }
        override fun getLong(key: String, default: Long): Long = sp.getLong(key, default)
        override fun putLong(key: String, value: Long) { sp.edit().putLong(key, value).apply() }
        override fun getBoolean(key: String, default: Boolean): Boolean = sp.getBoolean(key, default)
        override fun putBoolean(key: String, value: Boolean) { sp.edit().putBoolean(key, value).apply() }
        override fun remove(key: String) { sp.edit().remove(key).apply() }
    }

    companion object {
        private const val TAG = "BridgeService"
        const val ACTION_STOP = "com.blebridge.android.ACTION_STOP"
        const val ACTION_REFRESH_ADV = "com.blebridge.android.ACTION_REFRESH_ADV"
        const val NOTIFICATION_CHANNEL_ID = "bridge"
        const val NOTIFICATION_ID = 1
        const val PREFS_BRIDGE = "bridge_state"
        const val CONTACTS_OBSERVER_DEBOUNCE_MS = 5_000L
        const val CALLS_OBSERVER_DEBOUNCE_MS = 6_000L
        const val UNPAIR_SENT_DISCONNECT_DELAY_MS = 300L
        const val UNPAIR_FALLBACK_TIMEOUT_MS = 1_200L

        internal fun resolveForegroundServiceType(hasBlePerms: Boolean, sdkInt: Int): Int {
            return if (!hasBlePerms && sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            }
        }

        @Volatile
        var instance: BridgeService? = null
            private set

        private val statusListeners = CopyOnWriteArraySet<(ConnectionStatus) -> Unit>()

        fun addStatusListener(listener: (ConnectionStatus) -> Unit) {
            statusListeners.add(listener)
        }

        fun removeStatusListener(listener: (ConnectionStatus) -> Unit) {
            statusListeners.remove(listener)
        }

        fun hasRequiredBlePermissions(context: Context): Boolean {
            return context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) ==
                PackageManager.PERMISSION_GRANTED &&
                context.checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE) ==
                PackageManager.PERMISSION_GRANTED
        }

        fun getConnectionStatus(context: Context): ConnectionStatus {
            val running = instance
            if (running != null) {
                return running.computeCurrentStatus()
            }
            val btOn = context.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true
            val paired = LinkKeyManager(context).isPaired()
            return BridgeControlRouter.computeConnectionStatus(
                hasRequiredBlePermissions = hasRequiredBlePermissions(context),
                bluetoothEnabled = btOn,
                isPaired = paired,
                hasSubscribers = false,
                sessionVerified = false,
            )
        }

        fun start(context: Context) {
            context.startForegroundService(Intent(context, BridgeService::class.java))
        }

        fun stop(context: Context) {
            context.startService(
                Intent(context, BridgeService::class.java).apply { action = ACTION_STOP },
            )
        }
    }
}
