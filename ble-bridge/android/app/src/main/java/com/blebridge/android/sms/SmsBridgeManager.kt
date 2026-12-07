package com.blebridge.android.sms

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Telephony
import android.telephony.SmsManager
import android.telephony.SubscriptionManager
import androidx.core.content.ContextCompat
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure-JVM offline SMS queue backed by pending-sms.json with atomic writes,
 * corrupt-JSON recovery, and max-6 in-flight throttling. Zero android.* imports.
 */
class SmsQueueStore(
    private val pendingFile: File,
    private val maxInFlight: Int = DEFAULT_MAX_IN_FLIGHT,
    private val maxPending: Int = DEFAULT_MAX_PENDING,
    private val secureRandom: SecureRandom = SecureRandom(),
) {
    private val pending = LinkedHashMap<String, JSONObject>()
    private val inFlightIds = LinkedHashSet<String>()

    init {
        require(maxInFlight > 0) { "maxInFlight must be positive" }
        require(maxPending > 0) { "maxPending must be positive" }
        loadFromDisk()
    }

    @Synchronized
    fun enqueueIncoming(smsJson: JSONObject): Boolean {
        val id = (smsJson.opt("id") as? String)?.takeIf { it.isNotBlank() } ?: return false
        if (pending.containsKey(id)) {
            return false
        }
        while (pending.size >= maxPending) {
            val oldestKey = pending.keys.firstOrNull() ?: break
            pending.remove(oldestKey)
            inFlightIds.remove(oldestKey)
        }
        pending[id] = JSONObject(smsJson.toString())
        persistLocked()
        return true
    }

    @Synchronized
    fun drainInflight(): List<JSONObject> {
        inFlightIds.retainAll(pending.keys)
        if (inFlightIds.size >= maxInFlight || pending.isEmpty()) {
            return emptyList()
        }
        val batch = ArrayList<JSONObject>()
        for ((id, msg) in pending) {
            if (inFlightIds.size >= maxInFlight) break
            if (!inFlightIds.contains(id)) {
                inFlightIds.add(id)
                batch.add(JSONObject(msg.toString()))
            }
        }
        return batch
    }

    @Synchronized
    fun ack(id: String): List<JSONObject> {
        if (id.isBlank()) return emptyList()
        val removed = pending.remove(id) != null
        inFlightIds.remove(id)
        if (removed) {
            persistLocked()
        }
        return drainInflight()
    }

    @Synchronized
    fun resetInflightAndDrain(): List<JSONObject> {
        inFlightIds.clear()
        return drainInflight()
    }

    @Synchronized
    fun releaseInflight(id: String) {
        if (id.isNotBlank()) {
            inFlightIds.remove(id)
        }
    }

    @Synchronized
    fun clearAll() {
        pending.clear()
        inFlightIds.clear()
        persistLocked()
    }

    @Synchronized
    fun pendingCount(): Int = pending.size

    @Synchronized
    fun inFlightCount(): Int = inFlightIds.size

    @Synchronized
    fun snapshotPending(): List<JSONObject> = pending.values.map { JSONObject(it.toString()) }

    private fun loadFromDisk() {
        pending.clear()
        inFlightIds.clear()
        if (!pendingFile.isFile) return
        try {
            val raw = pendingFile.readText(Charsets.UTF_8)
            if (raw.isBlank()) return
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val id = (obj.opt("id") as? String)?.takeIf { it.isNotBlank() } ?: continue
                pending[id] = obj
                if (pending.size >= maxPending) break
            }
        } catch (e: Exception) {
            BridgeLogStore.w("SmsQueueStore", "Corrupt pending SMS file; resetting queue", e)
            pending.clear()
            inFlightIds.clear()
        }
    }

    private fun persistLocked() {
        CrashGuard.runGuarded("SmsQueueStore", "persistLocked") {
            val parent = pendingFile.parentFile
            if (parent != null && !parent.exists()) {
                parent.mkdirs()
            }
            val arr = JSONArray()
            for (obj in pending.values) {
                arr.put(obj)
            }
            val data = arr.toString().toByteArray(Charsets.UTF_8)
            writeAtomic(pendingFile, data, secureRandom)
        }
    }

    companion object {
        const val PENDING_FILE_NAME = "pending-sms.json"
        const val DEFAULT_MAX_IN_FLIGHT = 6
        const val DEFAULT_MAX_PENDING = 500

        fun writeAtomic(target: File, data: ByteArray, random: SecureRandom = SecureRandom()) {
            val dir = target.parentFile ?: File(".")
            if (!dir.exists()) {
                dir.mkdirs()
            }
            val tmp = File(dir, "${target.name}.tmp.${random.nextInt() and 0x7fffffff}")
            try {
                FileOutputStream(tmp).use { fos ->
                    fos.write(data)
                    fos.flush()
                    fos.fd.sync()
                }
                try {
                    Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
            } finally {
                if (tmp.exists()) {
                    tmp.delete()
                }
            }
        }
    }
}

/**
 * Pure-JVM outbound SMS idempotency, multipart callback aggregation, and bounded
 * result cache (capped at 100 entries; "sending" is kept only in memory).
 */
class SmsOutboundTracker(
    private val maxEntries: Int = DEFAULT_MAX_CACHE_ENTRIES,
    initialResultsJson: String = "{}",
    private val persistResults: (String) -> Unit = {},
) {
    enum class SendDecision {
        SEND_NOW,
        IGNORE_IN_FLIGHT,
        REPLY_ALREADY_OK,
    }

    private data class MultipartState(
        val totalParts: Int,
        var completed: Int = 0,
        var firstError: String? = null,
    )

    private val resultsMap = LinkedHashMap<String, String>()
    private val inFlightParts = LinkedHashMap<String, MultipartState>()

    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
        try {
            if (initialResultsJson.isNotBlank()) {
                val obj = JSONObject(initialResultsJson)
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    val v = obj.opt(key) as? String ?: continue
                    if (v != STATUS_SENDING) {
                        resultsMap[key] = v
                    }
                }
                trimToCapLocked()
            }
        } catch (e: Exception) {
            BridgeLogStore.w("SmsOutboundTracker", "Corrupt outbound SMS results JSON; resetting cache", e)
            resultsMap.clear()
        }
    }

    @Synchronized
    fun beginSend(id: String): SendDecision {
        when (resultsMap[id]) {
            STATUS_SENDING -> return SendDecision.IGNORE_IN_FLIGHT
            STATUS_OK -> return SendDecision.REPLY_ALREADY_OK
        }
        resultsMap.remove(id)
        resultsMap[id] = STATUS_SENDING
        trimToCapLocked()
        return SendDecision.SEND_NOW
    }

    @Synchronized
    fun registerParts(id: String, totalParts: Int) {
        inFlightParts[id] = MultipartState(totalParts = maxOf(1, totalParts))
    }

    @Synchronized
    fun onPartResult(id: String, resultCode: Int): JSONObject? {
        val state = inFlightParts[id] ?: return null
        val err = mapResultCodeToError(resultCode)
        state.completed++
        if (err != null && state.firstError == null) {
            state.firstError = err
        }
        if (state.completed < state.totalParts) {
            return null
        }
        inFlightParts.remove(id)
        val finalErr = state.firstError
        val ok = (finalErr == null)
        resultsMap.remove(id)
        resultsMap[id] = if (ok) STATUS_OK else finalErr!!
        trimToCapLocked()
        persistLocked()
        return buildSmsStatus(id, ok, finalErr)
    }

    @Synchronized
    fun failImmediately(id: String, err: String): JSONObject {
        inFlightParts.remove(id)
        resultsMap.remove(id)
        resultsMap[id] = err
        trimToCapLocked()
        persistLocked()
        return buildSmsStatus(id, ok = false, err = err)
    }

    @Synchronized
    fun clearAll() {
        inFlightParts.clear()
        resultsMap.clear()
        persistLocked()
    }

    @Synchronized
    fun snapshotResults(): Map<String, String> = LinkedHashMap(resultsMap)

    @Synchronized
    fun snapshotPersistedResults(): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for ((k, v) in resultsMap) {
            if (v != STATUS_SENDING) {
                out[k] = v
            }
        }
        return out
    }

    private fun trimToCapLocked() {
        while (resultsMap.size > maxEntries) {
            val nonSendingKey = resultsMap.entries.firstOrNull { it.value != STATUS_SENDING }?.key
            val evictKey = nonSendingKey ?: resultsMap.keys.firstOrNull() ?: break
            resultsMap.remove(evictKey)
        }
    }

    private fun persistLocked() {
        val obj = JSONObject()
        for ((k, v) in resultsMap) {
            if (v != STATUS_SENDING) {
                obj.put(k, v)
            }
        }
        CrashGuard.runGuarded("SmsOutboundTracker", "persistResults") {
            persistResults(obj.toString())
        }
    }

    companion object {
        const val DEFAULT_MAX_CACHE_ENTRIES = 100
        const val STATUS_SENDING = "sending"
        const val STATUS_OK = "ok"
        const val ANDROID_RESULT_OK = -1
        const val ERR_CODE_GENERIC_FAILURE = 1
        const val ERR_CODE_RADIO_OFF = 2
        const val ERR_CODE_NULL_PDU = 3
        const val ERR_CODE_NO_SERVICE = 4

        fun mapResultCodeToError(resultCode: Int): String? {
            if (resultCode == ANDROID_RESULT_OK) return null
            return when (resultCode) {
                ERR_CODE_GENERIC_FAILURE -> "generic failure"
                ERR_CODE_RADIO_OFF -> "radio off"
                ERR_CODE_NULL_PDU -> "null PDU"
                ERR_CODE_NO_SERVICE -> "no service"
                else -> "error $resultCode"
            }
        }

        fun buildSmsStatus(id: String, ok: Boolean, err: String? = null): JSONObject {
            val msg = JSONObject()
                .put("t", "sms_status")
                .put("id", id)
                .put("ok", ok)
            if (!ok && err != null) {
                msg.put("err", err)
            }
            return msg
        }
    }
}

data class IncomingSmsPart(
    val address: String?,
    val body: String?,
    val timestampMs: Long,
)

/**
 * Pure-JVM PDU assembly and duplicate-broadcast window filter.
 */
object IncomingSmsExtractor {
    fun assembleIncomingSms(
        parts: List<IncomingSmsPart>,
        slotIndex: Int,
        contactName: String?,
        id: String = UUID.randomUUID().toString(),
    ): JSONObject? {
        if (parts.isEmpty()) return null
        val sb = StringBuilder()
        for (part in parts) {
            sb.append(part.body ?: "")
        }
        val from = parts[0].address?.takeIf { it.isNotBlank() } ?: "?"
        val ts = parts[0].timestampMs
        val obj = JSONObject()
            .put("t", "sms")
            .put("id", id)
            .put("from", from)
            .put("body", sb.toString())
            .put("ts", ts)
            .put("sim", slotIndex)
        if (!contactName.isNullOrBlank()) {
            obj.put("name", contactName)
        }
        return obj
    }
}

class SmsIncomingDeduplicator(
    private val windowMs: Long = DEFAULT_DEDUP_WINDOW_MS,
    private val maxEntries: Int = DEFAULT_MAX_DEDUP_ENTRIES,
) {
    private val recent = LinkedHashMap<Pair<String, String>, Long>()

    @Synchronized
    fun shouldAccept(from: String, body: String, nowMs: Long): Boolean {
        val iter = recent.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (nowMs - entry.value > windowMs || nowMs < entry.value) {
                iter.remove()
            }
        }
        val key = from to body
        val prev = recent[key]
        if (prev != null && (nowMs - prev) <= windowMs) {
            return false
        }
        while (recent.size >= maxEntries) {
            val oldest = recent.keys.firstOrNull() ?: break
            recent.remove(oldest)
        }
        recent[key] = nowMs
        return true
    }

    @Synchronized
    fun clear() {
        recent.clear()
    }

    companion object {
        const val DEFAULT_DEDUP_WINDOW_MS = 15_000L
        const val DEFAULT_MAX_DEDUP_ENTRIES = 64
    }
}

/**
 * Platform abstraction for dual-SIM & multipart SMS sending so [SmsBridgeCore]
 * can be thoroughly unit-tested on the pure JVM.
 */
interface SmsManagerGateway {
    fun resolveSubscriptionId(slotIndex: Int): Int?
    fun divideMessage(body: String, subId: Int? = null): List<String>
    fun sendMultipart(
        id: String,
        to: String,
        parts: List<String>,
        subId: Int?,
        action: String,
    )
}

/**
 * Pure-JVM SMS bridge coordinator combining queue persistence, inbound deduplication,
 * outbound idempotency, and dual-SIM multipart tracking.
 */
class SmsBridgeCore(
    val queueStore: SmsQueueStore,
    val outboundTracker: SmsOutboundTracker,
    private val gateway: SmsManagerGateway,
    private val sendControl: (JSONObject) -> Boolean,
    private val lookupContactName: (String) -> String?,
    private val deduplicator: SmsIncomingDeduplicator = SmsIncomingDeduplicator(),
    private val wallClock: () -> Long = { System.currentTimeMillis() },
) {
    private val queueLock = Any()

    fun handleIncomingParts(
        parts: List<IncomingSmsPart>,
        slotIndex: Int,
        idOverride: String? = null,
    ): JSONObject? {
        if (parts.isEmpty()) return null
        val from = parts[0].address?.takeIf { it.isNotBlank() } ?: "?"
        val body = buildString {
            for (part in parts) {
                append(part.body ?: "")
            }
        }
        val nowMs = wallClock()
        if (!deduplicator.shouldAccept(from, body, nowMs)) {
            return null
        }
        val name = CrashGuard.runGuarded("SmsBridgeCore", "lookupContactName", fallback = null) {
            lookupContactName(from)
        }
        val smsJson = IncomingSmsExtractor.assembleIncomingSms(
            parts = parts,
            slotIndex = slotIndex,
            contactName = name,
            id = idOverride ?: UUID.randomUUID().toString(),
        ) ?: return null
        synchronized(queueLock) {
            if (queueStore.enqueueIncoming(smsJson)) {
                dispatchInflightBatchLocked(queueStore.drainInflight())
            }
        }
        return smsJson
    }

    fun handleSendSmsCommand(msg: JSONObject) {
        val id = (msg.opt("id") as? String)?.trim().orEmpty()
        val to = (msg.opt("to") as? String)?.trim().orEmpty()
        val body = (msg.opt("body") as? String).orEmpty()
        val sim = msg.optInt("sim", -1)

        if (id.isEmpty()) return
        if (to.isEmpty()) {
            CrashGuard.runGuarded("SmsBridgeCore", "sendControl(emptyDest)") {
                sendControl(outboundTracker.failImmediately(id, "empty destination"))
            }
            return
        }

        when (outboundTracker.beginSend(id)) {
            SmsOutboundTracker.SendDecision.IGNORE_IN_FLIGHT -> return
            SmsOutboundTracker.SendDecision.REPLY_ALREADY_OK -> {
                CrashGuard.runGuarded("SmsBridgeCore", "sendControl(alreadyOk)") {
                    sendControl(SmsOutboundTracker.buildSmsStatus(id, ok = true, err = null))
                }
                return
            }
            SmsOutboundTracker.SendDecision.SEND_NOW -> Unit
        }

        try {
            val subId = if (sim >= 0) gateway.resolveSubscriptionId(sim) else null
            val divided = gateway.divideMessage(body, subId)
            val parts = if (divided.isEmpty()) listOf(body) else divided
            outboundTracker.registerParts(id, parts.size)
            gateway.sendMultipart(id, to, parts, subId, ACTION_SMS_SENT_VALUE)
        } catch (t: Throwable) {
            BridgeLogStore.e("SmsBridgeCore", "Outbound SMS dispatch failed id=$id", t)
            val err = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
            CrashGuard.runGuarded("SmsBridgeCore", "sendControl(sms_status)") {
                sendControl(outboundTracker.failImmediately(id, err))
            }
        }
    }

    fun handleSentResult(id: String?, resultCode: Int) {
        if (id.isNullOrBlank()) return
        val statusMsg = outboundTracker.onPartResult(id, resultCode) ?: return
        CrashGuard.runGuarded("SmsBridgeCore", "sendControl(sentResult)") {
            sendControl(statusMsg)
        }
    }

    fun handleAckCommand(msg: JSONObject) {
        CrashGuard.runGuarded("SmsBridgeCore", "handleAckCommand") {
            val type = msg.opt("t") as? String
            if (type != null && type != TYPE_ACK) return@runGuarded
            val id = (msg.opt("id") as? String).orEmpty()
            if (id.isBlank()) return@runGuarded
            synchronized(queueLock) {
                dispatchInflightBatchLocked(queueStore.ack(id))
            }
        }
    }

    fun onSessionReady() {
        CrashGuard.runGuarded("SmsBridgeCore", "onSessionReady") {
            synchronized(queueLock) {
                dispatchInflightBatchLocked(queueStore.resetInflightAndDrain())
            }
        }
    }

    fun onUnpaired() {
        CrashGuard.runGuarded("SmsBridgeCore", "onUnpaired") {
            synchronized(queueLock) {
                queueStore.clearAll()
                outboundTracker.clearAll()
                deduplicator.clear()
            }
        }
    }

    private fun dispatchInflightBatchLocked(batch: List<JSONObject>) {
        for (sms in batch) {
            val sent = CrashGuard.runGuarded("SmsBridgeCore", "sendControl(dispatch)", fallback = false) {
                sendControl(sms)
            }
            if (!sent) {
                val id = (sms.opt("id") as? String).orEmpty()
                if (id.isNotEmpty()) {
                    queueStore.releaseInflight(id)
                }
            }
        }
    }

    companion object {
        const val ACTION_SMS_SENT_VALUE = "com.blebridge.android.SMS_SENT"
        const val TYPE_ACK = "ack"
    }
}

/**
 * Android Telephony SmsManager & SubscriptionManager implementation of [SmsManagerGateway].
 */
class AndroidSmsGateway(
    private val context: Context,
) : SmsManagerGateway {
    private val nextRequestCode = AtomicInteger(1)

    @SuppressLint("MissingPermission")
    override fun resolveSubscriptionId(slotIndex: Int): Int? {
        return CrashGuard.runGuarded(TAG, "resolveSubscriptionId", fallback = null) {
            if (slotIndex < 0) return@runGuarded null
            if (context.checkSelfPermission(Manifest.permission.READ_PHONE_STATE) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                return@runGuarded null
            }
            val subMgr = context.getSystemService(SubscriptionManager::class.java) ?: return@runGuarded null
            val list = try {
                subMgr.activeSubscriptionInfoList
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "Failed to query activeSubscriptionInfoList", t)
                null
            } ?: return@runGuarded null
            list.firstOrNull { it.simSlotIndex == slotIndex }?.subscriptionId
        }
    }

    override fun divideMessage(body: String, subId: Int?): List<String> {
        return CrashGuard.runGuarded(TAG, "divideMessage", fallback = listOf(body)) {
            val baseMgr = context.getSystemService(SmsManager::class.java) ?: return@runGuarded listOf(body)
            val smsMgr = if (subId != null) baseMgr.createForSubscriptionId(subId) else baseMgr
            val parts = smsMgr.divideMessage(body)
            if (parts.isNullOrEmpty()) listOf(body) else parts
        }
    }

    override fun sendMultipart(
        id: String,
        to: String,
        parts: List<String>,
        subId: Int?,
        action: String,
    ) {
        try {
            val baseMgr = context.getSystemService(SmsManager::class.java)
                ?: throw IllegalStateException("SmsManager unavailable")
            val smsMgr = if (subId != null) baseMgr.createForSubscriptionId(subId) else baseMgr
            val arrayParts = ArrayList<String>(parts)
            val sentIntents = ArrayList<PendingIntent>(arrayParts.size)
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            for (idx in arrayParts.indices) {
                val intent = Intent(action)
                    .setPackage(context.packageName)
                    .putExtra("id", id)
                val requestCode = nextRequestCode.getAndIncrement() and 0x7fffffff
                sentIntents.add(PendingIntent.getBroadcast(context, requestCode, intent, flags))
            }
            smsMgr.sendMultipartTextMessage(to, null, arrayParts, sentIntents, null)
        } catch (t: Throwable) {
            BridgeLogStore.e(TAG, "sendMultipart failed id=$id parts=${parts.size}", t)
            throw t
        }
    }

    companion object {
        private const val TAG = "AndroidSmsGateway"
    }
}

/**
 * Android SMS Bridge manager: registers SMS_RECEIVED & SMS_SENT receivers, debounced
 * Telephony.Sms.CONTENT_URI ContentObserver, and delegates all state to [SmsBridgeCore].
 */
class SmsBridgeManager(
    private val context: Context,
    private val sendControl: (JSONObject) -> Boolean,
    private val lookupContactName: (String) -> String?,
    private val observerHandler: Handler = Handler(Looper.getMainLooper()),
    filesDir: File = context.filesDir,
) {
    private val prefs = context.getSharedPreferences(PREFS_SMS_OUT, Context.MODE_PRIVATE)
    private val queueStore = SmsQueueStore(File(filesDir, SmsQueueStore.PENDING_FILE_NAME))
    private val outboundTracker = SmsOutboundTracker(
        maxEntries = SmsOutboundTracker.DEFAULT_MAX_CACHE_ENTRIES,
        initialResultsJson = CrashGuard.runGuarded(TAG, "readSmsOutPrefs", fallback = "{}") {
            prefs.getString(KEY_RESULTS, "{}") ?: "{}"
        },
        persistResults = { json ->
            CrashGuard.runGuarded(TAG, "persistSmsOutPrefs") {
                prefs.edit().putString(KEY_RESULTS, json).apply()
            }
        },
    )
    private val gateway = AndroidSmsGateway(context)

    val core: SmsBridgeCore = SmsBridgeCore(
        queueStore = queueStore,
        outboundTracker = outboundTracker,
        gateway = gateway,
        sendControl = sendControl,
        lookupContactName = lookupContactName,
    )

    private var registeredReceivedReceiver = false
    private var registeredSentReceiver = false
    private var registeredObserver = false

    private val smsLogChangedRunnable = Runnable {
        CrashGuard.runGuarded(TAG, "smsLogChangedRunnable") {
            sendControl(JSONObject().put("t", "smslog_changed"))
        }
    }

    private val smsObserver = object : ContentObserver(observerHandler) {
        override fun onChange(selfChange: Boolean) {
            CrashGuard.runGuarded(TAG, "smsObserver.onChange") {
                observerHandler.removeCallbacks(smsLogChangedRunnable)
                observerHandler.postDelayed(smsLogChangedRunnable, SMS_OBSERVER_DEBOUNCE_MS)
            }
        }
    }

    private val smsReceivedReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            CrashGuard.runGuarded(TAG, "smsReceivedReceiver.onReceive") {
                if (intent?.action == Telephony.Sms.Intents.SMS_RECEIVED_ACTION) {
                    handleIncomingBroadcast(intent)
                }
            }
        }
    }

    private val smsSentReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            CrashGuard.runGuarded(TAG, "smsSentReceiver.onReceive") {
                if (intent?.action == ACTION_SMS_SENT) {
                    val id = intent.getStringExtra("id")
                    val mappedResultCode = mapAndroidSentResult(resultCode)
                    BridgeLogStore.d(TAG, "SMS sent callback id=$id mappedCode=$mappedResultCode")
                    core.handleSentResult(id, mappedResultCode)
                }
            }
        }
    }

    fun register() {
        if (!registeredReceivedReceiver) {
            CrashGuard.runGuarded(TAG, "register.smsReceivedReceiver") {
                val receivedFilter = IntentFilter(Telephony.Sms.Intents.SMS_RECEIVED_ACTION).apply {
                    priority = 999
                }
                ContextCompat.registerReceiver(
                    context,
                    smsReceivedReceiver,
                    receivedFilter,
                    ContextCompat.RECEIVER_EXPORTED,
                )
                registeredReceivedReceiver = true
            }
        }
        if (!registeredSentReceiver) {
            CrashGuard.runGuarded(TAG, "register.smsSentReceiver") {
                val sentFilter = IntentFilter(ACTION_SMS_SENT)
                ContextCompat.registerReceiver(
                    context,
                    smsSentReceiver,
                    sentFilter,
                    ContextCompat.RECEIVER_NOT_EXPORTED,
                )
                registeredSentReceiver = true
            }
        }
        if (!registeredObserver &&
            CrashGuard.runGuarded(TAG, "register.checkReadSms", fallback = false) {
                context.checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED
            }
        ) {
            CrashGuard.runGuarded(TAG, "register.smsObserver") {
                context.contentResolver.registerContentObserver(
                    Telephony.Sms.CONTENT_URI,
                    true,
                    smsObserver,
                )
                registeredObserver = true
            }
        }
        BridgeLogStore.i(
            TAG,
            "SmsBridgeManager registered (rx=$registeredReceivedReceiver tx=$registeredSentReceiver obs=$registeredObserver)",
        )
    }

    fun unregister() {
        CrashGuard.runGuarded(TAG, "unregister.removeCallbacks") {
            observerHandler.removeCallbacks(smsLogChangedRunnable)
        }
        if (registeredReceivedReceiver) {
            try {
                context.unregisterReceiver(smsReceivedReceiver)
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "Failed to unregister smsReceivedReceiver", t)
            } finally {
                registeredReceivedReceiver = false
            }
        }
        if (registeredSentReceiver) {
            try {
                context.unregisterReceiver(smsSentReceiver)
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "Failed to unregister smsSentReceiver", t)
            } finally {
                registeredSentReceiver = false
            }
        }
        if (registeredObserver) {
            try {
                context.contentResolver.unregisterContentObserver(smsObserver)
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "Failed to unregister smsObserver", t)
            } finally {
                registeredObserver = false
            }
        }
    }

    fun handleSendSmsCommand(msg: JSONObject) {
        CrashGuard.runGuarded(TAG, "handleSendSmsCommand") {
            core.handleSendSmsCommand(msg)
        }
    }

    fun handleAckCommand(msg: JSONObject) {
        CrashGuard.runGuarded(TAG, "handleAckCommand") {
            core.handleAckCommand(msg)
        }
    }

    fun onSessionReady() {
        CrashGuard.runGuarded(TAG, "onSessionReady") {
            core.onSessionReady()
        }
    }

    fun onUnpaired() {
        CrashGuard.runGuarded(TAG, "onUnpaired") {
            core.onUnpaired()
        }
    }

    fun pendingCount(): Int {
        return CrashGuard.runGuarded(TAG, "pendingCount", fallback = 0) {
            queueStore.pendingCount()
        }
    }

    private fun handleIncomingBroadcast(intent: Intent) {
        val msgs = CrashGuard.runGuarded(TAG, "getMessagesFromIntent", fallback = null) {
            Telephony.Sms.Intents.getMessagesFromIntent(intent)
        } ?: return
        val nonNullMsgs = msgs.filterNotNull()
        if (nonNullMsgs.isEmpty()) return
        val parts = nonNullMsgs.map { sms ->
            IncomingSmsPart(
                address = sms.displayOriginatingAddress ?: sms.originatingAddress,
                body = sms.displayMessageBody ?: sms.messageBody ?: "",
                timestampMs = sms.timestampMillis,
            )
        }
        val subId = CrashGuard.runGuarded(TAG, "getIncomingSubId", fallback = -1) {
            intent.getIntExtra("android.telephony.extra.SUBSCRIPTION_INDEX", -1)
        }
        val slot = if (subId >= 0) {
            try {
                SubscriptionManager.getSlotIndex(subId)
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "getSlotIndex failed subId=$subId", t)
                -1
            }
        } else {
            -1
        }
        core.handleIncomingParts(parts, slot)
    }

    private fun mapAndroidSentResult(code: Int): Int {
        return when (code) {
            Activity.RESULT_OK -> SmsOutboundTracker.ANDROID_RESULT_OK
            SmsManager.RESULT_ERROR_GENERIC_FAILURE -> SmsOutboundTracker.ERR_CODE_GENERIC_FAILURE
            SmsManager.RESULT_ERROR_RADIO_OFF -> SmsOutboundTracker.ERR_CODE_RADIO_OFF
            SmsManager.RESULT_ERROR_NULL_PDU -> SmsOutboundTracker.ERR_CODE_NULL_PDU
            SmsManager.RESULT_ERROR_NO_SERVICE -> SmsOutboundTracker.ERR_CODE_NO_SERVICE
            else -> code
        }
    }

    companion object {
        private const val TAG = "SmsBridgeManager"
        const val ACTION_SMS_SENT = SmsBridgeCore.ACTION_SMS_SENT_VALUE
        const val PREFS_SMS_OUT = "sms_out"
        const val KEY_RESULTS = "results"
        const val SMS_OBSERVER_DEBOUNCE_MS = 3_000L
    }
}
