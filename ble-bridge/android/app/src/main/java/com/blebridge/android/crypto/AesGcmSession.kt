package com.blebridge.android.crypto

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.GeneralSecurityException
import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class AesGcmSession(
    txKey: ByteArray,
    rxKey: ByteArray,
    val role: Role = Role.ANDROID,
) {
    enum class Role { ANDROID, IPHONE }

    data class DecryptedAudio(
        val counter: Long,
        val plaintext: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DecryptedAudio) return false
            return counter == other.counter && plaintext.contentEquals(other.plaintext)
        }

        override fun hashCode(): Int {
            var result = counter.hashCode()
            result = 31 * result + plaintext.contentHashCode()
            return result
        }
    }

    init {
        require(txKey.size == 32) { "txKey must be 32 bytes" }
        require(rxKey.size == 32) { "rxKey must be 32 bytes" }
    }

    private val txKeyBytes = txKey.copyOf()
    private val rxKeyBytes = rxKey.copyOf()
    private val txKeySpec = SecretKeySpec(txKeyBytes, "AES")
    private val rxKeySpec = SecretKeySpec(rxKeyBytes, "AES")

    private val txLock = Any()
    private val rxLock = Any()

    private val txCounters = LongArray(6)
    private val maxRx = LongArray(6) { -1L }
    private val rxMasks = LongArray(6)

    @Volatile
    var lastError: String = ""
        private set

    @Volatile
    var lastBulkRawBytes: Int = 0
        private set

    private val txControlCh = if (role == Role.ANDROID) 2 else 1
    private val rxControlCh = if (role == Role.ANDROID) 1 else 2
    private val txAudioCh = if (role == Role.ANDROID) 4 else 3
    private val rxAudioCh = if (role == Role.ANDROID) 3 else 4
    private val txBulkCh = 5
    private val rxBulkCh = if (role == Role.IPHONE) 5 else -1

    fun txKeyCopy(): ByteArray = txKeyBytes.copyOf()

    fun rxKeyCopy(): ByteArray = rxKeyBytes.copyOf()

    fun maxRxCounter(channel: Int): Long {
        require(channel in 1..5) { "Invalid channel: $channel" }
        return synchronized(rxLock) { maxRx[channel] }
    }

    fun rxWindowMask(channel: Int): Long {
        require(channel in 1..5) { "Invalid channel: $channel" }
        return synchronized(rxLock) { rxMasks[channel] }
    }

    fun currentTxCounter(channel: Int): Long {
        require(channel in 1..5) { "Invalid channel: $channel" }
        return synchronized(txLock) { txCounters[channel] }
    }

    fun encryptControl(
        msg: JSONObject,
        counterOverride: Long? = null,
    ): JSONObject = encryptControlJson(msg.toString(), counterOverride)

    fun encryptControlJson(
        jsonStr: String,
        counterOverride: Long? = null,
    ): JSONObject {
        val raw = jsonStr.toByteArray(Charsets.UTF_8)
        val (cnt, ctPlusTag) = synchronized(txLock) {
            val c = nextTxCounter(txControlCh, counterOverride)
            c to encryptWithKey(txControlCh, txKeySpec, c, raw)
        }
        return JSONObject()
            .put("t", "x")
            .put("c", cnt)
            .put("d", LinkKeyManager.b64UrlEncode(ctPlusTag))
    }

    fun encryptBulk(
        msg: JSONObject,
        allowDeflate: Boolean = true,
        counterOverride: Long? = null,
    ): JSONObject = encryptBulkJson(msg.toString(), msg.opt("t") as? String, allowDeflate, counterOverride)

    fun encryptBulkJson(
        jsonStr: String,
        msgType: String?,
        allowDeflate: Boolean = true,
        counterOverride: Long? = null,
    ): JSONObject {
        check(role == Role.ANDROID) { "Channel 5 bulk sync TX is Android-only" }
        val raw = jsonStr.toByteArray(Charsets.UTF_8)
        lastBulkRawBytes = raw.size
        var payload = raw
        var compressed = false
        if (allowDeflate && msgType in DEFLATE_ELIGIBLE_TYPES && raw.size >= DEFLATE_MIN_BYTES) {
            val deflated = tryDeflateIfSmaller(raw)
            if (deflated != null) {
                payload = deflated
                compressed = true
            }
        }
        val (cnt, ctPlusTag) = synchronized(txLock) {
            val c = nextTxCounter(txBulkCh, counterOverride)
            c to encryptWithKey(txBulkCh, txKeySpec, c, payload)
        }
        val env = JSONObject()
            .put("t", "xb")
            .put("c", cnt)
            .put("d", LinkKeyManager.b64UrlEncode(ctPlusTag))
        if (compressed) {
            env.put("z", 1)
        }
        return env
    }

    fun decryptControl(env: JSONObject): JSONObject? {
        val type = env.opt("t") as? String
        val channel = when (type) {
            "x" -> rxControlCh
            "xb" -> if (rxBulkCh > 0) rxBulkCh else {
                lastError = "channel"
                return null
            }
            else -> {
                lastError = "type"
                return null
            }
        }

        val counter = extractStrictNonNegativeLong(env, "c")
        if (counter == null) {
            lastError = "counter"
            return null
        }

        val dStr = env.opt("d") as? String
        val ctPlusTag = if (dStr != null) LinkKeyManager.b64UrlDecode(dStr) else null
        if (ctPlusTag == null || ctPlusTag.size < 16) {
            lastError = "b64"
            return null
        }

        var isDeflated = false
        if (env.has("z")) {
            if (type != "xb") {
                lastError = "z"
                return null
            }
            val zRaw = env.opt("z")
            when {
                (zRaw is Int && zRaw == 1) || (zRaw is Long && zRaw == 1L) -> isDeflated = true
                (zRaw is Int && zRaw == 0) || (zRaw is Long && zRaw == 0L) -> isDeflated = false
                else -> {
                    lastError = "z"
                    return null
                }
            }
        }

        val pt = decryptRaw(channel, counter, ctPlusTag) ?: return null
        val jsonBytes = if (isDeflated) {
            try {
                inflateRawBounded(pt)
            } catch (_: Exception) {
                lastError = "inflate"
                return null
            }
        } else {
            pt
        }

        return try {
            JSONObject(String(jsonBytes, Charsets.UTF_8))
        } catch (_: JSONException) {
            lastError = "json"
            null
        }
    }

    fun encryptAudio(
        plaintext: ByteArray,
        counterOverride: Long? = null,
    ): ByteArray {
        val (cnt, ctPlusTag) = synchronized(txLock) {
            val c = nextTxCounter(txAudioCh, counterOverride, maxValue = 0xFFFFFFFFL)
            c to encryptWithKey(txAudioCh, txKeySpec, c, plaintext)
        }
        return ByteBuffer.allocate(4 + ctPlusTag.size)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(cnt.toInt())
            .put(ctPlusTag)
            .array()
    }

    fun decryptAudio(frame: ByteArray): DecryptedAudio? {
        if (frame.size < AUDIO_MIN_FRAME_BYTES) {
            lastError = "length"
            return null
        }
        val counter = ByteBuffer.wrap(frame, 0, 4)
            .order(ByteOrder.LITTLE_ENDIAN)
            .int
            .toLong() and 0xFFFFFFFFL
        val ctPlusTag = frame.copyOfRange(4, frame.size)
        val pt = decryptRaw(rxAudioCh, counter, ctPlusTag) ?: return null
        return DecryptedAudio(counter = counter, plaintext = pt)
    }

    fun decryptRaw(
        channel: Int,
        counter: Long,
        ctPlusTag: ByteArray,
    ): ByteArray? {
        require(channel in 1..5) { "Invalid channel: $channel" }
        if (counter < 0L) {
            lastError = "counter"
            return null
        }
        if (ctPlusTag.size < 16) {
            lastError = "tag"
            return null
        }

        synchronized(rxLock) {
            if (!isReplayAllowedLocked(channel, counter)) {
                lastError = "replay $counter <= ${maxRx[channel]}"
                return null
            }
            val pt = decryptWithKey(channel, rxKeySpec, counter, ctPlusTag)
            if (pt == null) {
                lastError = "tag"
                return null
            }
            commitRxCounterLocked(channel, counter)
            return pt
        }
    }

    private fun nextTxCounter(
        channel: Int,
        counterOverride: Long?,
        maxValue: Long = Long.MAX_VALUE,
    ): Long {
        return if (counterOverride != null) {
            require(counterOverride in 0L..maxValue) {
                "Counter override out of range 0..$maxValue: $counterOverride"
            }
            counterOverride
        } else {
            val next = txCounters[channel] + 1L
            require(next in 0L..maxValue) {
                "TX counter out of range 0..$maxValue: $next"
            }
            txCounters[channel] = next
            next
        }
    }

    private fun isReplayAllowedLocked(channel: Int, counter: Long): Boolean {
        val max = maxRx[channel]
        if (counter > max) return true
        if (channel == 3 || channel == 4) {
            val diff = max - counter
            if (diff >= 64L) return false
            return ((rxMasks[channel] ushr diff.toInt()) and 1L) == 0L
        }
        return false
    }

    private fun commitRxCounterLocked(channel: Int, counter: Long) {
        val max = maxRx[channel]
        if (channel == 3 || channel == 4) {
            if (counter > max) {
                val shift = counter - max
                rxMasks[channel] = if (shift >= 64L) {
                    1L
                } else {
                    (rxMasks[channel] shl shift.toInt()) or 1L
                }
                maxRx[channel] = counter
            } else {
                val diff = max - counter
                if (diff in 0L..63L) {
                    rxMasks[channel] = rxMasks[channel] or (1L shl diff.toInt())
                }
            }
        } else {
            if (counter > max) {
                maxRx[channel] = counter
            }
        }
    }

    companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val TAG_BITS = 128
        const val AUDIO_MIN_FRAME_BYTES = 20
        const val DEFLATE_MIN_BYTES = 200
        const val DEFLATE_LEVEL = 6
        const val MAX_INFLATE_BYTES = 4 * 1024 * 1024

        val DEFLATE_ELIGIBLE_TYPES: Set<String> = setOf("contacts", "calls", "smslog")

        fun makeNonce(channel: Int, counter: Long): ByteArray {
            require(channel in 1..5) { "Invalid channel: $channel" }
            require(counter >= 0L) { "Counter must be non-negative: $counter" }
            return ByteBuffer.allocate(12)
                .order(ByteOrder.BIG_ENDIAN)
                .put(channel.toByte())
                .put(0.toByte())
                .put(0.toByte())
                .put(0.toByte())
                .putLong(counter)
                .array()
        }

        fun tryDeflateIfSmaller(raw: ByteArray): ByteArray? {
            val deflater = Deflater(DEFLATE_LEVEL, true)
            try {
                deflater.setInput(raw)
                deflater.finish()
                val out = ByteArrayOutputStream((raw.size / 3) + 64)
                val buf = ByteArray(8192)
                while (!deflater.finished() && out.size() < raw.size) {
                    val count = deflater.deflate(buf)
                    if (count == 0) {
                        if (deflater.needsInput()) break
                    } else {
                        out.write(buf, 0, count)
                    }
                }
                if (!deflater.finished()) return null
                val compressed = out.toByteArray()
                return if (compressed.size < raw.size) compressed else null
            } finally {
                deflater.end()
            }
        }

        fun inflateRawBounded(compressed: ByteArray, maxBytes: Int = MAX_INFLATE_BYTES): ByteArray {
            val inflater = Inflater(true)
            try {
                inflater.setInput(compressed)
                val out = ByteArrayOutputStream(minOf(compressed.size * 2 + 64, maxBytes))
                val buf = ByteArray(4096)
                while (!inflater.finished()) {
                    val count = inflater.inflate(buf)
                    if (count == 0) {
                        if (inflater.finished()) break
                        if (inflater.needsInput() || inflater.needsDictionary()) {
                            throw DataFormatException("Truncated or invalid deflate stream")
                        }
                        break
                    }
                    if (out.size() + count > maxBytes) {
                        throw DataFormatException("Inflated payload exceeds max allowed size")
                    }
                    out.write(buf, 0, count)
                }
                if (!inflater.finished()) {
                    throw DataFormatException("Incomplete deflate stream")
                }
                return out.toByteArray()
            } finally {
                inflater.end()
            }
        }

        private fun encryptWithKey(
            channel: Int,
            keySpec: SecretKeySpec,
            counter: Long,
            plaintext: ByteArray,
        ): ByteArray {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, makeNonce(channel, counter)))
            return cipher.doFinal(plaintext)
        }

        private fun decryptWithKey(
            channel: Int,
            keySpec: SecretKeySpec,
            counter: Long,
            ctPlusTag: ByteArray,
        ): ByteArray? {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, makeNonce(channel, counter)))
            return try {
                cipher.doFinal(ctPlusTag)
            } catch (_: AEADBadTagException) {
                null
            } catch (_: GeneralSecurityException) {
                null
            }
        }

        private fun extractStrictNonNegativeLong(env: JSONObject, key: String): Long? {
            if (!env.has(key)) return null
            val raw = env.opt(key) ?: return null
            if (raw === JSONObject.NULL) return null
            val v = when (raw) {
                is Int -> raw.toLong()
                is Long -> raw
                else -> return null
            }
            return if (v >= 0L) v else null
        }
    }
}