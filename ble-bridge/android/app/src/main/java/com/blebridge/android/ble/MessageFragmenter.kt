package com.blebridge.android.ble

import org.json.JSONException
import org.json.JSONObject
import java.util.UUID

object MessageFragmenter {
    const val MIN_G0 = 130
    const val MAX_G0 = 512
    const val DEFAULT_MTU = 185
    const val DEFAULT_G0 = 182
    const val MAX_CHUNKS = 200
    const val DEFAULT_MAX_PENDING = 16

    fun computeG0(mtu: Int): Int = (mtu - 3).coerceIn(MIN_G0, MAX_G0)

    fun fragment(
        msg: JSONObject,
        g0: Int = DEFAULT_G0,
        fragIdOverride: String? = null,
    ): List<ByteArray> = fragmentJson(msg.toString(), g0, fragIdOverride)

    fun fragmentJson(
        jsonStr: String,
        g0: Int = DEFAULT_G0,
        fragIdOverride: String? = null,
    ): List<ByteArray> {
        require(g0 in MIN_G0..MAX_G0) { "g0 must be in $MIN_G0..$MAX_G0, got $g0" }
        val utf8 = jsonStr.toByteArray(Charsets.UTF_8)
        if (utf8.size <= g0) {
            return listOf(utf8)
        }

        val k = fragIdOverride ?: UUID.randomUUID().toString().take(8)
        require(k.isNotEmpty()) { "Fragment stream key must not be empty" }

        val iMin = if (g0 > 360) g0 - 100 else (g0 - 100).coerceIn(30, 120)
        var estN = 1

        while (true) {
            val slices = ArrayList<String>()
            var offset = 0
            var idx = 0

            while (offset < jsonStr.length) {
                var maxEnd = minOf(offset + iMin, jsonStr.length)
                if (maxEnd < jsonStr.length &&
                    Character.isHighSurrogate(jsonStr[maxEnd - 1]) &&
                    Character.isLowSurrogate(jsonStr[maxEnd])
                ) {
                    if (maxEnd - 1 > offset) {
                        maxEnd -= 1
                    } else if (maxEnd + 1 <= jsonStr.length) {
                        maxEnd += 1
                    }
                }

                val targetN = maxOf(estN, idx + 1)
                val bestEnd = if (buildFragBytes(k, idx, targetN, jsonStr.substring(offset, maxEnd)).size <= g0) {
                    maxEnd
                } else {
                    findMaxFittingEnd(jsonStr, offset, maxEnd, k, idx, targetN, g0)
                }

                slices.add(jsonStr.substring(offset, bestEnd))
                offset = bestEnd
                idx++
                if (idx > MAX_CHUNKS) {
                    throw IllegalArgumentException("Message requires more than $MAX_CHUNKS fragments")
                }
            }

            val n = slices.size
            require(n in 1..MAX_CHUNKS) { "Invalid fragment count: $n" }

            val packets = ArrayList<ByteArray>(n)
            var overflow = false
            for (i in 0 until n) {
                val pkt = buildFragBytes(k, i, n, slices[i])
                if (pkt.size > g0) {
                    overflow = true
                    break
                }
                packets.add(pkt)
            }

            if (!overflow) {
                return packets
            }

            val nextEst = maxOf(n, estN * 10)
            require(nextEst > estN) { "Cannot fit fragment header within g0=$g0" }
            estN = nextEst
        }
    }

    private fun findMaxFittingEnd(
        jsonStr: String,
        offset: Int,
        maxEnd: Int,
        k: String,
        idx: Int,
        targetN: Int,
        g0: Int,
    ): Int {
        var lo = offset + 1
        var hi = maxEnd
        var bestEnd = -1

        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            var probe = mid
            if (probe < jsonStr.length &&
                Character.isHighSurrogate(jsonStr[probe - 1]) &&
                Character.isLowSurrogate(jsonStr[probe])
            ) {
                if (probe - 1 > offset) {
                    probe -= 1
                } else if (probe + 1 <= maxEnd) {
                    probe += 1
                } else {
                    throw IllegalArgumentException("Single code point exceeds g0=$g0")
                }
            }

            val bytes = buildFragBytes(k, idx, targetN, jsonStr.substring(offset, probe))
            if (bytes.size <= g0) {
                bestEnd = probe
                lo = maxOf(mid + 1, probe + 1)
            } else {
                hi = minOf(mid - 1, probe - 1)
            }
        }

        if (bestEnd <= offset) {
            throw IllegalArgumentException("Single code point cannot fit within g0=$g0")
        }
        return bestEnd
    }

    private fun buildFragBytes(k: String, i: Int, n: Int, d: String): ByteArray {
        return JSONObject()
            .put("t", "frag")
            .put("k", k)
            .put("i", i)
            .put("n", n)
            .put("d", d)
            .toString()
            .toByteArray(Charsets.UTF_8)
    }
}

class FragmentReassembler(
    private val maxPending: Int = MessageFragmenter.DEFAULT_MAX_PENDING,
) {
    private class FragBuffer(
        val total: Int,
        val parts: Array<String?>,
        var received: Int = 0,
    )

    init {
        require(maxPending > 0) { "maxPending must be positive" }
    }

    private val pending = object : LinkedHashMap<String, FragBuffer>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, FragBuffer>?): Boolean {
            return size > maxPending
        }
    }

    @Synchronized
    fun feed(msg: JSONObject): JSONObject? {
        if (msg.opt("t") != "frag") return null
        val k = msg.opt("k") as? String ?: return null
        if (k.isEmpty()) return null

        val n = extractStrictInt(msg.opt("n")) ?: return null
        if (n !in 1..MessageFragmenter.MAX_CHUNKS) return null

        val i = extractStrictInt(msg.opt("i")) ?: return null
        if (i !in 0 until n) return null

        val d = msg.opt("d") as? String ?: return null

        val existing = pending[k]
        val buffer = if (existing != null) {
            if (existing.total != n) {
                return null
            }
            existing
        } else {
            FragBuffer(n, arrayOfNulls(n)).also { pending[k] = it }
        }

        if (buffer.parts[i] == null) {
            buffer.parts[i] = d
            buffer.received++
        }

        if (buffer.received < buffer.total) {
            return null
        }

        pending.remove(k)
        val joined = buildString {
            for (part in buffer.parts) {
                append(part)
            }
        }
        return try {
            JSONObject(joined)
        } catch (_: JSONException) {
            null
        }
    }

    @Synchronized
    fun clear() {
        pending.clear()
    }

    @Synchronized
    fun pendingKeys(): List<String> = pending.keys.toList()

    @Synchronized
    fun pendingCount(): Int = pending.size

    private fun extractStrictInt(raw: Any?): Int? {
        return when (raw) {
            is Int -> raw
            is Long -> if (raw in Int.MIN_VALUE..Int.MAX_VALUE) raw.toInt() else null
            else -> null
        }
    }
}