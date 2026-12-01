package com.blebridge.android.shell

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.max
import kotlin.math.min

/**
 * Pure JVM + Android codec framing, ITU-T G.711 u-law transcoding, 16kHz/8kHz resampling,
 * Opus MediaCodec CSD construction, and Channel 3/4 binary telemetry framing.
 */
object AudioCodecPipeline {

    const val CODEC_ULAW: Byte = 0x00
    const val CODEC_OPUS: Byte = 0x01

    const val SAMPLE_RATE_OPUS: Int = 16000
    const val SAMPLE_RATE_ULAW: Int = 8000

    const val FRAME_SAMPLES_20MS_16K: Int = 320
    const val FRAME_BYTES_20MS_16K: Int = 640
    const val FRAME_BYTES_40MS_16K: Int = 1280
    const val HEADER_BYTES: Int = 4

    val OPUS_BITRATES_BPS: IntArray = intArrayOf(24000, 16000, 12000, 10000)
    val OPUS_BATCH_FRAMES: IntArray = intArrayOf(1, 2, 3, 4)

    private const val ULAW_BIAS: Int = 132
    private const val ULAW_CLIP: Int = 32635

    data class DecodedAudioPacket(
        val seq: Int,
        val codec: Byte,
        val count: Int,
        val frames: List<ByteArray>,
    )

    data class DecodedTelemetry(
        val kind: String,
        val ackedBytes: Long = 0L,
        val metric0: Long = 0L,
        val metric1: Long = 0L,
        val routeKind: Int = 0,
    )

    /**
     * Packs `[seq(2B LE) | codec(1B) | count(1B)] + count * [len(2B LE) | bytes]`.
     */
    fun packAudioFrames(
        seq: Int,
        codec: Byte,
        frames: List<ByteArray>,
    ): ByteArray {
        val capped = if (frames.size > 255) frames.subList(0, 255) else frames
        var totalPayload = 0
        for (f in capped) {
            totalPayload += 2 + f.size
        }
        val buf = ByteBuffer.allocate(HEADER_BYTES + totalPayload).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort((seq and 0xFFFF).toShort())
        buf.put(codec)
        buf.put((capped.size and 0xFF).toByte())
        for (f in capped) {
            buf.putShort((f.size and 0xFFFF).toShort())
            buf.put(f)
        }
        return buf.array()
    }

    /**
     * Unpacks a binary audio packet safely. Returns `null` for malformed or truncated buffers.
     */
    fun unpackAudioFrames(packet: ByteArray): DecodedAudioPacket? {
        if (packet.size < HEADER_BYTES) return null
        val buf = ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN)
        val seq = buf.short.toInt() and 0xFFFF
        val codec = buf.get()
        val count = buf.get().toInt() and 0xFF
        if (count == 0) {
            return DecodedAudioPacket(seq = seq, codec = codec, count = 0, frames = emptyList())
        }
        val frames = ArrayList<ByteArray>(min(count, 16))
        for (i in 0 until count) {
            if (buf.remaining() < 2) return null
            val frameLen = buf.short.toInt() and 0xFFFF
            if (frameLen == 0 || frameLen > buf.remaining()) return null
            val frame = ByteArray(frameLen)
            buf.get(frame)
            frames.add(frame)
        }
        return DecodedAudioPacket(seq = seq, codec = codec, count = count, frames = frames)
    }

    /** Builds a Channel 3/4 `rx` telemetry packet acknowledging [ackedBytes] cumulative Control bytes. */
    fun packRxTelemetry(seq: Int, ackedBytes: Long): ByteArray {
        val buf = ByteBuffer.allocate(14).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort((seq and 0xFFFF).toShort())
        buf.put(CODEC_ULAW)
        buf.put(0x00)
        buf.put('r'.code.toByte())
        buf.put('x'.code.toByte())
        buf.putLong(ackedBytes)
        return buf.array()
    }

    /** Builds a Channel 3/4 `vq` voice quality & audio route telemetry packet. */
    fun packVqTelemetry(
        seq: Int,
        metric0: Long,
        metric1: Long,
        routeKind: Int,
    ): ByteArray {
        val buf = ByteBuffer.allocate(15).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort((seq and 0xFFFF).toShort())
        buf.put(CODEC_ULAW)
        buf.put(0x00)
        buf.put('v'.code.toByte())
        buf.put('q'.code.toByte())
        buf.putInt(metric0.toInt())
        buf.putInt(metric1.toInt())
        buf.put((routeKind and 0xFF).toByte())
        return buf.array()
    }

    /** Parses a `count == 0` telemetry packet (`rx` or `vq`), or returns `null` if not telemetry/malformed. */
    fun unpackTelemetry(packet: ByteArray): DecodedTelemetry? {
        if (packet.size < 14 || packet[3] != 0.toByte()) return null
        val tag0 = packet[4].toInt().toChar()
        val tag1 = packet[5].toInt().toChar()
        val buf = ByteBuffer.wrap(packet, 6, packet.size - 6).order(ByteOrder.LITTLE_ENDIAN)
        return when {
            tag0 == 'r' && tag1 == 'x' -> {
                if (buf.remaining() < 8) return null
                DecodedTelemetry(kind = "rx", ackedBytes = buf.long)
            }
            tag0 == 'v' && tag1 == 'q' -> {
                if (buf.remaining() < 8) return null
                val m0 = buf.int.toLong() and 0xFFFFFFFFL
                val m1 = buf.int.toLong() and 0xFFFFFFFFL
                val rk = if (buf.remaining() >= 1) buf.get().toInt() and 0xFF else 0
                DecodedTelemetry(kind = "vq", metric0 = m0, metric1 = m1, routeKind = rk)
            }
            else -> null
        }
    }

    /** Encodes one 16-bit signed linear PCM sample into ITU-T G.711 u-law byte. */
    fun linearToUlawSample(sample: Int): Byte {
        var pcm = sample.coerceIn(-32768, 32767)
        val sign = if (pcm < 0) {
            pcm = -pcm
            0x80
        } else {
            0x00
        }
        if (pcm > ULAW_CLIP) {
            pcm = ULAW_CLIP
        }
        pcm += ULAW_BIAS
        var exponent = 7
        var expMask = 0x4000
        while (exponent > 0 && (pcm and expMask) == 0) {
            exponent--
            expMask = expMask shr 1
        }
        val mantissa = (pcm shr (exponent + 3)) and 0x0F
        return ((sign or (exponent shl 4) or mantissa) xor 0xFF).toByte()
    }

    /** Decodes one ITU-T G.711 u-law byte back into 16-bit signed linear PCM. */
    fun ulawToLinearSample(ulawByte: Byte): Short {
        val inv = ulawByte.toInt().inv()
        val sign = inv and 0x80
        val exponent = (inv and 0xFF) ushr 4 and 0x07
        val mantissa = inv and 0x0F
        val magnitude = (((mantissa shl 3) + ULAW_BIAS) shl exponent) - ULAW_BIAS
        return (if (sign != 0) -magnitude else magnitude).toShort()
    }

    /**
     * Downsamples 16 kHz mono 16-bit LE PCM to 8 kHz G.711 u-law by averaging adjacent sample pairs.
     */
    fun encodePcm16kToUlaw8k(pcm16kLe: ByteArray): ByteArray {
        val outLen = pcm16kLe.size / 4
        if (outLen <= 0) return ByteArray(0)
        val out = ByteArray(outLen)
        var inOffset = 0
        for (i in 0 until outLen) {
            val s0 = (pcm16kLe[inOffset].toInt() and 0xFF) or (pcm16kLe[inOffset + 1].toInt() shl 8)
            val s1 = (pcm16kLe[inOffset + 2].toInt() and 0xFF) or (pcm16kLe[inOffset + 3].toInt() shl 8)
            val avg = (s0 + s1) / 2
            out[i] = linearToUlawSample(avg)
            inOffset += 4
        }
        return out
    }

    /**
     * Decodes 8 kHz G.711 u-law bytes and upsamples 1:2 to 16 kHz mono 16-bit LE PCM via linear midpoint.
     */
    fun decodeUlaw8kToPcm16k(ulawBytes: ByteArray): ByteArray {
        if (ulawBytes.isEmpty()) return ByteArray(0)
        val out = ByteArray(ulawBytes.size * 4)
        var prev = ulawToLinearSample(ulawBytes[0]).toInt()
        for (i in ulawBytes.indices) {
            val curr = ulawToLinearSample(ulawBytes[i]).toInt()
            val mid = (prev + curr) / 2
            val off = i * 4
            out[off] = (mid and 0xFF).toByte()
            out[off + 1] = (mid ushr 8).toByte()
            out[off + 2] = (curr and 0xFF).toByte()
            out[off + 3] = (curr ushr 8).toByte()
            prev = curr
        }
        return out
    }

    /** Builds RFC 7845 19-byte `OpusHead` (`csd-0`) for 16 kHz mono Opus MediaCodec configuration. */
    fun buildOpusHeadCsd0(sampleRate: Int = SAMPLE_RATE_OPUS, preSkip: Int = 312): ByteArray {
        val buf = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("OpusHead".toByteArray(Charsets.US_ASCII))
        buf.put(1.toByte()) // version
        buf.put(1.toByte()) // channel count = 1 (mono)
        buf.putShort(preSkip.toShort())
        buf.putInt(sampleRate)
        buf.putShort(0.toShort()) // output gain
        buf.put(0.toByte()) // mapping family
        return buf.array()
    }

    /** Builds 8-byte LE integer buffer for Opus `csd-1` (6,500,000 ns) / `csd-2` (80,000,000 ns). */
    fun buildLongLeCsd(valueNs: Long): ByteArray {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(valueNs).array()
    }

    /** Computes RMS amplitude of 16-bit signed LE PCM buffer for voice activity telemetry. */
    fun computeRmsAmplitude(pcmLe: ByteArray): Int {
        val sampleCount = pcmLe.size / 2
        if (sampleCount <= 0) return 0
        var sumSq = 0.0
        for (i in 0 until sampleCount) {
            val idx = i * 2
            val sample = (pcmLe[idx].toInt() and 0xFF) or (pcmLe[idx + 1].toInt() shl 8)
            sumSq += sample.toDouble() * sample.toDouble()
        }
        return kotlin.math.sqrt(sumSq / sampleCount).toInt()
    }

    /** Recommends voice quality level `0..3` based on recent packet loss percentage. */
    fun selectAdaptiveOpusLevel(currentLevel: Int, dropPermille: Int): Int {
        return when {
            dropPermille >= 120 -> min(3, currentLevel + 1)
            dropPermille <= 20 -> max(0, currentLevel - 1)
            else -> currentLevel.coerceIn(0, 3)
        }
    }
}
