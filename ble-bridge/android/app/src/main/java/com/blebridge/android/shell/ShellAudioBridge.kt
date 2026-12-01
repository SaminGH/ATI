package com.blebridge.android.shell

import android.Manifest
import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.media.MediaRecorder
import android.os.DeadObjectException
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.RemoteException
import android.util.Log
import com.blebridge.android.AudioBridgeDelegate
import com.blebridge.android.BridgeService
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Manages live call audio capture/playback across BLE Channel 3/4.
 * Uses [IShellAudioBridge] over pipe [ParcelFileDescriptor] pairs when ADB shell service is
 * attached, and falls back gracefully to local [AudioRecord]/[AudioTrack] on [DeadObjectException]
 * or unprivileged startup.
 */
class ShellAudioBridge(
    private val service: BridgeService,
) : AudioBridgeDelegate {

    @Volatile
    private var running = false

    @Volatile
    private var activeCodec: Byte = AudioCodecPipeline.CODEC_OPUS

    @Volatile
    private var adaptiveLevel: Int = 1

    private var downPipeRead: ParcelFileDescriptor? = null
    private var upPipeWrite: ParcelFileDescriptor? = null
    private var fallbackRecord: AudioRecord? = null
    private var fallbackTrack: AudioTrack? = null
    private val rxQueue = ArrayBlockingQueue<ByteArray>(8)
    private val txSeq = AtomicInteger(0)
    private var downThread: Thread? = null
    private var upThread: Thread? = null

    private var opusEncoder: MediaCodec? = null
    private var opusDecoder: MediaCodec? = null

    override fun isAudioReady(): Pair<Boolean, String> {
        if (ShellBinderProvider.isBridgeAlive()) {
            return try {
                val probe = ShellBinderProvider.activeBridge?.probe().orEmpty()
                true to if (probe.isNotEmpty()) "shell:$probe" else "shell:ready"
            } catch (_: DeadObjectException) {
                ShellBinderProvider.clearActiveBridge()
                localPermissionCheck()
            } catch (_: RemoteException) {
                localPermissionCheck()
            }
        }
        return localPermissionCheck()
    }

    private fun localPermissionCheck(): Pair<Boolean, String> {
        val granted = service.checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        return if (granted) {
            true to "local:mic"
        } else {
            false to "audio permission or ADB shell required"
        }
    }

    @Synchronized
    fun startCallAudio() {
        if (running) return
        rxQueue.clear()
        txSeq.set(0)
        initOpusCodecs()

        if (tryStartShellPipes()) {
            running = true
            startDownlinkThread(fromShellPipe = true)
            startUplinkThread(toShellPipe = true)
            return
        }

        if (tryStartLocalAudio()) {
            running = true
            startDownlinkThread(fromShellPipe = false)
            startUplinkThread(toShellPipe = false)
        }
    }

    override fun onAudioRx(decryptedFrame: ByteArray) {
        if (!running) return
        val telemetry = AudioCodecPipeline.unpackTelemetry(decryptedFrame)
        if (telemetry != null) {
            if (telemetry.kind == "vq") {
                onVoiceQualityTelemetry(telemetry.metric0, telemetry.metric1, telemetry.routeKind)
            }
            return
        }
        val decoded = AudioCodecPipeline.unpackAudioFrames(decryptedFrame) ?: return
        if (decoded.frames.isEmpty()) return
        for (rawFrame in decoded.frames) {
            val pcm16k = decodeFrameToPcm16k(decoded.codec, rawFrame) ?: continue
            while (!rxQueue.offer(pcm16k)) {
                rxQueue.poll()
            }
        }
    }

    override fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int) {
        val total = metric0.coerceAtLeast(1L)
        val dropPermille = (((total - metric1).coerceAtLeast(0L) * 1000L) / total).toInt()
        adaptiveLevel = AudioCodecPipeline.selectAdaptiveOpusLevel(adaptiveLevel, dropPermille)
    }

    @Synchronized
    override fun close() {
        running = false
        downThread?.interrupt()
        upThread?.interrupt()
        downThread = null
        upThread = null

        if (ShellBinderProvider.isBridgeAlive()) {
            try {
                ShellBinderProvider.activeBridge?.close()
            } catch (_: RemoteException) {
                ShellBinderProvider.clearActiveBridge()
            }
        }
        try {
            downPipeRead?.close()
        } catch (_: Throwable) {
        }
        try {
            upPipeWrite?.close()
        } catch (_: Throwable) {
        }
        downPipeRead = null
        upPipeWrite = null

        try {
            fallbackRecord?.stop()
        } catch (_: Throwable) {
        }
        try {
            fallbackRecord?.release()
        } catch (_: Throwable) {
        }
        fallbackRecord = null

        try {
            fallbackTrack?.stop()
        } catch (_: Throwable) {
        }
        try {
            fallbackTrack?.release()
        } catch (_: Throwable) {
        }
        fallbackTrack = null

        releaseOpusCodecs()
        rxQueue.clear()
    }

    private fun tryStartShellPipes(): Boolean {
        val bridge = ShellBinderProvider.activeBridge ?: return false
        var downPair: Array<ParcelFileDescriptor>? = null
        var upPair: Array<ParcelFileDescriptor>? = null
        return try {
            downPair = ParcelFileDescriptor.createPipe()
            upPair = ParcelFileDescriptor.createPipe()
            val status = bridge.open(
                AudioCodecPipeline.SAMPLE_RATE_OPUS,
                "voice_call",
                0,
                downPair[1],
                upPair[0],
                ShellBinderProvider.expectedShellToken(service),
            )
            downPair[1].close()
            upPair[0].close()
            if (status.startsWith("error")) {
                downPair[0].close()
                upPair[1].close()
                false
            } else {
                downPipeRead = downPair[0]
                upPipeWrite = upPair[1]
                true
            }
        } catch (dead: DeadObjectException) {
            Log.w(TAG, "Shell bridge binder died during open(); falling back", dead)
            ShellBinderProvider.clearActiveBridge()
            closeFdPair(downPair)
            closeFdPair(upPair)
            false
        } catch (t: Throwable) {
            Log.w(TAG, "Shell audio open failed; using fallback: ${t.message}")
            closeFdPair(downPair)
            closeFdPair(upPair)
            false
        }
    }

    @SuppressLint("MissingPermission")
    private fun tryStartLocalAudio(): Boolean {
        if (service.checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            return false
        }
        return try {
            val rate = AudioCodecPipeline.SAMPLE_RATE_OPUS
            val minRec = AudioRecord.getMinBufferSize(
                rate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(rate / 5)
            val rec = AudioRecord.Builder()
                .setAudioSource(MediaRecorder.AudioSource.VOICE_COMMUNICATION)
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(rate)
                        .setChannelMask(AudioFormat.CHANNEL_IN_MONO)
                        .build(),
                )
                .setBufferSizeInBytes(minRec * 2)
                .build()

            val minTrack = AudioTrack.getMinBufferSize(
                rate,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(rate / 5)
            val trk = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioFormat.CONTENT_TYPE_SPEECH)
                        .build(),
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(rate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build(),
                )
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setBufferSizeInBytes(minTrack * 2)
                .build()
            fallbackRecord = rec
            fallbackTrack = trk
            true
        } catch (t: Throwable) {
            Log.w(TAG, "Local fallback audio init failed: ${t.message}")
            false
        }
    }

    private fun startDownlinkThread(fromShellPipe: Boolean) {
        val thread = Thread({
            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
            val ulawChunk = ByteArray(AudioCodecPipeline.FRAME_BYTES_40MS_16K)
            val pipeIn = if (fromShellPipe) {
                downPipeRead?.fileDescriptor?.let { FileInputStream(it) }
            } else {
                fallbackRecord?.startRecording()
                null
            }
            try {
                while (running) {
                    var offset = 0
                    while (offset < ulawChunk.size && running) {
                        val read = if (pipeIn != null) {
                            pipeIn.read(ulawChunk, offset, ulawChunk.size - offset)
                        } else {
                            fallbackRecord?.read(ulawChunk, offset, ulawChunk.size - offset) ?: -1
                        }
                        if (read <= 0) {
                            running = false
                            break
                        }
                        offset += read
                    }
                    if (!running || offset < ulawChunk.size) break

                    val encodedPacket = if (activeCodec == AudioCodecPipeline.CODEC_OPUS && opusEncoder != null) {
                        val f0 = encodeOpusFrame(ulawChunk.copyOfRange(0, AudioCodecPipeline.FRAME_BYTES_20MS_16K))
                        val f1 = encodeOpusFrame(ulawChunk.copyOfRange(AudioCodecPipeline.FRAME_BYTES_20MS_16K, ulawChunk.size))
                        if (f0 != null && f1 != null) {
                            val frames = listOf(f0, f1)
                            val seq = txSeq.getAndIncrement() and 0xFFFF
                            AudioCodecPipeline.packAudioFrames(seq, AudioCodecPipeline.CODEC_OPUS, frames)
                        } else {
                            encodeUlawFallbackPacket(ulawChunk)
                        }
                    } else {
                        encodeUlawFallbackPacket(ulawChunk)
                    }
                    val batchCount = if (encodedPacket[2] == AudioCodecPipeline.CODEC_OPUS) {
                        AudioCodecPipeline.OPUS_BATCH_FRAMES[adaptiveLevel.coerceIn(0, 3)]
                    } else {
                        1
                    }
                    service.sendAudioPayload(encodedPacket, batchCount)
                }
            } catch (_: Throwable) {
            } finally {
                try {
                    pipeIn?.close()
                } catch (_: Throwable) {
                }
            }
        }, "audio-downlink")
        downThread = thread
        thread.start()
    }

    private fun startUplinkThread(toShellPipe: Boolean) {
        val thread = Thread({
            Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
            val pipeOut = if (toShellPipe) {
                upPipeWrite?.fileDescriptor?.let { FileOutputStream(it) }
            } else {
                fallbackTrack?.play()
                null
            }
            try {
                while (running) {
                    val pcm = rxQueue.poll(100L, TimeUnit.MILLISECONDS) ?: continue
                    if (pipeOut != null) {
                        pipeOut.write(pcm)
                    } else {
                        fallbackTrack?.write(pcm, 0, pcm.size)
                    }
                }
            } catch (_: Throwable) {
            } finally {
                try {
                    pipeOut?.close()
                } catch (_: Throwable) {
                }
            }
        }, "audio-uplink")
        upThread = thread
        thread.start()
    }

    private fun encodeUlawFallbackPacket(pcm40ms16k: ByteArray): ByteArray {
        val ulaw = AudioCodecPipeline.encodePcm16kToUlaw8k(pcm40ms16k)
        val seq = txSeq.getAndIncrement() and 0xFFFF
        return AudioCodecPipeline.packAudioFrames(seq, AudioCodecPipeline.CODEC_ULAW, listOf(ulaw))
    }

    private fun initOpusCodecs() {
        try {
            val encFmt = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_OPUS,
                AudioCodecPipeline.SAMPLE_RATE_OPUS,
                1,
            ).apply {
                setInteger(
                    MediaFormat.KEY_BIT_RATE,
                    AudioCodecPipeline.OPUS_BITRATES_BPS[adaptiveLevel.coerceIn(0, 3)],
                )
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 2560)
            }
            opusEncoder = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS).apply {
                configure(encFmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                start()
            }

            val decFmt = MediaFormat.createAudioFormat(
                MediaFormat.MIMETYPE_AUDIO_OPUS,
                AudioCodecPipeline.SAMPLE_RATE_OPUS,
                1,
            ).apply {
                setByteBuffer("csd-0", ByteBuffer.wrap(AudioCodecPipeline.buildOpusHeadCsd0()))
                setByteBuffer("csd-1", ByteBuffer.wrap(AudioCodecPipeline.buildLongLeCsd(6_500_000L)))
                setByteBuffer("csd-2", ByteBuffer.wrap(AudioCodecPipeline.buildLongLeCsd(80_000_000L)))
            }
            opusDecoder = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS).apply {
                configure(decFmt, null, null, 0)
                start()
            }
            activeCodec = AudioCodecPipeline.CODEC_OPUS
        } catch (_: Throwable) {
            releaseOpusCodecs()
            activeCodec = AudioCodecPipeline.CODEC_ULAW
        }
    }

    private fun encodeOpusFrame(pcm20ms: ByteArray): ByteArray? {
        val enc = opusEncoder ?: return null
        return try {
            val inIdx = enc.dequeueInputBuffer(5_000L)
            if (inIdx < 0) return null
            enc.getInputBuffer(inIdx)?.apply {
                clear()
                put(pcm20ms)
            }
            enc.queueInputBuffer(inIdx, 0, pcm20ms.size, 0L, 0)
            val info = MediaCodec.BufferInfo()
            var encoded: ByteArray? = null
            while (true) {
                val outIdx = enc.dequeueOutputBuffer(info, 5_000L)
                if (outIdx < 0) break
                val outBuf = enc.getOutputBuffer(outIdx)
                val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                val result = if (!isConfig && outBuf != null && info.size > 0) {
                    ByteArray(info.size).also { outBuf.get(it) }
                } else {
                    null
                }
                enc.releaseOutputBuffer(outIdx, false)
                if (!isConfig) {
                    encoded = result
                    break
                }
            }
            encoded
        } catch (_: Throwable) {
            null
        }
    }

    private fun decodeFrameToPcm16k(codec: Byte, rawFrame: ByteArray): ByteArray? {
        if (codec == AudioCodecPipeline.CODEC_ULAW) {
            return AudioCodecPipeline.decodeUlaw8kToPcm16k(rawFrame)
        }
        val dec = opusDecoder ?: return null
        return try {
            val inIdx = dec.dequeueInputBuffer(5_000L)
            if (inIdx < 0) return null
            dec.getInputBuffer(inIdx)?.apply {
                clear()
                put(rawFrame)
            }
            dec.queueInputBuffer(inIdx, 0, rawFrame.size, 0L, 0)
            val info = MediaCodec.BufferInfo()
            val outIdx = dec.dequeueOutputBuffer(info, 5_000L)
            if (outIdx < 0) return null
            val outBuf = dec.getOutputBuffer(outIdx)
            val pcm = if (outBuf != null && info.size > 0) {
                ByteArray(info.size).also { outBuf.get(it) }
            } else {
                null
            }
            dec.releaseOutputBuffer(outIdx, false)
            pcm
        } catch (_: Throwable) {
            null
        }
    }

    private fun releaseOpusCodecs() {
        try {
            opusEncoder?.stop()
        } catch (_: Throwable) {
        }
        try {
            opusEncoder?.release()
        } catch (_: Throwable) {
        }
        opusEncoder = null
        try {
            opusDecoder?.stop()
        } catch (_: Throwable) {
        }
        try {
            opusDecoder?.release()
        } catch (_: Throwable) {
        }
        opusDecoder = null
    }

    private fun closeFdPair(pair: Array<ParcelFileDescriptor>?) {
        if (pair == null) return
        for (fd in pair) {
            try {
                fd.close()
            } catch (_: Throwable) {
            }
        }
    }

    companion object {
        private const val TAG = "ShellAudioBridge"
    }
}