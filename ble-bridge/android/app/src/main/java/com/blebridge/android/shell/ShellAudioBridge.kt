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
import com.blebridge.android.AudioBridgeDelegate
import com.blebridge.android.BridgeService
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

interface ShellAudioHost {
    fun hasRecordAudioPermission(): Boolean
    fun expectedShellToken(): String
    fun sendAudioPayload(plaintext: ByteArray, batchCount: Int = 1): Boolean
    fun isBridgeAlive(): Boolean
    fun getActiveBridge(): IShellAudioBridge?
    fun clearActiveBridge()
}

private class ServiceShellAudioHost(
    private val service: BridgeService,
) : ShellAudioHost {
    override fun hasRecordAudioPermission(): Boolean {
        return CrashGuard.runGuarded("ShellAudioBridge", "hasRecordAudioPermission", fallback = false) {
            service.checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED
        }
    }

    override fun expectedShellToken(): String = ShellBinderProvider.expectedShellToken(service)

    override fun sendAudioPayload(plaintext: ByteArray, batchCount: Int): Boolean =
        service.sendAudioPayload(plaintext, batchCount)

    override fun isBridgeAlive(): Boolean = ShellBinderProvider.isBridgeAlive()

    override fun getActiveBridge(): IShellAudioBridge? = ShellBinderProvider.activeBridge

    override fun clearActiveBridge() = ShellBinderProvider.clearActiveBridge()
}

/**
 * Manages live call audio capture/playback across BLE Channel 3/4.
 * Uses [IShellAudioBridge] over pipe [ParcelFileDescriptor] pairs when ADB shell service is
 * attached, and falls back gracefully to local [AudioRecord]/[AudioTrack] on [DeadObjectException]
 * or unprivileged startup.
 */
class ShellAudioBridge(
    private val host: ShellAudioHost,
) : AudioBridgeDelegate {

    constructor(service: BridgeService) : this(ServiceShellAudioHost(service))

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
    private val codecLock = Any()

    override fun isAudioReady(): Pair<Boolean, String> {
        if (host.isBridgeAlive()) {
            try {
                val bridge = host.getActiveBridge()
                if (bridge != null) {
                    val probe = bridge.probe().orEmpty()
                    return true to if (probe.isNotEmpty()) "shell:$probe" else "shell:ready"
                }
            } catch (dead: DeadObjectException) {
                BridgeLogStore.w(TAG, "Shell bridge binder died during probe(); falling back to local audio", dead)
                host.clearActiveBridge()
                return localPermissionCheck()
            } catch (remote: RemoteException) {
                BridgeLogStore.w(TAG, "Shell bridge RemoteException during probe(); falling back to local audio", remote)
                return localPermissionCheck()
            } catch (t: Throwable) {
                CrashGuard.recordGuardedFailure(TAG, "isAudioReady.probe", t)
                return localPermissionCheck()
            }
        }
        return localPermissionCheck()
    }

    private fun localPermissionCheck(): Pair<Boolean, String> {
        val granted = CrashGuard.runGuarded(TAG, "localPermissionCheck", fallback = false) {
            host.hasRecordAudioPermission()
        }
        return if (granted) {
            true to "local:mic"
        } else {
            false to "audio permission or ADB shell required"
        }
    }

    @Synchronized
    fun startCallAudio() {
        CrashGuard.runGuarded(TAG, "startCallAudio") {
            if (running) return@runGuarded
            rxQueue.clear()
            txSeq.set(0)
            initOpusCodecs()

            if (tryStartShellPipes()) {
                running = true
                startDownlinkThread(fromShellPipe = true)
                startUplinkThread(toShellPipe = true)
                return@runGuarded
            }

            if (tryStartLocalAudio()) {
                running = true
                startDownlinkThread(fromShellPipe = false)
                startUplinkThread(toShellPipe = false)
                return@runGuarded
            }

            releaseOpusCodecs()
        }
    }

    override fun onAudioRx(decryptedFrame: ByteArray) {
        CrashGuard.runGuarded(TAG, "onAudioRx") {
            if (!running) return@runGuarded
            val telemetry = AudioCodecPipeline.unpackTelemetry(decryptedFrame)
            if (telemetry != null) {
                if (telemetry.kind == "vq") {
                    onVoiceQualityTelemetry(telemetry.metric0, telemetry.metric1, telemetry.routeKind)
                }
                return@runGuarded
            }
            val decoded = AudioCodecPipeline.unpackAudioFrames(decryptedFrame) ?: return@runGuarded
            if (decoded.frames.isEmpty()) return@runGuarded
            for (rawFrame in decoded.frames) {
                val pcm16k = decodeFrameToPcm16k(decoded.codec, rawFrame) ?: continue
                while (!rxQueue.offer(pcm16k)) {
                    rxQueue.poll()
                }
            }
        }
    }

    override fun onVoiceQualityTelemetry(metric0: Long, metric1: Long, routeKind: Int) {
        CrashGuard.runGuarded(TAG, "onVoiceQualityTelemetry") {
            val total = metric0.coerceAtLeast(1L)
            val dropPermille = (((total - metric1).coerceAtLeast(0L) * 1000L) / total).toInt()
            adaptiveLevel = AudioCodecPipeline.selectAdaptiveOpusLevel(adaptiveLevel, dropPermille)
        }
    }

    @Synchronized
    override fun close() {
        CrashGuard.runGuarded(TAG, "close") {
            running = false
            val dThread = downThread
            val uThread = upThread
            downThread = null
            upThread = null
            dThread?.interrupt()
            uThread?.interrupt()

            if (host.isBridgeAlive()) {
                try {
                    host.getActiveBridge()?.close()
                } catch (t: Throwable) {
                    BridgeLogStore.w(TAG, "Shell bridge close failed; clearing active bridge", t)
                    host.clearActiveBridge()
                }
            }
            CrashGuard.runGuarded(TAG, "close.downPipeRead") {
                downPipeRead?.close()
            }
            CrashGuard.runGuarded(TAG, "close.upPipeWrite") {
                upPipeWrite?.close()
            }
            downPipeRead = null
            upPipeWrite = null

            CrashGuard.runGuarded(TAG, "close.fallbackRecord.stop") {
                fallbackRecord?.stop()
            }
            CrashGuard.runGuarded(TAG, "close.fallbackTrack.stop") {
                fallbackTrack?.stop()
            }

            dThread?.let { thread ->
                CrashGuard.runGuarded(TAG, "close.joinDownThread") {
                    thread.join(THREAD_JOIN_TIMEOUT_MS)
                }
            }
            uThread?.let { thread ->
                CrashGuard.runGuarded(TAG, "close.joinUpThread") {
                    thread.join(THREAD_JOIN_TIMEOUT_MS)
                }
            }

            CrashGuard.runGuarded(TAG, "close.fallbackRecord.release") {
                fallbackRecord?.release()
            }
            fallbackRecord = null

            CrashGuard.runGuarded(TAG, "close.fallbackTrack.release") {
                fallbackTrack?.release()
            }
            fallbackTrack = null

            releaseOpusCodecs()
            rxQueue.clear()
        }
    }

    private fun tryStartShellPipes(): Boolean {
        val bridge = host.getActiveBridge() ?: return false
        var downPair: Array<ParcelFileDescriptor>? = null
        var upPair: Array<ParcelFileDescriptor>? = null
        return try {
            downPair = ParcelFileDescriptor.createPipe()
            upPair = ParcelFileDescriptor.createPipe()
            val status: String? = bridge.open(
                AudioCodecPipeline.SAMPLE_RATE_OPUS,
                "voice_call",
                0,
                downPair[1],
                upPair[0],
                host.expectedShellToken(),
            )
            CrashGuard.runGuarded(TAG, "closeWritePipeEnd") { downPair[1].close() }
            CrashGuard.runGuarded(TAG, "closeReadPipeEnd") { upPair[0].close() }
            if (status == null || status.startsWith("error")) {
                BridgeLogStore.w(TAG, "Shell audio bridge open rejected: status=${status ?: "null"}")
                CrashGuard.runGuarded(TAG, "closeDownPipe0") { downPair[0].close() }
                CrashGuard.runGuarded(TAG, "closeUpPipe1") { upPair[1].close() }
                false
            } else {
                downPipeRead = downPair[0]
                upPipeWrite = upPair[1]
                true
            }
        } catch (dead: DeadObjectException) {
            BridgeLogStore.w(TAG, "Shell bridge binder died during open(); falling back", dead)
            host.clearActiveBridge()
            closeFdPair(downPair)
            closeFdPair(upPair)
            false
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "Shell audio open failed; using fallback", t)
            closeFdPair(downPair)
            closeFdPair(upPair)
            false
        }
    }

    @SuppressLint("MissingPermission")
    private fun tryStartLocalAudio(): Boolean {
        if (!host.hasRecordAudioPermission()) {
            return false
        }
        var rec: AudioRecord? = null
        var trk: AudioTrack? = null
        return try {
            val rate = AudioCodecPipeline.SAMPLE_RATE_OPUS
            val minRec = AudioRecord.getMinBufferSize(
                rate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(rate / 5)
            rec = AudioRecord.Builder()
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
            if (rec.state != AudioRecord.STATE_INITIALIZED) {
                throw IllegalStateException("AudioRecord failed to initialize (state=${rec.state})")
            }

            val minTrack = AudioTrack.getMinBufferSize(
                rate,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(rate / 5)
            trk = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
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
            if (trk.state != AudioTrack.STATE_INITIALIZED) {
                throw IllegalStateException("AudioTrack failed to initialize (state=${trk.state})")
            }
            fallbackRecord = rec
            fallbackTrack = trk
            true
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "Local fallback audio init failed", t)
            CrashGuard.runGuarded(TAG, "tryStartLocalAudio.releaseRec") { rec?.release() }
            CrashGuard.runGuarded(TAG, "tryStartLocalAudio.releaseTrack") { trk?.release() }
            false
        }
    }

    private fun startDownlinkThread(fromShellPipe: Boolean) {
        val thread = Thread({
            var pipeIn: FileInputStream? = null
            try {
                CrashGuard.runGuarded(TAG, "downlinkThread") {
                    Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
                    val ulawChunk = ByteArray(AudioCodecPipeline.FRAME_BYTES_40MS_16K)
                    pipeIn = if (fromShellPipe) {
                        downPipeRead?.fileDescriptor?.let { FileInputStream(it) }
                    } else {
                        fallbackRecord?.startRecording()
                        null
                    }
                    while (running) {
                        var offset = 0
                        while (offset < ulawChunk.size && running) {
                            val read = if (pipeIn != null) {
                                pipeIn!!.read(ulawChunk, offset, ulawChunk.size - offset)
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
                        host.sendAudioPayload(encodedPacket, batchCount)
                    }
                }
            } finally {
                CrashGuard.runGuarded(TAG, "downlinkThread.closePipeIn") {
                    pipeIn?.close()
                }
            }
        }, "audio-downlink")
        downThread = thread
        thread.start()
    }

    private fun startUplinkThread(toShellPipe: Boolean) {
        val thread = Thread({
            var pipeOut: FileOutputStream? = null
            try {
                CrashGuard.runGuarded(TAG, "uplinkThread") {
                    Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
                    pipeOut = if (toShellPipe) {
                        upPipeWrite?.fileDescriptor?.let { FileOutputStream(it) }
                    } else {
                        fallbackTrack?.play()
                        null
                    }
                    while (running) {
                        val pcm = rxQueue.poll(100L, TimeUnit.MILLISECONDS) ?: continue
                        if (pipeOut != null) {
                            pipeOut!!.write(pcm)
                        } else {
                            fallbackTrack?.write(pcm, 0, pcm.size)
                        }
                    }
                }
            } finally {
                CrashGuard.runGuarded(TAG, "uplinkThread.closePipeOut") {
                    pipeOut?.close()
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
        synchronized(codecLock) {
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
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "Opus MediaCodec init failed; falling back to u-law", t)
                releaseOpusCodecsLocked()
                activeCodec = AudioCodecPipeline.CODEC_ULAW
            }
        }
    }

    private fun encodeOpusFrame(pcm20ms: ByteArray): ByteArray? {
        synchronized(codecLock) {
            if (!running) return null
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
                var attempts = 0
                while (attempts++ < MAX_CODEC_DRAIN_ITERS) {
                    val outIdx = enc.dequeueOutputBuffer(info, 5_000L)
                    if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        BridgeLogStore.d(TAG, "Opus encoder output format changed")
                        continue
                    }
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
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "encodeOpusFrame failed", t)
                null
            }
        }
    }

    private fun decodeFrameToPcm16k(codec: Byte, rawFrame: ByteArray): ByteArray? {
        if (codec == AudioCodecPipeline.CODEC_ULAW) {
            return AudioCodecPipeline.decodeUlaw8kToPcm16k(rawFrame)
        }
        synchronized(codecLock) {
            if (!running) return null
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
                var pcm: ByteArray? = null
                var attempts = 0
                while (attempts++ < MAX_CODEC_DRAIN_ITERS) {
                    val outIdx = dec.dequeueOutputBuffer(info, 5_000L)
                    if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        BridgeLogStore.d(TAG, "Opus decoder output format changed")
                        continue
                    }
                    if (outIdx < 0) break
                    val outBuf = dec.getOutputBuffer(outIdx)
                    val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                    val result = if (!isConfig && outBuf != null && info.size > 0) {
                        ByteArray(info.size).also { outBuf.get(it) }
                    } else {
                        null
                    }
                    dec.releaseOutputBuffer(outIdx, false)
                    if (!isConfig) {
                        pcm = result
                        break
                    }
                }
                pcm
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "decodeFrameToPcm16k failed", t)
                null
            }
        }
    }

    private fun releaseOpusCodecs() {
        synchronized(codecLock) {
            releaseOpusCodecsLocked()
        }
    }

    private fun releaseOpusCodecsLocked() {
        CrashGuard.runGuarded(TAG, "releaseOpusCodecs.encStop") {
            opusEncoder?.stop()
        }
        CrashGuard.runGuarded(TAG, "releaseOpusCodecs.encRelease") {
            opusEncoder?.release()
        }
        opusEncoder = null
        CrashGuard.runGuarded(TAG, "releaseOpusCodecs.decStop") {
            opusDecoder?.stop()
        }
        CrashGuard.runGuarded(TAG, "releaseOpusCodecs.decRelease") {
            opusDecoder?.release()
        }
        opusDecoder = null
    }

    private fun closeFdPair(pair: Array<ParcelFileDescriptor>?) {
        if (pair == null) return
        for (fd in pair) {
            CrashGuard.runGuarded(TAG, "closeFdPair") {
                fd.close()
            }
        }
    }

    companion object {
        private const val TAG = "ShellAudioBridge"
        private const val THREAD_JOIN_TIMEOUT_MS = 500L
        private const val MAX_CODEC_DRAIN_ITERS = 16
    }
}
