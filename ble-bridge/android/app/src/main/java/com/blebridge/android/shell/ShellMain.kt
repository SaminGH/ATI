package com.blebridge.android.shell

import android.annotation.SuppressLint
import android.app.Application
import android.content.AttributionSource
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.os.Binder
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.util.Log
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Entry point executed via ADB `app_process` under `com.android.shell` (`UID == 2000`).
 * Bootstraps an isolated shell [Context], publishes an [IShellAudioBridge] binder to
 * [ShellBinderProvider], and streams bidirectional call PCM over the supplied pipe descriptors.
 */
object ShellMain {

    private const val TAG = "BleBridgeShell"
    private const val DEFAULT_PACKAGE = "com.blebridge.android"

    private class ShellAttributionContext(base: Context) : ContextWrapper(base) {
        override fun getApplicationContext(): Context = this

        override fun getPackageName(): String = "com.android.shell"

        override fun getOpPackageName(): String = "com.android.shell"

        override fun getAttributionSource(): AttributionSource {
            return AttributionSource.Builder(Process.myUid())
                .setPackageName("com.android.shell")
                .build()
        }
    }

    private class ShellAudioBridgeStub(
        private val shellContext: Context,
        private val bridgeVersion: Int,
        private val hostUid: Int,
        private val hostPackage: String,
    ) : IShellAudioBridge.Stub() {

        @Volatile
        private var running = false
        private var audioRecord: AudioRecord? = null
        private var audioTrack: AudioTrack? = null
        private var downFd: ParcelFileDescriptor? = null
        private var upFd: ParcelFileDescriptor? = null

        private fun verifyCaller() {
            val uid = Binder.getCallingUid()
            if (hostUid > 0 && uid != hostUid && uid != Process.SHELL_UID && uid != Process.ROOT_UID) {
                throw SecurityException("Unauthorized caller uid=$uid")
            }
        }

        @SuppressLint("MissingPermission")
        override fun open(
            sampleRate: Int,
            method: String?,
            dumpSec: Int,
            downWrite: ParcelFileDescriptor?,
            upRead: ParcelFileDescriptor?,
            token: String?,
        ): String {
            verifyCaller()
            close()
            if (downWrite == null || upRead == null) {
                return "error: missing file descriptors"
            }
            val effectiveRate = if (sampleRate in 8000..48000) sampleRate else 16000
            val minRecBuf = AudioRecord.getMinBufferSize(
                effectiveRate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(effectiveRate / 5)

            val recordSource = if (method == "voice_call") {
                MediaRecorder.AudioSource.VOICE_CALL
            } else {
                MediaRecorder.AudioSource.VOICE_COMMUNICATION
            }

            val recorder = try {
                AudioRecord.Builder()
                    .setAudioSource(recordSource)
                    .setAudioFormat(
                        AudioFormat.Builder()
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setSampleRate(effectiveRate)
                            .setChannelMask(AudioFormat.CHANNEL_IN_MONO)
                            .build(),
                    )
                    .setBufferSizeInBytes(minRecBuf * 2)
                    .build()
            } catch (t: Throwable) {
                return "error: recorder ${t.message}"
            }

            val minTrackBuf = AudioTrack.getMinBufferSize(
                effectiveRate,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(effectiveRate / 5)

            val track = try {
                AudioTrack.Builder()
                    .setAudioAttributes(
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                            .build(),
                    )
                    .setAudioFormat(
                        AudioFormat.Builder()
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setSampleRate(effectiveRate)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                            .build(),
                    )
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .setBufferSizeInBytes(minTrackBuf * 2)
                    .build()
            } catch (t: Throwable) {
                recorder.release()
                return "error: track ${t.message}"
            }

            downFd = downWrite
            upFd = upRead
            audioRecord = recorder
            audioTrack = track
            running = true

            val frameBytes = (effectiveRate / 50) * 2
            Thread({
                Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
                val pcmBuf = ByteArray(frameBytes)
                try {
                    recorder.startRecording()
                    FileOutputStream(downWrite.fileDescriptor).use { out ->
                        while (running) {
                            val read = recorder.read(pcmBuf, 0, pcmBuf.size)
                            if (read > 0) {
                                out.write(pcmBuf, 0, read)
                            }
                        }
                    }
                } catch (t: Throwable) {
                    if (running) {
                        Log.w(TAG, "shell-downlink error: ${t.message ?: t.javaClass.simpleName}", t)
                    } else {
                        Log.d(TAG, "shell-downlink stopped: ${t.javaClass.simpleName}")
                    }
                }
            }, "shell-downlink").start()

            Thread({
                Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)
                val pcmBuf = ByteArray(frameBytes)
                try {
                    track.play()
                    FileInputStream(upRead.fileDescriptor).use { input ->
                        while (running) {
                            var off = 0
                            while (off < pcmBuf.size && running) {
                                val r = input.read(pcmBuf, off, pcmBuf.size - off)
                                if (r < 0) {
                                    running = false
                                    break
                                }
                                off += r
                            }
                            if (off > 0 && running) {
                                track.write(pcmBuf, 0, off)
                            }
                        }
                    }
                } catch (t: Throwable) {
                    if (running) {
                        Log.w(TAG, "shell-uplink error: ${t.message ?: t.javaClass.simpleName}", t)
                    } else {
                        Log.d(TAG, "shell-uplink stopped: ${t.javaClass.simpleName}")
                    }
                }
            }, "shell-uplink").start()

            return "ok rate=$effectiveRate source=$recordSource"
        }

        override fun close() {
            verifyCaller()
            running = false
            try {
                audioRecord?.stop()
            } catch (_: Throwable) {
            }
            try {
                audioRecord?.release()
            } catch (_: Throwable) {
            }
            audioRecord = null
            try {
                audioTrack?.stop()
            } catch (_: Throwable) {
            }
            try {
                audioTrack?.release()
            } catch (_: Throwable) {
            }
            audioTrack = null
            try {
                downFd?.close()
            } catch (_: Throwable) {
            }
            try {
                upFd?.close()
            } catch (_: Throwable) {
            }
            downFd = null
            upFd = null
        }

        override fun exit() {
            verifyCaller()
            close()
            exitProcess(0)
        }

        override fun version(): Int = bridgeVersion

        override fun probe(): String {
            verifyCaller()
            return "uid=${Process.myUid()} sdk=${Build.VERSION.SDK_INT} active=$running"
        }

        override fun callState(): String {
            verifyCaller()
            val am = shellContext.getSystemService(AudioManager::class.java)
            return am?.mode?.toString() ?: "-1"
        }

        override fun callEnd(): String {
            verifyCaller()
            close()
            return "closed"
        }

        override fun tryInCallMode(enable: Boolean): String {
            verifyCaller()
            val am = shellContext.getSystemService(AudioManager::class.java) ?: return "no_am"
            return try {
                am.mode = if (enable) AudioManager.MODE_IN_COMMUNICATION else AudioManager.MODE_NORMAL
                "mode=${am.mode}"
            } catch (t: Throwable) {
                "error:${t.message}"
            }
        }

        override fun recoverDownlink(): String {
            verifyCaller()
            return if (running) "running" else "idle"
        }

        override fun recapture(): String {
            verifyCaller()
            return if (running) "recaptured" else "idle"
        }

        override fun grantSelf(permission: String?): String {
            verifyCaller()
            val perm = permission?.trim().orEmpty()
            if (perm.isEmpty() || !perm.startsWith("android.permission.")) {
                return "ignored"
            }
            return try {
                val pm: PackageManager = shellContext.packageManager
                val method = pm.javaClass.getMethod(
                    "grantRuntimePermission",
                    String::class.java,
                    String::class.java,
                    android.os.UserHandle::class.java,
                )
                method.invoke(pm, hostPackage, perm, Process.myUserHandle())
                "granted"
            } catch (t: Throwable) {
                Log.w(TAG, "grantSelf($hostPackage, $perm) failed", t)
                "error:${t.javaClass.simpleName}"
            }
        }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val token = System.getenv("BLEBRIDGE_TOKEN").orEmpty()
        val version = System.getenv("BLEBRIDGE_VERSION")?.toIntOrNull() ?: 1
        val pkg = System.getenv("BLEBRIDGE_PACKAGE")?.takeIf { it.matches(Regex("[a-zA-Z0-9_.]+")) }
            ?: DEFAULT_PACKAGE
        if (token.length < 16) {
            Log.e(TAG, "Missing shell handover token; exiting")
            exitProcess(1)
        }

        Looper.prepareMainLooper()
        val baseContext = obtainSystemContext()
        val shellContext = ShellAttributionContext(baseContext)
        attachApplication(shellContext)

        val hostUid = try {
            shellContext.packageManager.getApplicationInfo(pkg, 0).uid
        } catch (t: Throwable) {
            Log.w(TAG, "Unable to resolve host UID for package=$pkg", t)
            -1
        }
        val authority = "$pkg.shell"
        val stub = ShellAudioBridgeStub(shellContext, version, hostUid, pkg)
        val apkPath = System.getProperty("java.class.path").orEmpty().substringBefore(':')

        Thread({
            try {
                handoverLoop(authority, apkPath, stub, token)
            } catch (t: Throwable) {
                Log.e(TAG, "blebridge-handover thread failed", t)
            }
        }, "blebridge-handover").start()

        Looper.loop()
    }

    private fun obtainSystemContext(): Context {
        val atClass = Class.forName("android.app.ActivityThread")
        val ctor = atClass.getDeclaredConstructor().apply { isAccessible = true }
        val thread = ctor.newInstance()
        atClass.getDeclaredField("sCurrentActivityThread").apply { isAccessible = true }.set(null, thread)
        atClass.getDeclaredField("mSystemThread").apply { isAccessible = true }.setBoolean(thread, true)
        return atClass.getDeclaredMethod("getSystemContext").invoke(thread) as Context
    }

    private fun attachApplication(context: Context) {
        try {
            val atClass = Class.forName("android.app.ActivityThread")
            val thread = atClass.getDeclaredField("sCurrentActivityThread").apply { isAccessible = true }.get(null)
            val app = Application()
            ContextWrapper::class.java.getDeclaredMethod("attachBaseContext", Context::class.java)
                .apply { isAccessible = true }
                .invoke(app, context)
            atClass.getDeclaredField("mInitialApplication").apply { isAccessible = true }.set(thread, app)
        } catch (t: Throwable) {
            Log.w(TAG, "attachApplication failed: ${t.javaClass.simpleName}", t)
        }
    }

    private fun handoverLoop(authority: String, apkPath: String, stub: ShellAudioBridgeStub, token: String) {
        var attempts = 0
        while (true) {
            if (apkPath.isNotEmpty() && !File(apkPath).exists()) {
                exitProcess(0)
            }
            val reply = try {
                val bundle = Bundle().apply {
                    putBinder(ShellBinderProvider.EXTRA_BINDER, stub.asBinder())
                    putString(ShellBinderProvider.EXTRA_TOKEN, token)
                }
                callProviderExternal(authority, bundle)
            } catch (t: Throwable) {
                Log.w(TAG, "callProviderExternal($authority) failed: ${t.message ?: t.javaClass.simpleName}", t)
                null
            }
            if (reply?.getBoolean(ShellBinderProvider.EXTRA_STALE) == true) {
                exitProcess(0)
            }
            val clientBinder = reply?.getBinder(ShellBinderProvider.EXTRA_CLIENT)
            if (clientBinder == null) {
                attempts++
                if (attempts > 600) {
                    exitProcess(0)
                }
                Thread.sleep(3000L)
                continue
            }
            attempts = 0
            val latch = CountDownLatch(1)
            try {
                clientBinder.linkToDeath({ latch.countDown() }, 0)
                while (clientBinder.isBinderAlive && !latch.await(60L, TimeUnit.SECONDS)) {
                    if (apkPath.isNotEmpty() && !File(apkPath).exists()) {
                        exitProcess(0)
                    }
                }
            } catch (t: Throwable) {
                Log.w(TAG, "Client binder death watch failed: ${t.message ?: t.javaClass.simpleName}", t)
            }
            Thread.sleep(2000L)
        }
    }

    private fun callProviderExternal(authority: String, extras: Bundle): Bundle? {
        val am = Class.forName("android.app.ActivityManager")
            .getDeclaredMethod("getService")
            .invoke(null) ?: return null
        val tokenBinder = Binder()
        val holder = am.javaClass.getMethod(
            "getContentProviderExternal",
            String::class.java,
            Int::class.javaPrimitiveType,
            IBinder::class.java,
            String::class.java,
        ).invoke(am, authority, 0, tokenBinder, null) ?: return null

        return try {
            val provider = holder.javaClass.getField("provider").get(holder) ?: return null
            val callMethod = provider.javaClass.methods.firstOrNull {
                it.name == "call" && it.parameterTypes.size == 5 && it.parameterTypes[0] == AttributionSource::class.java
            } ?: return null
            val attr = AttributionSource.Builder(Process.myUid())
                .setPackageName("com.android.shell")
                .build()
            callMethod.invoke(provider, attr, authority, ShellBinderProvider.METHOD_ATTACH, null, extras) as? Bundle
        } finally {
            try {
                am.javaClass.getMethod(
                    "removeContentProviderExternalAsUser",
                    String::class.java,
                    IBinder::class.java,
                    Int::class.javaPrimitiveType,
                ).invoke(am, authority, tokenBinder, 0)
            } catch (_: Throwable) {
            }
        }
    }
}
