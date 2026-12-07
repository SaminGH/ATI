package com.blebridge.android.shell

import android.content.Context
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Application-scoped pairing lifecycle coordinator for Wireless Debugging. Survives Activity
 * backgrounding/recreation while the user switches to Android Settings and keeps both UI
 * listeners and the inline-reply notification synchronized.
 */
class AdbPairingCoordinator internal constructor(
    private val backend: PairingBackend,
    private val notifications: PairingNotificationPort,
    private val executor: ExecutorService,
    private val clock: () -> Long = System::currentTimeMillis,
) {

    enum class PairingPhase {
        IDLE,
        WAITING_FOR_CODE,
        PAIRING,
        PAIRED,
        ERROR,
    }

    data class PairingUiState(
        val phase: PairingPhase,
        val statusMessage: String,
        val detailMessage: String? = null,
        val isBusy: Boolean = false,
        val lastUpdatedMs: Long = 0L,
    )

    internal interface PairingBackend {
        fun isPaired(): Boolean
        fun pairWithCode(code: String, explicitPort: Int?): AdbWirelessManager.PairingResult
        fun launchShellService(explicitPort: Int?): Boolean
    }

    internal interface PairingNotificationPort {
        fun showPairingPrompt(): Boolean
        fun showPairingInProgress(): Boolean
        fun showPairingSuccess(statusMessage: String, detailMessage: String?): Boolean
        fun showPairingError(errorMessage: String): Boolean
    }

    private class ListenerRegistration(val callback: (PairingUiState) -> Unit)

    private val stateLock = Any()
    private val inFlight = AtomicBoolean(false)
    private val listeners = CopyOnWriteArrayList<ListenerRegistration>()

    @Volatile
    private var currentState: PairingUiState = createInitialState()

    private fun createInitialState(): PairingUiState {
        val paired = try {
            backend.isPaired()
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "Unable to read initial paired state: ${t.message ?: t.javaClass.simpleName}")
            false
        }
        return if (paired) {
            PairingUiState(
                phase = PairingPhase.PAIRED,
                statusMessage = "ADB Wireless paired",
                detailMessage = "Paired locally; ready to launch shell audio service.",
                isBusy = false,
                lastUpdatedMs = clock(),
            )
        } else {
            PairingUiState(
                phase = PairingPhase.IDLE,
                statusMessage = "ADB Wireless not paired",
                detailMessage = "Pair with a 6-digit Wireless Debugging code.",
                isBusy = false,
                lastUpdatedMs = clock(),
            )
        }
    }

    fun getState(): PairingUiState = currentState

    fun addListener(listener: (PairingUiState) -> Unit): AutoCloseable {
        val registration = ListenerRegistration(listener)
        listeners.add(registration)
        return AutoCloseable { listeners.remove(registration) }
    }

    fun requestPairingNotification(context: Context): Boolean {
        return requestPairingNotificationInternal()
    }

    internal fun requestPairingNotificationInternal(): Boolean {
        val posted = notifications.showPairingPrompt()
        if (posted) {
            if (!inFlight.get()) {
                updateState(
                    phase = PairingPhase.WAITING_FOR_CODE,
                    statusMessage = "Enter the 6-digit code in the notification",
                    detailMessage = "Switch to Developer options -> Wireless Debugging, then reply in the notification.",
                    isBusy = false,
                )
            }
            BridgeLogStore.i(TAG, "ADB pairing inline-reply notification posted")
        } else {
            if (!inFlight.get()) {
                updateState(
                    phase = PairingPhase.ERROR,
                    statusMessage = "Notification permission required",
                    detailMessage = "Allow notifications to enter the 6-digit pairing code from the notification shade.",
                    isBusy = false,
                )
            }
            BridgeLogStore.w(TAG, "Failed to post ADB pairing notification")
        }
        return posted
    }

    fun submitPairingCode(
        context: Context,
        rawCode: String,
        explicitPort: Int? = null,
        fromNotification: Boolean = false,
    ) {
        submitPairingCodeInternal(rawCode, explicitPort, fromNotification)
    }

    internal fun submitPairingCodeInternal(
        rawCode: String,
        explicitPort: Int? = null,
        fromNotification: Boolean = false,
    ) {
        val normalized = AdbSpake2Plus.normalizePairingCode(rawCode)
        if (normalized == null) {
            BridgeLogStore.w(TAG, "Rejected invalid 6-digit pairing code submission (fromNotification=$fromNotification)")
            if (!inFlight.get()) {
                updateState(
                    phase = PairingPhase.ERROR,
                    statusMessage = "Invalid 6-digit pairing code",
                    detailMessage = "Enter a valid 6-digit Wireless Debugging pairing code.",
                    isBusy = false,
                )
                if (fromNotification) {
                    notifications.showPairingError("Invalid code — enter 6 digits to retry")
                }
            } else if (fromNotification) {
                notifications.showPairingInProgress()
            }
            return
        }

        if (!inFlight.compareAndSet(false, true)) {
            BridgeLogStore.w(TAG, "Ignoring concurrent pairing submission while pairing is already in progress")
            if (fromNotification) {
                notifications.showPairingInProgress()
            }
            return
        }

        if (executor.isShutdown) {
            inFlight.set(false)
            BridgeLogStore.e(TAG, "Pairing executor is shut down; cannot run pairing")
            updateState(
                phase = PairingPhase.ERROR,
                statusMessage = "Pairing worker unavailable",
                detailMessage = "Background pairing executor is shut down.",
                isBusy = false,
            )
            if (fromNotification) {
                notifications.showPairingError("Pairing worker unavailable")
            }
            return
        }

        updateState(
            phase = PairingPhase.PAIRING,
            statusMessage = "Pairing ADB Wireless locally...",
            detailMessage = "Resolving local Wireless Debugging pairing service on 127.0.0.1.",
            isBusy = true,
        )
        if (fromNotification) {
            notifications.showPairingInProgress()
        }

        val started = AtomicBoolean(false)
        val submitFailure = submitGuarded(started) {
            try {
                val res = backend.pairWithCode(normalized, explicitPort)
                if (res.success) {
                    val launched = backend.launchShellService(null)
                    val uiStatus = if (launched) {
                        "ADB Wireless paired and shell active"
                    } else {
                        "ADB Wireless paired (shell pending)"
                    }
                    val detail = if (launched) {
                        res.message
                    } else {
                        "${res.message}. Shell audio service will connect when Wireless Debugging is active."
                    }
                    updateState(
                        phase = PairingPhase.PAIRED,
                        statusMessage = uiStatus,
                        detailMessage = detail,
                        isBusy = false,
                    )
                    val notifTitle = if (launched) {
                        "Paired & Shell Audio Ready"
                    } else {
                        "ADB Wireless Paired (Shell Pending)"
                    }
                    notifications.showPairingSuccess(notifTitle, detail)
                } else {
                    BridgeLogStore.w(TAG, "ADB pairing failed: ${res.message}")
                    updateState(
                        phase = PairingPhase.ERROR,
                        statusMessage = "ADB pairing failed",
                        detailMessage = res.message,
                        isBusy = false,
                    )
                    if (fromNotification) {
                        notifications.showPairingError(res.message)
                    }
                }
            } catch (t: Throwable) {
                val detail = BridgeLogStore.safeThrowableMessage(t, preferSimpleName = true)
                BridgeLogStore.e(TAG, "Unexpected exception during ADB pairing: $detail", t)
                updateState(
                    phase = PairingPhase.ERROR,
                    statusMessage = "ADB pairing error",
                    detailMessage = detail,
                    isBusy = false,
                )
                if (fromNotification) {
                    notifications.showPairingError(detail)
                }
            } finally {
                inFlight.set(false)
            }
        }
        if (submitFailure != null) {
            inFlight.set(false)
            val detail = BridgeLogStore.safeThrowableMessage(submitFailure, preferSimpleName = true)
            BridgeLogStore.e(TAG, "Pairing executor rejected task: $detail", submitFailure)
            updateState(
                phase = PairingPhase.ERROR,
                statusMessage = "Pairing worker unavailable",
                detailMessage = detail,
                isBusy = false,
            )
            if (fromNotification) {
                notifications.showPairingError("Pairing worker unavailable")
            }
        }
    }

    fun launchShellIfPaired(context: Context, explicitPort: Int? = null) {
        launchShellIfPairedInternal(explicitPort)
    }

    internal fun launchShellIfPairedInternal(explicitPort: Int? = null) {
        val paired = try {
            backend.isPaired()
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "Unable to check paired state: ${t.message ?: t.javaClass.simpleName}")
            false
        }
        if (!paired) {
            BridgeLogStore.w(TAG, "Cannot launch ADB shell service before pairing")
            if (!inFlight.get()) {
                updateState(
                    phase = PairingPhase.IDLE,
                    statusMessage = "ADB Wireless not paired",
                    detailMessage = "Pair with a 6-digit Wireless Debugging code first.",
                    isBusy = false,
                )
            }
            return
        }

        if (!inFlight.compareAndSet(false, true)) {
            BridgeLogStore.w(TAG, "Ignoring shell launch request while pairing operation is in progress")
            return
        }

        if (executor.isShutdown) {
            inFlight.set(false)
            BridgeLogStore.e(TAG, "Pairing executor is shut down; cannot launch shell service")
            updateState(
                phase = PairingPhase.ERROR,
                statusMessage = "Shell launch unavailable",
                detailMessage = "Background pairing executor is shut down.",
                isBusy = false,
            )
            return
        }

        updateState(
            phase = PairingPhase.PAIRING,
            statusMessage = "Launching ADB shell audio service...",
            detailMessage = "Connecting to local _adb-tls-connect._tcp service.",
            isBusy = true,
        )

        val started = AtomicBoolean(false)
        val submitFailure = submitGuarded(started) {
            try {
                val launched = backend.launchShellService(explicitPort)
                if (launched) {
                    updateState(
                        phase = PairingPhase.PAIRED,
                        statusMessage = "ADB Wireless paired and shell active",
                        detailMessage = "Shell audio service launched on localhost.",
                        isBusy = false,
                    )
                } else {
                    BridgeLogStore.w(TAG, "ADB shell service launch failed")
                    updateState(
                        phase = PairingPhase.ERROR,
                        statusMessage = "Shell launch failed",
                        detailMessage = "Ensure Wireless Debugging is enabled and try again.",
                        isBusy = false,
                    )
                }
            } catch (t: Throwable) {
                val detail = BridgeLogStore.safeThrowableMessage(t, preferSimpleName = true)
                BridgeLogStore.e(TAG, "Unexpected exception during ADB shell launch: $detail", t)
                updateState(
                    phase = PairingPhase.ERROR,
                    statusMessage = "Shell launch error",
                    detailMessage = detail,
                    isBusy = false,
                )
            } finally {
                inFlight.set(false)
            }
        }
        if (submitFailure != null) {
            inFlight.set(false)
            val detail = BridgeLogStore.safeThrowableMessage(submitFailure, preferSimpleName = true)
            BridgeLogStore.e(TAG, "Shell launch executor rejected task: $detail", submitFailure)
            updateState(
                phase = PairingPhase.ERROR,
                statusMessage = "Shell launch unavailable",
                detailMessage = detail,
                isBusy = false,
            )
        }
    }

    private fun submitGuarded(started: AtomicBoolean, block: () -> Unit): Throwable? {
        return try {
            val future = executor.submit(Runnable {
                started.set(true)
                block()
            })
            if (future.isDone && !started.get()) {
                extractFutureFailure(future)
            } else {
                null
            }
        } catch (t: Throwable) {
            t
        }
    }

    private fun extractFutureFailure(future: Future<*>): Throwable {
        return try {
            future.get()
            IllegalStateException("Executor completed task future without executing task")
        } catch (ee: ExecutionException) {
            ee.cause ?: ee
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
            ie
        } catch (t: Throwable) {
            t
        }
    }

    private fun updateState(
        phase: PairingPhase,
        statusMessage: String,
        detailMessage: String?,
        isBusy: Boolean,
    ) {
        val next = synchronized(stateLock) {
            val state = PairingUiState(
                phase = phase,
                statusMessage = statusMessage,
                detailMessage = detailMessage,
                isBusy = isBusy,
                lastUpdatedMs = clock(),
            )
            currentState = state
            state
        }
        notifyListeners(next)
    }

    private fun notifyListeners(state: PairingUiState) {
        for (registration in listeners) {
            CrashGuard.runGuarded(TAG, "notifyListener") {
                registration.callback(state)
            }
        }
    }

    companion object {
        private const val TAG = "AdbPairingCoordinator"

        @Volatile
        private var instance: AdbPairingCoordinator? = null

        fun getInstance(context: Context): AdbPairingCoordinator {
            val existing = instance
            if (existing != null) {
                return existing
            }
            return synchronized(this) {
                instance ?: createDefaultInstance(context).also { instance = it }
            }
        }

        private fun createDefaultInstance(context: Context): AdbPairingCoordinator {
            val appCtx = context.applicationContext ?: context
            val manager = AdbWirelessManager(appCtx)
            val backend = object : PairingBackend {
                override fun isPaired(): Boolean = manager.isPaired()
                override fun pairWithCode(code: String, explicitPort: Int?): AdbWirelessManager.PairingResult =
                    manager.pairWithCode(code, explicitPort)
                override fun launchShellService(explicitPort: Int?): Boolean =
                    manager.launchShellService(explicitPort)
            }
            val notificationPort = object : PairingNotificationPort {
                override fun showPairingPrompt(): Boolean =
                    AdbPairingNotificationHelper.showPairingPrompt(appCtx)
                override fun showPairingInProgress(): Boolean =
                    AdbPairingNotificationHelper.showPairingInProgress(appCtx)
                override fun showPairingSuccess(statusMessage: String, detailMessage: String?): Boolean =
                    AdbPairingNotificationHelper.showPairingSuccess(appCtx, statusMessage, detailMessage)
                override fun showPairingError(errorMessage: String): Boolean =
                    AdbPairingNotificationHelper.showPairingError(appCtx, errorMessage)
            }
            val worker = CrashGuard.wrapExecutor(
                TAG,
                Executors.newSingleThreadExecutor { runnable ->
                    Thread(runnable, "adb-pairing-worker").apply { isDaemon = true }
                },
            )
            return AdbPairingCoordinator(
                backend = backend,
                notifications = notificationPort,
                executor = worker,
            )
        }
    }
}
