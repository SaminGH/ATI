package com.blebridge.android.shell

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Accepts binder handover from the ADB shell-UID process (`UID == 2000`) via ContentProvider
 * `call("attach")`, enforcing constant token verification and death-recipient cleanup.
 */
class ShellBinderProvider : ContentProvider() {

    override fun onCreate(): Boolean {
        return CrashGuard.runGuarded(TAG, "onCreate", fallback = true) {
            context?.let { BridgeLogStore.init(it) }
            BridgeLogStore.i(TAG, "ShellBinderProvider created")
            true
        }
    }

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        return CrashGuard.runGuarded(TAG, "call($method)", fallback = null) {
            if (method != METHOD_ATTACH || extras == null) {
                return@runGuarded null
            }
            val ctx = context ?: return@runGuarded null
            val callingUid = Binder.getCallingUid()
            if (!isAuthorizedShellUid(callingUid)) {
                BridgeLogStore.w(TAG, "Rejected shell attach from unauthorized uid=$callingUid")
                return@runGuarded null
            }

            val presentedToken = extras.getString(EXTRA_TOKEN).orEmpty()
            val expectedToken = expectedShellToken(ctx)
            if (!isTokenMatch(presentedToken, expectedToken)) {
                BridgeLogStore.w(TAG, "Shell process presented stale or invalid token")
                return@runGuarded Bundle().apply {
                    putBoolean(EXTRA_STALE, true)
                }
            }

            val rawBinder = extras.getBinder(EXTRA_BINDER) ?: return@runGuarded null
            val iface = IShellAudioBridge.Stub.asInterface(rawBinder) ?: return@runGuarded null
            onBinderAttached(rawBinder, iface)

            Bundle().apply {
                putBinder(EXTRA_CLIENT, clientAnchorBinder)
            }
        }
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    companion object {
        private const val TAG = "ShellBinderProvider"
        const val SHELL_UID = 2000
        const val ROOT_UID = 0
        const val METHOD_ATTACH = "attach"
        const val EXTRA_TOKEN = "token"
        const val EXTRA_BINDER = "binder"
        const val EXTRA_CLIENT = "client"
        const val EXTRA_STALE = "stale"
        const val PREFS_SHELL = "blebridge_shell"
        const val KEY_SHELL_TOKEN = "shell_token"

        private val binderLock = Any()

        @Volatile
        var activeBridge: IShellAudioBridge? = null
            private set

        private val clientAnchorBinder: Binder by lazy { Binder() }
        private val attachListeners = CopyOnWriteArrayList<(IShellAudioBridge?) -> Unit>()

        fun addAttachListener(listener: (IShellAudioBridge?) -> Unit) {
            attachListeners.addIfAbsent(listener)
        }

        fun removeAttachListener(listener: (IShellAudioBridge?) -> Unit) {
            attachListeners.remove(listener)
        }

        fun isBridgeAlive(): Boolean {
            return CrashGuard.runGuarded(TAG, "isBridgeAlive", fallback = false) {
                val binder = activeBridge?.asBinder() ?: return@runGuarded false
                binder.isBinderAlive && binder.pingBinder()
            }
        }

        fun clearActiveBridge() {
            synchronized(binderLock) {
                activeBridge = null
            }
            notifyAttachListenersGuarded(null)
        }

        fun expectedShellToken(context: Context): String {
            return CrashGuard.runGuarded(TAG, "expectedShellToken", fallback = "") {
                context.getSharedPreferences(PREFS_SHELL, Context.MODE_PRIVATE)
                    .getString(KEY_SHELL_TOKEN, "")
                    .orEmpty()
            }
        }

        fun persistShellToken(context: Context, token: String) {
            CrashGuard.runGuarded(TAG, "persistShellToken") {
                context.getSharedPreferences(PREFS_SHELL, Context.MODE_PRIVATE)
                    .edit()
                    .putString(KEY_SHELL_TOKEN, token)
                    .apply()
            }
        }

        internal fun isAuthorizedShellUid(uid: Int): Boolean =
            uid == SHELL_UID || uid == ROOT_UID

        internal fun isTokenMatch(presented: String, expected: String): Boolean =
            expected.isNotEmpty() && constantTimeEquals(presented, expected)

        internal fun notifyAttachListenersGuarded(bridge: IShellAudioBridge?) {
            for (listener in attachListeners) {
                CrashGuard.runGuarded(TAG, "notifyAttachListener") {
                    listener(bridge)
                }
            }
        }

        internal fun onBinderAttached(rawBinder: IBinder, iface: IShellAudioBridge) {
            val attached = synchronized(binderLock) {
                val currentBinder = activeBridge?.asBinder()
                if (currentBinder === rawBinder) {
                    false
                } else {
                    activeBridge = iface
                    try {
                        rawBinder.linkToDeath(
                            IBinder.DeathRecipient {
                                CrashGuard.runGuarded(TAG, "deathRecipient.binderDied") {
                                    val cleared = synchronized(binderLock) {
                                        if (activeBridge?.asBinder() === rawBinder) {
                                            activeBridge = null
                                            true
                                        } else {
                                            false
                                        }
                                    }
                                    if (cleared) {
                                        BridgeLogStore.w(TAG, "Shell audio bridge binder died; cleared active bridge")
                                        notifyAttachListenersGuarded(null)
                                    }
                                }
                            },
                            0,
                        )
                        true
                    } catch (t: Throwable) {
                        BridgeLogStore.w(TAG, "linkToDeath failed for shell binder; clearing active bridge", t)
                        activeBridge = null
                        false
                    }
                }
            }
            if (attached) {
                notifyAttachListenersGuarded(iface)
                BridgeLogStore.i(TAG, "Attached shell audio bridge binder")
            } else if (activeBridge == null) {
                notifyAttachListenersGuarded(null)
            }
        }

        private fun constantTimeEquals(a: String, b: String): Boolean {
            if (a.length != b.length) return false
            var diff = 0
            for (i in a.indices) {
                diff = diff or (a[i].code xor b[i].code)
            }
            return diff == 0
        }
    }
}
