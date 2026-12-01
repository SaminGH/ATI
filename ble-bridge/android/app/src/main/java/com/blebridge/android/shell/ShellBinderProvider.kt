package com.blebridge.android.shell

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.Process
import android.util.Log
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Accepts binder handover from the ADB shell-UID process (`UID == 2000`) via ContentProvider
 * `call("attach")`, enforcing constant token verification and death-recipient cleanup.
 */
class ShellBinderProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        if (method != METHOD_ATTACH || extras == null) {
            return null
        }
        val ctx = context ?: return null
        val callingUid = Binder.getCallingUid()
        if (callingUid != Process.SHELL_UID && callingUid != Process.ROOT_UID) {
            Log.w(TAG, "Rejected shell attach from unauthorized uid=$callingUid")
            return null
        }

        val presentedToken = extras.getString(EXTRA_TOKEN).orEmpty()
        val expectedToken = expectedShellToken(ctx)
        if (expectedToken.isEmpty() || !constantTimeEquals(presentedToken, expectedToken)) {
            Log.w(TAG, "Shell process presented stale or invalid token")
            return Bundle().apply {
                putBoolean(EXTRA_STALE, true)
            }
        }

        val rawBinder = extras.getBinder(EXTRA_BINDER) ?: return null
        val iface = IShellAudioBridge.Stub.asInterface(rawBinder) ?: return null
        onBinderAttached(rawBinder, iface)

        return Bundle().apply {
            putBinder(EXTRA_CLIENT, clientAnchorBinder)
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
        const val METHOD_ATTACH = "attach"
        const val EXTRA_TOKEN = "token"
        const val EXTRA_BINDER = "binder"
        const val EXTRA_CLIENT = "client"
        const val EXTRA_STALE = "stale"
        const val PREFS_SHELL = "blebridge_shell"
        const val KEY_SHELL_TOKEN = "shell_token"

        @Volatile
        var activeBridge: IShellAudioBridge? = null
            private set

        private val clientAnchorBinder = Binder()
        private val attachListeners = CopyOnWriteArrayList<(IShellAudioBridge?) -> Unit>()

        fun addAttachListener(listener: (IShellAudioBridge?) -> Unit) {
            attachListeners.addIfAbsent(listener)
        }

        fun removeAttachListener(listener: (IShellAudioBridge?) -> Unit) {
            attachListeners.remove(listener)
        }

        fun isBridgeAlive(): Boolean {
            val binder = activeBridge?.asBinder() ?: return false
            return binder.isBinderAlive && binder.pingBinder()
        }

        fun clearActiveBridge() {
            activeBridge = null
            for (listener in attachListeners) {
                listener(null)
            }
        }

        fun expectedShellToken(context: Context): String {
            return context.getSharedPreferences(PREFS_SHELL, Context.MODE_PRIVATE)
                .getString(KEY_SHELL_TOKEN, "")
                .orEmpty()
        }

        fun persistShellToken(context: Context, token: String) {
            context.getSharedPreferences(PREFS_SHELL, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_SHELL_TOKEN, token)
                .apply()
        }

        private fun onBinderAttached(rawBinder: IBinder, iface: IShellAudioBridge) {
            val currentBinder = activeBridge?.asBinder()
            if (currentBinder !== rawBinder) {
                activeBridge = iface
                try {
                    rawBinder.linkToDeath(
                        IBinder.DeathRecipient {
                            if (activeBridge?.asBinder() === rawBinder) {
                                clearActiveBridge()
                            }
                        },
                        0,
                    )
                } catch (_: Throwable) {
                }
                for (listener in attachListeners) {
                    listener(iface)
                }
                Log.i(TAG, "Attached shell audio bridge binder")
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
