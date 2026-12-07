package com.blebridge.android.shell

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.RemoteInput
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard

/**
 * Receives inline `RemoteInput` 6-digit pairing code submissions from the ADB pairing notification,
 * immediately updates the notification to clear SystemUI's reply spinner, and delegates pairing to
 * [AdbPairingCoordinator].
 */
class AdbPairingActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        CrashGuard.runGuarded(TAG, "onReceive") {
            val ctx = context?.applicationContext ?: context ?: return@runGuarded
            val incoming = intent ?: return@runGuarded
            val rawCode = RemoteInput.getResultsFromIntent(incoming)
                ?.getCharSequence(AdbPairingNotificationHelper.KEY_PAIRING_CODE)
                ?.toString()
            handleNotificationAction(
                action = incoming.action,
                rawCode = rawCode,
                showProgress = { AdbPairingNotificationHelper.showPairingInProgress(ctx) },
                submitCode = { code ->
                    AdbPairingCoordinator.getInstance(ctx).submitPairingCode(
                        context = ctx,
                        rawCode = code,
                        explicitPort = null,
                        fromNotification = true,
                    )
                },
            )
        }
    }

    internal companion object {
        private const val TAG = "AdbPairingReceiver"

        internal fun handleNotificationAction(
            action: String?,
            rawCode: String?,
            showProgress: () -> Unit,
            submitCode: (String) -> Unit,
        ): Boolean {
            if (action != AdbPairingNotificationHelper.ACTION_SUBMIT_PAIRING_CODE) {
                return false
            }
            BridgeLogStore.i(TAG, "Received inline notification ADB pairing submission")
            val candidate = rawCode.orEmpty()
            val normalized = AdbSpake2Plus.normalizePairingCode(candidate)
            if (normalized != null) {
                showProgress()
                submitCode(candidate)
            } else {
                submitCode(candidate)
            }
            return true
        }
    }
}
