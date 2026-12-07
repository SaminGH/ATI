package com.blebridge.android.shell

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.RemoteInput
import androidx.core.content.ContextCompat
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import com.blebridge.android.ui.MainActivity

/**
 * Posts and updates the inline-reply (`RemoteInput`) notification for 6-digit Wireless Debugging
 * pairing so users can submit the pairing code directly from Android Settings.
 */
object AdbPairingNotificationHelper {

    private const val TAG = "AdbPairingNotification"

    const val CHANNEL_ID = "adb_pairing"
    const val NOTIFICATION_ID = 2001
    const val KEY_PAIRING_CODE = "key_adb_pairing_code"
    const val ACTION_SUBMIT_PAIRING_CODE = "com.blebridge.android.action.SUBMIT_ADB_PAIRING_CODE"

    private const val REQUEST_CODE_REPLY = 2001
    private const val REQUEST_CODE_OPEN_APP = 2002

    private const val CHANNEL_NAME = "ADB Wireless Pairing"
    private const val CHANNEL_DESCRIPTION = "Allows entering the 6-digit Wireless Debugging pairing code directly from the notification shade."
    private const val REMOTE_INPUT_LABEL = "6-digit pairing code"
    private const val ACTION_ENTER_CODE_LABEL = "Enter 6-digit code"

    enum class NotificationMode {
        PROMPT,
        IN_PROGRESS,
        SUCCESS,
        ERROR,
    }

    data class NotificationContentSpec(
        val mode: NotificationMode,
        val title: String,
        val text: String,
        val bigText: String? = null,
        val includeRemoteInput: Boolean,
        val autoCancel: Boolean,
        val ongoing: Boolean,
        val indeterminateProgress: Boolean,
        val onlyAlertOnce: Boolean,
    )

    internal fun canPostNotification(
        sdkInt: Int,
        hasPostNotificationsPermission: Boolean,
        notificationsEnabled: Boolean,
    ): Boolean {
        if (!notificationsEnabled) {
            return false
        }
        if (sdkInt >= Build.VERSION_CODES.TIRAMISU && !hasPostNotificationsPermission) {
            return false
        }
        return true
    }

    internal fun buildNotificationContent(
        mode: NotificationMode,
        statusMessage: String? = null,
        detailMessage: String? = null,
    ): NotificationContentSpec {
        return when (mode) {
            NotificationMode.PROMPT -> NotificationContentSpec(
                mode = mode,
                title = "Wireless Debugging Pairing",
                text = "Enter the 6-digit pairing code from Developer options",
                bigText = detailMessage ?: "Open Wireless Debugging -> Pair device with pairing code, then tap Enter 6-digit code below.",
                includeRemoteInput = true,
                autoCancel = false,
                ongoing = false,
                indeterminateProgress = false,
                onlyAlertOnce = true,
            )
            NotificationMode.IN_PROGRESS -> NotificationContentSpec(
                mode = mode,
                title = "Pairing in progress...",
                text = statusMessage ?: "Connecting to local ADB Wireless service...",
                bigText = null,
                includeRemoteInput = false,
                autoCancel = false,
                ongoing = true,
                indeterminateProgress = true,
                onlyAlertOnce = true,
            )
            NotificationMode.SUCCESS -> NotificationContentSpec(
                mode = mode,
                title = statusMessage ?: "Paired & Shell Audio Ready",
                text = detailMessage ?: "ADB Wireless pairing succeeded.",
                bigText = detailMessage,
                includeRemoteInput = false,
                autoCancel = true,
                ongoing = false,
                indeterminateProgress = false,
                onlyAlertOnce = false,
            )
            NotificationMode.ERROR -> {
                val summary = statusMessage ?: "Tap Enter 6-digit code to retry"
                val detail = detailMessage ?: summary
                NotificationContentSpec(
                    mode = mode,
                    title = "ADB Wireless Pairing Failed",
                    text = summary,
                    bigText = detail,
                    includeRemoteInput = true,
                    autoCancel = false,
                    ongoing = false,
                    indeterminateProgress = false,
                    onlyAlertOnce = false,
                )
            }
        }
    }

    fun ensureChannel(context: Context) {
        val appCtx = context.applicationContext ?: context
        CrashGuard.runGuarded(TAG, "ensureChannel") {
            val mgr = appCtx.getSystemService(NotificationManager::class.java) ?: return@runGuarded
            val existing = mgr.getNotificationChannel(CHANNEL_ID)
            if (existing == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    CHANNEL_NAME,
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = CHANNEL_DESCRIPTION
                }
                mgr.createNotificationChannel(channel)
            }
        }
    }

    fun hasNotificationPermission(context: Context): Boolean {
        val appCtx = context.applicationContext ?: context
        val hasRuntimePerm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                appCtx,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val enabled = try {
            NotificationManagerCompat.from(appCtx).areNotificationsEnabled()
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "Failed to query notification enabled state: ${t.message ?: t.javaClass.simpleName}")
            false
        }
        return canPostNotification(
            sdkInt = Build.VERSION_CODES.SDK_INT,
            hasPostNotificationsPermission = hasRuntimePerm,
            notificationsEnabled = enabled,
        )
    }

    fun showPairingPrompt(context: Context): Boolean {
        val spec = buildNotificationContent(NotificationMode.PROMPT)
        return postSpec(context, spec)
    }

    fun showPairingInProgress(context: Context): Boolean {
        val spec = buildNotificationContent(NotificationMode.IN_PROGRESS)
        return postSpec(context, spec)
    }

    fun showPairingSuccess(
        context: Context,
        statusMessage: String,
        detailMessage: String? = null,
    ): Boolean {
        val spec = buildNotificationContent(
            mode = NotificationMode.SUCCESS,
            statusMessage = statusMessage,
            detailMessage = detailMessage,
        )
        return postSpec(context, spec)
    }

    fun showPairingError(
        context: Context,
        errorMessage: String,
    ): Boolean {
        val spec = buildNotificationContent(
            mode = NotificationMode.ERROR,
            statusMessage = errorMessage,
            detailMessage = "$errorMessage. Tap $ACTION_ENTER_CODE_LABEL to retry.",
        )
        return postSpec(context, spec)
    }

    private fun postSpec(context: Context, spec: NotificationContentSpec): Boolean {
        val appCtx = context.applicationContext ?: context
        if (!hasNotificationPermission(appCtx)) {
            BridgeLogStore.w(TAG, "Cannot post ADB pairing notification (permission missing or notifications disabled)")
            return false
        }
        ensureChannel(appCtx)
        val notification = buildNotification(appCtx, spec) ?: return false
        return notifySafely(appCtx, notification, spec.mode)
    }

    private fun buildNotification(context: Context, spec: NotificationContentSpec): Notification? {
        return CrashGuard.runGuarded(TAG, "buildNotification", null) {
            val openAppIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val contentPendingIntent = PendingIntent.getActivity(
                context,
                REQUEST_CODE_OPEN_APP,
                openAppIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val builder = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentTitle(spec.title)
                .setContentText(spec.text)
                .setContentIntent(contentPendingIntent)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setAutoCancel(spec.autoCancel)
                .setOngoing(spec.ongoing)
                .setOnlyAlertOnce(spec.onlyAlertOnce)

            if (!spec.bigText.isNullOrBlank()) {
                builder.setStyle(NotificationCompat.BigTextStyle().bigText(spec.bigText))
            }
            if (spec.indeterminateProgress) {
                builder.setProgress(0, 0, true)
            } else {
                builder.setProgress(0, 0, false)
            }
            if (spec.includeRemoteInput) {
                val remoteInput = RemoteInput.Builder(KEY_PAIRING_CODE)
                    .setLabel(REMOTE_INPUT_LABEL)
                    .build()
                val replyIntent = Intent(context, AdbPairingActionReceiver::class.java).apply {
                    action = ACTION_SUBMIT_PAIRING_CODE
                }
                val replyPendingIntent = PendingIntent.getBroadcast(
                    context,
                    REQUEST_CODE_REPLY,
                    replyIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                )
                val action = NotificationCompat.Action.Builder(
                    android.R.drawable.ic_menu_send,
                    ACTION_ENTER_CODE_LABEL,
                    replyPendingIntent,
                )
                    .addRemoteInput(remoteInput)
                    .setAllowGeneratedReplies(false)
                    .build()
                builder.addAction(action)
            }
            builder.build()
        }
    }

    private fun notifySafely(
        context: Context,
        notification: Notification,
        mode: NotificationMode,
    ): Boolean {
        return try {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, notification)
            BridgeLogStore.i(TAG, "Posted ADB pairing notification state=${mode.name}")
            true
        } catch (se: SecurityException) {
            BridgeLogStore.w(TAG, "SecurityException posting ADB pairing notification: ${se.message ?: "denied"}", se)
            false
        } catch (t: Throwable) {
            BridgeLogStore.e(TAG, "Unexpected error posting ADB pairing notification", t)
            false
        }
    }
}
