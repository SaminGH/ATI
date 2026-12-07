package com.blebridge.android

import android.app.Application
import android.os.Build
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard

class BleBridgeApplication : Application() {

    override fun onCreate() {
        super.onCreate()
        try {
            BridgeLogStore.init(this)
        } catch (_: Throwable) {
        }
        try {
            CrashGuard.install(this)
        } catch (_: Throwable) {
        }
        CrashGuard.runGuarded(TAG, "onCreate") {
            val process = try {
                getProcessName()
            } catch (_: Throwable) {
                "unknown"
            }
            BridgeLogStore.i(
                TAG,
                "BleBridgeApplication started: pkg=${BuildConfig.APPLICATION_ID}, " +
                    "version=${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}), " +
                    "device=${Build.MANUFACTURER} ${Build.MODEL}, " +
                    "sdk=${Build.VERSION.SDK_INT}, process=$process",
            )
        }
    }

    private companion object {
        const val TAG = "BleBridgeApp"
    }
}
