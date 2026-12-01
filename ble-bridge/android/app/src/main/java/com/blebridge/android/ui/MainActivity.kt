package com.blebridge.android.ui

import android.bluetooth.BluetoothManager
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import com.blebridge.android.BridgeService
import com.blebridge.android.ConnectionStatus
import com.blebridge.android.R
import com.blebridge.android.crypto.LinkKeyManager
import com.blebridge.android.shell.AdbSpake2Plus
import com.blebridge.android.shell.AdbWirelessManager
import com.blebridge.android.shell.ShellBinderProvider
import java.util.concurrent.Executors

/**
 * 100% offline dashboard activity for BLE iOS bridge control, ephemeral QR pairing (300 s window),
 * ADB Wireless 6-digit call-audio pairing wizard, and local permission/service diagnostics.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var peerText: TextView
    private lateinit var bluetoothText: TextView
    private lateinit var adbStatusText: TextView
    private lateinit var qrExpiryText: TextView
    private lateinit var qrImageView: ImageView
    private lateinit var adbCodeInput: EditText

    private lateinit var adbWirelessManager: AdbWirelessManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private val bgExecutor = Executors.newSingleThreadExecutor()

    private var qrExpiresAtMs: Long = 0L
    private val qrCountdownRunnable = object : Runnable {
        override fun run() {
            val remainingMs = qrExpiresAtMs - System.currentTimeMillis()
            if (remainingMs > 0L) {
                val secs = (remainingMs + 999L) / 1000L
                qrExpiryText.text = getString(R.string.qr_expires_fmt, secs)
                mainHandler.postDelayed(this, 1000L)
            } else {
                qrExpiresAtMs = 0L
                qrExpiryText.setText(R.string.qr_expired)
                qrImageView.visibility = View.GONE
            }
        }
    }

    private val statusListener: (ConnectionStatus) -> Unit = { _ ->
        mainHandler.post { refreshDashboard() }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        adbWirelessManager = AdbWirelessManager(applicationContext)
        setContentView(buildDashboardView())
        BridgeService.addStatusListener(statusListener)
        refreshDashboard()
    }

    override fun onResume() {
        super.onResume()
        refreshDashboard()
    }

    override fun onDestroy() {
        BridgeService.removeStatusListener(statusListener)
        mainHandler.removeCallbacksAndMessages(null)
        bgExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun buildDashboardView(): View {
        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, pad)
        }

        val title = TextView(this).apply {
            setText(R.string.app_name)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
        }
        val subtitle = TextView(this).apply {
            setText(R.string.offline_badge)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        }
        statusText = TextView(this).apply { setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f) }
        peerText = TextView(this).apply { setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f) }
        bluetoothText = TextView(this).apply { setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f) }
        adbStatusText = TextView(this).apply { setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f) }

        val serviceRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val btnStart = Button(this).apply {
            setText(R.string.btn_start_bridge)
            setOnClickListener { startBridgeService() }
        }
        val btnStop = Button(this).apply {
            setText(R.string.btn_stop_bridge)
            setOnClickListener { stopBridgeService() }
        }
        val btnPerms = Button(this).apply {
            setText(R.string.btn_permissions)
            setOnClickListener { requestAllBridgePermissions() }
        }
        serviceRow.addView(btnStart)
        serviceRow.addView(btnStop)

        val btnShowQr = Button(this).apply {
            setText(R.string.btn_show_qr)
            setOnClickListener { displayPairingQr() }
        }
        val btnUnpair = Button(this).apply {
            setText(R.string.btn_unpair)
            setOnClickListener {
                BridgeService.instance?.unpair(notifyPhone = true)
                qrExpiresAtMs = 0L
                mainHandler.removeCallbacks(qrCountdownRunnable)
                qrImageView.visibility = View.GONE
                qrExpiryText.text = ""
                refreshDashboard()
            }
        }

        qrExpiryText = TextView(this).apply { gravity = Gravity.CENTER_HORIZONTAL }
        qrImageView = ImageView(this).apply {
            visibility = View.GONE
            adjustViewBounds = true
            layoutParams = LinearLayout.LayoutParams(dp(240), dp(240)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = dp(8)
                bottomMargin = dp(8)
            }
        }

        val adbHeader = TextView(this).apply {
            setText(R.string.adb_wizard_title)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
        }
        adbCodeInput = EditText(this).apply {
            setHint(R.string.adb_pin_hint)
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        val btnPairAdb = Button(this).apply {
            setText(R.string.btn_pair_adb)
            setOnClickListener { triggerAdbPairing() }
        }
        val btnTestCall = Button(this).apply {
            setText(R.string.btn_test_call_check)
            setOnClickListener { triggerTestCallCheck() }
        }

        root.addView(title)
        root.addView(subtitle)
        root.addView(statusText)
        root.addView(peerText)
        root.addView(bluetoothText)
        root.addView(adbStatusText)
        root.addView(serviceRow)
        root.addView(btnPerms)
        root.addView(btnShowQr)
        root.addView(btnUnpair)
        root.addView(qrExpiryText)
        root.addView(qrImageView)
        root.addView(adbHeader)
        root.addView(adbCodeInput)
        root.addView(btnPairAdb)
        root.addView(btnTestCall)

        scroll.addView(root)
        return scroll
    }

    private fun startBridgeService() {
        val intent = Intent(this, BridgeService::class.java)
        startForegroundService(intent)
        refreshDashboard()
    }

    private fun stopBridgeService() {
        val stopIntent = Intent(this, BridgeService::class.java).apply {
            action = BridgeService.ACTION_STOP
        }
        stopService(stopIntent)
        refreshDashboard()
    }

    private fun requestAllBridgePermissions() {
        val perms = ALL_RUNTIME_PERMISSIONS
        val missing = perms.filter { perm ->
            checkSelfPermission(perm) != android.content.pm.PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            Toast.makeText(this, R.string.perms_all_granted, Toast.LENGTH_SHORT).show()
        } else {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), REQ_PERMISSIONS)
        }
    }

    private fun displayPairingQr() {
        val svc = BridgeService.instance
        if (svc == null) {
            startBridgeService()
            mainHandler.postDelayed({
                BridgeService.instance?.let { renderQrFromService(it) }
            }, 350L)
            return
        }
        renderQrFromService(svc)
    }

    private fun renderQrFromService(svc: BridgeService) {
        val qrPayload = svc.openQrPairing()
        val bmp = QrCodeEncoder.encode(qrPayload, 512)
        qrImageView.setImageBitmap(bmp)
        qrImageView.visibility = View.VISIBLE
        qrExpiresAtMs = System.currentTimeMillis() + LinkKeyManager.QR_TTL_MS
        mainHandler.removeCallbacks(qrCountdownRunnable)
        mainHandler.post(qrCountdownRunnable)
        refreshDashboard()
    }

    private fun triggerAdbPairing() {
        val normalized = AdbSpake2Plus.normalizePairingCode(adbCodeInput.text.toString())
        if (normalized == null) {
            Toast.makeText(this, R.string.adb_pin_invalid, Toast.LENGTH_SHORT).show()
            return
        }
        adbStatusText.setText(R.string.adb_pairing_in_progress)
        bgExecutor.execute {
            val res = adbWirelessManager.pairWithCode(normalized)
            val launched = if (res.success) adbWirelessManager.launchShellService() else false
            mainHandler.post {
                Toast.makeText(
                    this,
                    if (res.success && launched) "${res.message} (shell active)" else res.message,
                    Toast.LENGTH_LONG,
                ).show()
                refreshDashboard()
            }
        }
    }

    private fun triggerTestCallCheck() {
        val svc = BridgeService.instance
        if (svc == null) {
            Toast.makeText(this, R.string.status_stopped, Toast.LENGTH_SHORT).show()
            return
        }
        if (svc.isCallActive()) {
            Toast.makeText(this, R.string.test_call_blocked_active, Toast.LENGTH_SHORT).show()
            return
        }
        val snap = svc.getDashboardSnapshot()
        Toast.makeText(
            this,
            "Bridge check: ${snap.status.name}, enc=${snap.linkEncrypted}, sms=${snap.pendingSmsCount}",
            Toast.LENGTH_SHORT,
        ).show()
    }

    private fun refreshDashboard() {
        val svc = BridgeService.instance
        val btAdapter = getSystemService(BluetoothManager::class.java)?.adapter
        val btEnabled = btAdapter?.isEnabled == true
        val blePermsOk = BridgeService.hasRequiredBlePermissions(this)

        bluetoothText.text = if (btEnabled && blePermsOk) {
            getString(R.string.bt_ready)
        } else {
            getString(R.string.bt_not_ready, btEnabled.toString(), blePermsOk.toString())
        }

        if (svc == null) {
            statusText.text = BridgeService.getConnectionStatus(this).name
            peerText.setText(R.string.peer_none)
        } else {
            val snap = svc.getDashboardSnapshot()
            val encLabel = if (snap.linkEncrypted) "encrypted" else "unverified"
            statusText.text = "${snap.status.name} ($encLabel, MTU=${snap.mtu}, SMSQ=${snap.pendingSmsCount})"
            peerText.text = if (!snap.iphoneName.isNullOrBlank()) {
                "Peer: ${snap.iphoneName}"
            } else if (snap.isPaired) {
                "Peer: Paired (idle)"
            } else {
                getString(R.string.peer_none)
            }
        }

        val shellAlive = ShellBinderProvider.isBridgeAlive()
        val adbPaired = adbWirelessManager.isPaired()
        adbStatusText.text = when {
            shellAlive -> getString(R.string.adb_status_connected)
            adbPaired -> getString(R.string.adb_status_paired_waiting)
            else -> getString(R.string.adb_status_not_paired)
        }
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    companion object {
        private const val REQ_PERMISSIONS = 1001

        private val ALL_RUNTIME_PERMISSIONS = listOf(
            android.Manifest.permission.BLUETOOTH_CONNECT,
            android.Manifest.permission.BLUETOOTH_ADVERTISE,
            android.Manifest.permission.POST_NOTIFICATIONS,
            android.Manifest.permission.READ_PHONE_STATE,
            android.Manifest.permission.READ_PHONE_NUMBERS,
            android.Manifest.permission.ANSWER_PHONE_CALLS,
            android.Manifest.permission.CALL_PHONE,
            android.Manifest.permission.READ_CALL_LOG,
            android.Manifest.permission.READ_CONTACTS,
            android.Manifest.permission.WRITE_CONTACTS,
            android.Manifest.permission.RECEIVE_SMS,
            android.Manifest.permission.READ_SMS,
            android.Manifest.permission.SEND_SMS,
            android.Manifest.permission.RECORD_AUDIO,
        )
    }
}
