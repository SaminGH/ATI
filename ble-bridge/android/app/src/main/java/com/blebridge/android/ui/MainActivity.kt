package com.blebridge.android.ui

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.widget.NestedScrollView
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.blebridge.android.BridgeService
import com.blebridge.android.ConnectionStatus
import com.blebridge.android.R
import com.blebridge.android.crypto.LinkKeyManager
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import com.blebridge.android.shell.AdbPairingCoordinator
import com.blebridge.android.shell.AdbSpake2Plus
import com.blebridge.android.shell.IShellAudioBridge
import com.blebridge.android.shell.ShellBinderProvider
import com.google.android.material.button.MaterialButton
import com.google.android.material.chip.ChipGroup
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import java.util.concurrent.Executors

/**
 * 100% offline purple Material 3 dashboard for BLE iOS bridge control, ephemeral 300s QR pairing,
 * ADB Wireless 6-digit notification/manual pairing, and live redacted diagnostics & log viewer.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var mainScrollView: NestedScrollView
    private lateinit var mainContentContainer: LinearLayout
    private lateinit var headerStatusBadge: TextView

    private lateinit var statusText: TextView
    private lateinit var peerText: TextView
    private lateinit var bluetoothText: TextView
    private lateinit var btnStart: MaterialButton
    private lateinit var btnStop: MaterialButton
    private lateinit var btnPerms: MaterialButton
    private lateinit var btnTestCall: MaterialButton

    private lateinit var btnShowQr: MaterialButton
    private lateinit var btnUnpair: MaterialButton
    private lateinit var qrExpiryText: TextView
    private lateinit var qrContainer: FrameLayout
    private lateinit var qrImageView: ImageView

    private lateinit var adbStatusText: TextView
    private lateinit var adbDetailText: TextView
    private lateinit var adbProgressBar: ProgressBar
    private lateinit var btnPairNotification: MaterialButton
    private lateinit var btnOpenDevOptions: MaterialButton
    private lateinit var adbCodeInputLayout: TextInputLayout
    private lateinit var adbCodeInput: TextInputEditText
    private lateinit var btnPairAdb: MaterialButton
    private lateinit var btnReconnectShell: MaterialButton

    private lateinit var logCountText: TextView
    private lateinit var logFilterChipGroup: ChipGroup
    private lateinit var btnLogCopy: MaterialButton
    private lateinit var btnLogExport: MaterialButton
    private lateinit var btnLogClear: MaterialButton
    private lateinit var logRecyclerView: RecyclerView
    private lateinit var logEmptyText: TextView
    private lateinit var logAdapter: LogEntryAdapter

    private lateinit var adbCoordinator: AdbPairingCoordinator
    private val mainHandler = Handler(Looper.getMainLooper())
    private val bgExecutor = CrashGuard.wrapExecutor(
        TAG,
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "main-ui-bg").apply { isDaemon = true }
        },
    )

    private var pairingListenerReg: AutoCloseable? = null
    private var logListenerReg: AutoCloseable? = null

    @Volatile
    private var cachedShellAlive: Boolean = false

    @Volatile
    private var logRefreshScheduled: Boolean = false

    private var selectedLogLevel: BridgeLogStore.Level = BridgeLogStore.Level.DEBUG
    private var qrExpiresAtMs: Long = 0L
    private var lastQrPayload: String? = null
    private var pendingPairingNotification: Boolean = false

    private val qrCountdownRunnable = object : Runnable {
        override fun run() {
            val now = System.currentTimeMillis()
            if (isQrWindowActive(qrExpiresAtMs, now)) {
                val secs = remainingQrSeconds(qrExpiresAtMs, now)
                qrExpiryText.text = getString(R.string.qr_expires_fmt, secs)
                mainHandler.postDelayed(this, 1000L)
            } else {
                qrExpiresAtMs = 0L
                lastQrPayload = null
                qrExpiryText.setText(R.string.qr_expired)
                qrContainer.visibility = View.GONE
            }
        }
    }

    private val statusListener: (ConnectionStatus) -> Unit = { _ ->
        mainHandler.post { refreshDashboard() }
    }

    private val shellAttachListener: (IShellAudioBridge?) -> Unit = { _ ->
        refreshShellAliveAsync()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        BridgeLogStore.init(applicationContext)
        adbCoordinator = AdbPairingCoordinator.getInstance(applicationContext)

        setContentView(R.layout.activity_main)
        bindViews()
        applyWindowInsets()
        restoreSavedState(savedInstanceState)
        wireListeners()

        BridgeService.addStatusListener(statusListener)
        ShellBinderProvider.addAttachListener(shellAttachListener)
        pairingListenerReg = adbCoordinator.addListener { state ->
            mainHandler.post {
                applyPairingState(state)
                refreshShellAliveAsync()
            }
        }
        logListenerReg = BridgeLogStore.addListener {
            scheduleLogRefresh()
        }

        applyPairingState(adbCoordinator.getState())
        refreshLogsNow()
        refreshDashboard()
        refreshShellAliveAsync()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putLong(STATE_QR_EXPIRES_AT_MS, qrExpiresAtMs)
        lastQrPayload?.let { outState.putString(STATE_QR_PAYLOAD, it) }
        outState.putString(STATE_SELECTED_LOG_LEVEL, selectedLogLevel.name)
        outState.putBoolean(STATE_PENDING_NOTIF_PERM, pendingPairingNotification)
    }

    override fun onResume() {
        super.onResume()
        refreshDashboard()
        refreshShellAliveAsync()
        refreshLogsNow()
    }

    override fun onDestroy() {
        BridgeService.removeStatusListener(statusListener)
        ShellBinderProvider.removeAttachListener(shellAttachListener)
        CrashGuard.runGuarded(TAG, "closePairingListener") { pairingListenerReg?.close() }
        pairingListenerReg = null
        CrashGuard.runGuarded(TAG, "closeLogListener") { logListenerReg?.close() }
        logListenerReg = null
        mainHandler.removeCallbacksAndMessages(null)
        bgExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_POST_NOTIFICATIONS) {
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            pendingPairingNotification = false
            if (granted) {
                launchPairingNotificationFlow()
            } else {
                BridgeLogStore.w(TAG, "POST_NOTIFICATIONS denied; using manual ADB pairing fallback")
                Toast.makeText(this, R.string.adb_notif_permission_denied, Toast.LENGTH_LONG).show()
            }
        } else if (requestCode == REQ_PERMISSIONS) {
            refreshDashboard()
            if (pendingPairingNotification && hasPostNotificationsPermission()) {
                pendingPairingNotification = false
                launchPairingNotificationFlow()
            }
        }
    }

    private fun bindViews() {
        mainScrollView = findViewById(R.id.mainScrollView)
        mainContentContainer = findViewById(R.id.mainContentContainer)
        headerStatusBadge = findViewById(R.id.headerStatusBadge)

        statusText = findViewById(R.id.statusText)
        peerText = findViewById(R.id.peerText)
        bluetoothText = findViewById(R.id.bluetoothText)
        btnStart = findViewById(R.id.btnStart)
        btnStop = findViewById(R.id.btnStop)
        btnPerms = findViewById(R.id.btnPerms)
        btnTestCall = findViewById(R.id.btnTestCall)

        btnShowQr = findViewById(R.id.btnShowQr)
        btnUnpair = findViewById(R.id.btnUnpair)
        qrExpiryText = findViewById(R.id.qrExpiryText)
        qrContainer = findViewById(R.id.qrContainer)
        qrImageView = findViewById(R.id.qrImageView)

        adbStatusText = findViewById(R.id.adbStatusText)
        adbDetailText = findViewById(R.id.adbDetailText)
        adbProgressBar = findViewById(R.id.adbProgressBar)
        btnPairNotification = findViewById(R.id.btnPairNotification)
        btnOpenDevOptions = findViewById(R.id.btnOpenDevOptions)
        adbCodeInputLayout = findViewById(R.id.adbCodeInputLayout)
        adbCodeInput = findViewById(R.id.adbCodeInput)
        btnPairAdb = findViewById(R.id.btnPairAdb)
        btnReconnectShell = findViewById(R.id.btnReconnectShell)

        logCountText = findViewById(R.id.logCountText)
        logFilterChipGroup = findViewById(R.id.logFilterChipGroup)
        btnLogCopy = findViewById(R.id.btnLogCopy)
        btnLogExport = findViewById(R.id.btnLogExport)
        btnLogClear = findViewById(R.id.btnLogClear)
        logRecyclerView = findViewById(R.id.logRecyclerView)
        logEmptyText = findViewById(R.id.logEmptyText)

        logAdapter = LogEntryAdapter()
        logRecyclerView.layoutManager = LinearLayoutManager(this)
        logRecyclerView.adapter = logAdapter
    }

    private fun applyWindowInsets() {
        val baseLeft = mainContentContainer.paddingLeft
        val baseTop = mainContentContainer.paddingTop
        val baseRight = mainContentContainer.paddingRight
        val baseBottom = mainContentContainer.paddingBottom
        ViewCompat.setOnApplyWindowInsetsListener(mainScrollView) { _, windowInsets ->
            val bars = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime(),
            )
            mainContentContainer.setPadding(
                baseLeft + bars.left,
                baseTop + bars.top,
                baseRight + bars.right,
                baseBottom + bars.bottom,
            )
            windowInsets
        }
        ViewCompat.requestApplyInsets(mainScrollView)
    }

    private fun restoreSavedState(savedInstanceState: Bundle?) {
        if (savedInstanceState == null) {
            return
        }
        pendingPairingNotification = savedInstanceState.getBoolean(STATE_PENDING_NOTIF_PERM, false)
        val savedLevel = savedInstanceState.getString(STATE_SELECTED_LOG_LEVEL)
        if (!savedLevel.isNullOrBlank()) {
            selectedLogLevel = runCatching { BridgeLogStore.Level.valueOf(savedLevel) }
                .getOrDefault(BridgeLogStore.Level.DEBUG)
            syncChipSelectionToLevel(selectedLogLevel)
        }

        val savedExpiry = savedInstanceState.getLong(STATE_QR_EXPIRES_AT_MS, 0L)
        val savedPayload = savedInstanceState.getString(STATE_QR_PAYLOAD)
        if (isQrWindowActive(savedExpiry, System.currentTimeMillis()) && !savedPayload.isNullOrBlank()) {
            CrashGuard.runGuarded(TAG, "restoreSavedQr") {
                val bmp = QrCodeEncoder.encode(savedPayload, 512)
                lastQrPayload = savedPayload
                qrExpiresAtMs = savedExpiry
                qrImageView.setImageBitmap(bmp)
                qrContainer.visibility = View.VISIBLE
                mainHandler.removeCallbacks(qrCountdownRunnable)
                mainHandler.post(qrCountdownRunnable)
            }
        }
    }

    private fun wireListeners() {
        btnStart.setOnClickListener { startBridgeService() }
        btnStop.setOnClickListener { stopBridgeService() }
        btnPerms.setOnClickListener { requestAllBridgePermissions() }
        btnTestCall.setOnClickListener { triggerTestCallCheck() }

        btnShowQr.setOnClickListener { displayPairingQr() }
        btnUnpair.setOnClickListener { unpairDevice() }

        btnPairNotification.setOnClickListener { onPairViaNotificationClicked() }
        btnOpenDevOptions.setOnClickListener { openDeveloperOptions() }
        btnPairAdb.setOnClickListener { triggerAdbPairing() }
        btnReconnectShell.setOnClickListener {
            CrashGuard.runGuarded(TAG, "reconnectShell") {
                Toast.makeText(this, R.string.adb_shell_reconnect_requested, Toast.LENGTH_SHORT).show()
                adbCoordinator.launchShellIfPaired(this)
            }
        }

        adbCodeInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                adbCodeInputLayout.error = null
            }

            override fun afterTextChanged(s: Editable?) = Unit
        })
        adbCodeInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                triggerAdbPairing()
                true
            } else {
                false
            }
        }

        logFilterChipGroup.setOnCheckedStateChangeListener { _, checkedIds ->
            val checkedId = checkedIds.firstOrNull() ?: R.id.chipLogAll
            selectedLogLevel = mapChipToLogLevel(
                chipId = checkedId,
                allId = R.id.chipLogAll,
                infoId = R.id.chipLogInfo,
                warnId = R.id.chipLogWarn,
                errorId = R.id.chipLogError,
                crashId = R.id.chipLogCrash,
            )
            refreshLogsNow()
        }

        btnLogCopy.setOnClickListener { copyFilteredLogs() }
        btnLogExport.setOnClickListener { exportFilteredLogs() }
        btnLogClear.setOnClickListener {
            BridgeLogStore.clear()
            refreshLogsNow()
            Toast.makeText(this, R.string.log_cleared, Toast.LENGTH_SHORT).show()
        }
    }

    private fun syncChipSelectionToLevel(level: BridgeLogStore.Level) {
        val targetId = when (level) {
            BridgeLogStore.Level.DEBUG -> R.id.chipLogAll
            BridgeLogStore.Level.INFO -> R.id.chipLogInfo
            BridgeLogStore.Level.WARN -> R.id.chipLogWarn
            BridgeLogStore.Level.ERROR -> R.id.chipLogError
            BridgeLogStore.Level.CRASH -> R.id.chipLogCrash
        }
        logFilterChipGroup.check(targetId)
    }

    private fun startBridgeService() {
        CrashGuard.runGuarded(TAG, "startBridgeService") {
            val intent = Intent(this, BridgeService::class.java)
            startForegroundService(intent)
            BridgeLogStore.i(TAG, "Started BridgeService from dashboard")
        }
        refreshDashboard()
    }

    private fun stopBridgeService() {
        CrashGuard.runGuarded(TAG, "stopBridgeService") {
            if (BridgeService.instance != null) {
                BridgeService.stop(this)
            } else {
                val stopIntent = Intent(this, BridgeService::class.java).apply {
                    action = BridgeService.ACTION_STOP
                }
                stopService(stopIntent)
            }
            BridgeLogStore.i(TAG, "Stopped BridgeService from dashboard")
        }
        refreshDashboard()
    }

    private fun requestAllBridgePermissions() {
        val missing = requiredRuntimePermissions().filter { perm ->
            checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            Toast.makeText(this, R.string.perms_all_granted, Toast.LENGTH_SHORT).show()
        } else {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), REQ_PERMISSIONS)
        }
    }

    private fun displayPairingQr() {
        if (!BridgeService.hasRequiredBlePermissions(this)) {
            BridgeLogStore.w(TAG, "Cannot display pairing QR without Bluetooth permissions")
            Toast.makeText(this, R.string.qr_requires_ble_perms, Toast.LENGTH_LONG).show()
            requestAllBridgePermissions()
            return
        }
        val svc = BridgeService.instance
        if (svc == null) {
            qrExpiryText.setText(R.string.qr_starting_service)
            startBridgeService()
            pollForServiceAndRenderQr(attemptsLeft = 8)
            return
        }
        renderQrFromService(svc)
    }

    private fun pollForServiceAndRenderQr(attemptsLeft: Int) {
        mainHandler.postDelayed({
            if (isDestroyed || isFinishing) {
                return@postDelayed
            }
            val running = BridgeService.instance
            if (running != null) {
                renderQrFromService(running)
            } else if (attemptsLeft > 1) {
                pollForServiceAndRenderQr(attemptsLeft - 1)
            } else {
                BridgeLogStore.w(TAG, "BridgeService did not become ready in time for QR pairing")
                qrExpiryText.setText(R.string.qr_service_start_failed)
                Toast.makeText(this, R.string.qr_service_start_failed, Toast.LENGTH_LONG).show()
            }
        }, 250L)
    }

    private fun renderQrFromService(svc: BridgeService) {
        CrashGuard.runGuarded(TAG, "renderQrFromService") {
            val qrPayload = svc.openQrPairing()
            val bmp = QrCodeEncoder.encode(qrPayload, 512)
            lastQrPayload = qrPayload
            qrImageView.setImageBitmap(bmp)
            qrContainer.visibility = View.VISIBLE
            qrExpiresAtMs = System.currentTimeMillis() + LinkKeyManager.QR_TTL_MS
            mainHandler.removeCallbacks(qrCountdownRunnable)
            mainHandler.post(qrCountdownRunnable)
            BridgeLogStore.i(TAG, "Displayed 300s ephemeral pairing QR code")
        }
        refreshDashboard()
    }

    private fun unpairDevice() {
        CrashGuard.runGuarded(TAG, "unpairDevice") {
            val svc = BridgeService.instance
            if (svc != null) {
                svc.unpair(notifyPhone = true)
            } else {
                LinkKeyManager(applicationContext).forget(notifyPhone = true)
            }
            qrExpiresAtMs = 0L
            lastQrPayload = null
            mainHandler.removeCallbacks(qrCountdownRunnable)
            qrContainer.visibility = View.GONE
            qrExpiryText.setText(R.string.qr_window_idle)
            BridgeLogStore.i(TAG, "Unpaired iPhone peer from dashboard")
        }
        refreshDashboard()
    }

    private fun hasPostNotificationsPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    private fun onPairViaNotificationClicked() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasPostNotificationsPermission()) {
            pendingPairingNotification = true
            if (ActivityCompat.shouldShowRequestPermissionRationale(this, Manifest.permission.POST_NOTIFICATIONS)) {
                Toast.makeText(this, R.string.adb_notif_permission_rationale, Toast.LENGTH_LONG).show()
            }
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                REQ_POST_NOTIFICATIONS,
            )
            return
        }
        launchPairingNotificationFlow()
    }

    private fun launchPairingNotificationFlow() {
        val posted = CrashGuard.runGuarded(TAG, "requestPairingNotification", fallback = false) {
            adbCoordinator.requestPairingNotification(this)
        }
        if (posted) {
            Toast.makeText(this, R.string.adb_notif_posted, Toast.LENGTH_LONG).show()
        } else {
            Toast.makeText(this, R.string.adb_notif_permission_denied, Toast.LENGTH_LONG).show()
        }
    }

    private fun openDeveloperOptions() {
        CrashGuard.runGuarded(TAG, "openDeveloperOptions") {
            val devIntent = Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            try {
                startActivity(devIntent)
                BridgeLogStore.i(TAG, "Opened Android Developer Options")
            } catch (_: ActivityNotFoundException) {
                fallbackToSystemSettings()
            } catch (_: Throwable) {
                fallbackToSystemSettings()
            }
        }
    }

    private fun fallbackToSystemSettings() {
        try {
            startActivity(Intent(Settings.ACTION_SETTINGS))
            Toast.makeText(this, R.string.adb_dev_options_fallback, Toast.LENGTH_LONG).show()
        } catch (t: Throwable) {
            BridgeLogStore.w(TAG, "Unable to open system Settings", t)
            Toast.makeText(this, R.string.adb_dev_options_unavailable, Toast.LENGTH_SHORT).show()
        }
    }

    private fun triggerAdbPairing() {
        val raw = adbCodeInput.text?.toString().orEmpty()
        val normalized = AdbSpake2Plus.normalizePairingCode(raw)
        if (normalized == null) {
            adbCodeInputLayout.error = getString(R.string.adb_pin_invalid)
            Toast.makeText(this, R.string.adb_pin_invalid, Toast.LENGTH_SHORT).show()
            return
        }
        adbCodeInputLayout.error = null
        hideKeyboard()
        adbCodeInput.setText("")
        Toast.makeText(this, R.string.adb_code_submitted, Toast.LENGTH_SHORT).show()
        adbCoordinator.submitPairingCode(
            context = this,
            rawCode = normalized,
            explicitPort = null,
            fromNotification = false,
        )
    }

    private fun hideKeyboard() {
        CrashGuard.runGuarded(TAG, "hideKeyboard") {
            val imm = getSystemService(InputMethodManager::class.java) ?: return@runGuarded
            val focus = currentFocus ?: adbCodeInput
            imm.hideSoftInputFromWindow(focus.windowToken, 0)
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

        val currentStatus: ConnectionStatus
        if (svc == null) {
            currentStatus = BridgeService.getConnectionStatus(this)
            statusText.text = "${currentStatus.name} (${getString(R.string.status_stopped)})"
            peerText.setText(R.string.peer_none)
        } else {
            val snap = svc.getDashboardSnapshot()
            currentStatus = snap.status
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

        applyPairingState(adbCoordinator.getState())
        updateHeaderStatusBadge(currentStatus, cachedShellAlive)
    }

    private fun applyPairingState(state: AdbPairingCoordinator.PairingUiState) {
        adbStatusText.text = formatAdbStatusSummary(cachedShellAlive, state)
        val detail = state.detailMessage
        if (detail.isNullOrBlank()) {
            adbDetailText.visibility = View.GONE
        } else {
            adbDetailText.visibility = View.VISIBLE
            adbDetailText.text = detail
        }
        adbProgressBar.visibility = if (state.isBusy) View.VISIBLE else View.GONE
        btnPairAdb.isEnabled = !state.isBusy
        btnReconnectShell.isEnabled = !state.isBusy
        adbCodeInput.isEnabled = !state.isBusy
    }

    private fun updateHeaderStatusBadge(status: ConnectionStatus, shellAlive: Boolean) {
        val shellLabel = if (shellAlive) "Shell Audio ON" else "Shell Idle"
        headerStatusBadge.text = "BLE: ${status.name} • $shellLabel"
    }

    private fun refreshShellAliveAsync() {
        bgExecutor.execute {
            val alive = ShellBinderProvider.isBridgeAlive()
            cachedShellAlive = alive
            mainHandler.post {
                if (!isDestroyed && !isFinishing) {
                    applyPairingState(adbCoordinator.getState())
                    val status = BridgeService.instance?.getDashboardSnapshot()?.status
                        ?: BridgeService.getConnectionStatus(this)
                    updateHeaderStatusBadge(status, alive)
                }
            }
        }
    }

    private fun scheduleLogRefresh() {
        if (logRefreshScheduled) {
            return
        }
        logRefreshScheduled = true
        mainHandler.postDelayed({
            logRefreshScheduled = false
            if (!isDestroyed && !isFinishing) {
                refreshLogsNow()
            }
        }, 60L)
    }

    private fun refreshLogsNow() {
        val filtered = filterAndOrderLogs(BridgeLogStore.getEntries(selectedLogLevel), selectedLogLevel)
        logCountText.text = getString(R.string.log_count_fmt, filtered.size)
        logAdapter.submitList(filtered)
        if (filtered.isEmpty()) {
            logRecyclerView.visibility = View.GONE
            logEmptyText.visibility = View.VISIBLE
        } else {
            logRecyclerView.visibility = View.VISIBLE
            logEmptyText.visibility = View.GONE
        }
    }

    private fun copyFilteredLogs() {
        val text = BridgeLogStore.exportAsText(selectedLogLevel)
        if (text.isBlank()) {
            Toast.makeText(this, R.string.log_nothing_to_copy, Toast.LENGTH_SHORT).show()
            return
        }
        CrashGuard.runGuarded(TAG, "copyFilteredLogs") {
            val clipboard = getSystemService(ClipboardManager::class.java) ?: return@runGuarded
            clipboard.setPrimaryClip(ClipData.newPlainText("BLE Bridge Logs", text))
            Toast.makeText(this, R.string.log_copied, Toast.LENGTH_SHORT).show()
        }
    }

    private fun exportFilteredLogs() {
        val text = BridgeLogStore.exportAsText(selectedLogLevel)
        if (text.isBlank()) {
            Toast.makeText(this, R.string.log_nothing_to_export, Toast.LENGTH_SHORT).show()
            return
        }
        CrashGuard.runGuarded(TAG, "exportFilteredLogs") {
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "BLE Bridge Diagnostics Logs (${selectedLogLevel.name})")
                putExtra(Intent.EXTRA_TEXT, text)
            }
            val chooser = Intent.createChooser(shareIntent, getString(R.string.log_export_chooser_title))
            startActivity(chooser)
        }
    }

    private class LogEntryAdapter : RecyclerView.Adapter<LogEntryAdapter.LogViewHolder>() {

        private var items: List<BridgeLogStore.LogEntry> = emptyList()
        private val expandedIds = HashSet<Long>()

        fun submitList(newItems: List<BridgeLogStore.LogEntry>) {
            items = newItems
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): LogViewHolder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_log_entry, parent, false)
            return LogViewHolder(view)
        }

        override fun onBindViewHolder(holder: LogViewHolder, position: Int) {
            val entry = items[position]
            val expanded = expandedIds.contains(entry.id)
            holder.bind(entry, expanded) {
                if (entry.stackTrace.isNullOrBlank()) {
                    return@bind
                }
                if (expandedIds.contains(entry.id)) {
                    expandedIds.remove(entry.id)
                } else {
                    expandedIds.add(entry.id)
                }
                val currentPos = holder.adapterPosition
                if (currentPos != RecyclerView.NO_POSITION) {
                    notifyItemChanged(currentPos)
                }
            }
        }

        override fun getItemCount(): Int = items.size

        class LogViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
            private val levelBadge: TextView = itemView.findViewById(R.id.logLevelBadge)
            private val timestamp: TextView = itemView.findViewById(R.id.logTimestamp)
            private val tagThread: TextView = itemView.findViewById(R.id.logTagThread)
            private val message: TextView = itemView.findViewById(R.id.logMessage)
            private val stackTrace: TextView = itemView.findViewById(R.id.logStackTrace)

            fun bind(entry: BridgeLogStore.LogEntry, expanded: Boolean, onToggleExpand: () -> Unit) {
                val ctx = itemView.context
                levelBadge.text = entry.level.name
                val (bgRes, fgRes) = when (entry.level) {
                    BridgeLogStore.Level.DEBUG -> R.color.log_debug_bg to R.color.log_debug_fg
                    BridgeLogStore.Level.INFO -> R.color.log_info_bg to R.color.log_info_fg
                    BridgeLogStore.Level.WARN -> R.color.log_warn_bg to R.color.log_warn_fg
                    BridgeLogStore.Level.ERROR -> R.color.log_error_bg to R.color.log_error_fg
                    BridgeLogStore.Level.CRASH -> R.color.log_crash_bg to R.color.log_crash_fg
                }
                levelBadge.backgroundTintList = ColorStateList.valueOf(ContextCompat.getColor(ctx, bgRes))
                levelBadge.setTextColor(ContextCompat.getColor(ctx, fgRes))

                timestamp.text = entry.timestampUtc
                tagThread.text = "${entry.tag} • ${entry.threadName}"
                message.text = entry.message

                val trace = entry.stackTrace?.trimEnd()
                if (trace.isNullOrBlank()) {
                    stackTrace.visibility = View.GONE
                    itemView.setOnClickListener(null)
                } else {
                    stackTrace.visibility = View.VISIBLE
                    if (expanded) {
                        stackTrace.maxLines = Integer.MAX_VALUE
                        stackTrace.text = trace
                    } else {
                        stackTrace.maxLines = 2
                        stackTrace.text = formatCollapsedStackTrace(
                            ctx.getString(R.string.log_tap_to_expand),
                            trace,
                        )
                    }
                    itemView.setOnClickListener { onToggleExpand() }
                }
            }
        }
    }

    companion object {
        private const val TAG = "MainActivity"
        private const val REQ_PERMISSIONS = 1001
        private const val REQ_POST_NOTIFICATIONS = 1002

        private const val STATE_QR_EXPIRES_AT_MS = "state_qr_expires_at_ms"
        private const val STATE_QR_PAYLOAD = "state_qr_payload"
        private const val STATE_SELECTED_LOG_LEVEL = "state_selected_log_level"
        private const val STATE_PENDING_NOTIF_PERM = "state_pending_notif_perm"

        internal fun mapChipToLogLevel(
            chipId: Int,
            allId: Int,
            infoId: Int,
            warnId: Int,
            errorId: Int,
            crashId: Int,
        ): BridgeLogStore.Level {
            return when (chipId) {
                infoId -> BridgeLogStore.Level.INFO
                warnId -> BridgeLogStore.Level.WARN
                errorId -> BridgeLogStore.Level.ERROR
                crashId -> BridgeLogStore.Level.CRASH
                allId -> BridgeLogStore.Level.DEBUG
                else -> BridgeLogStore.Level.DEBUG
            }
        }

        internal fun filterAndOrderLogs(
            entries: List<BridgeLogStore.LogEntry>,
            minLevel: BridgeLogStore.Level,
        ): List<BridgeLogStore.LogEntry> {
            return entries
                .asSequence()
                .filter { it.level.ordinal >= minLevel.ordinal }
                .toList()
                .asReversed()
        }

        internal fun formatAdbStatusSummary(
            shellAlive: Boolean,
            coordinatorState: AdbPairingCoordinator.PairingUiState,
        ): String {
            return if (shellAlive) {
                "ADB Shell Audio: Connected (UID 2000) • ${coordinatorState.statusMessage}"
            } else {
                coordinatorState.statusMessage
            }
        }

        internal fun isQrWindowActive(expiresAtMs: Long, nowMs: Long): Boolean {
            return expiresAtMs > nowMs
        }

        internal fun remainingQrSeconds(expiresAtMs: Long, nowMs: Long): Long {
            val remainingMs = (expiresAtMs - nowMs).coerceAtLeast(0L)
            return if (remainingMs == 0L) 0L else (remainingMs + 999L) / 1000L
        }

        internal fun formatCollapsedStackTrace(hint: String, trace: String): String {
            return "($hint)\n$trace"
        }

        internal fun requiredRuntimePermissions(sdkInt: Int = Build.VERSION.SDK_INT): List<String> {
            return buildList {
                add(Manifest.permission.BLUETOOTH_CONNECT)
                add(Manifest.permission.BLUETOOTH_ADVERTISE)
                if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
                    add(Manifest.permission.POST_NOTIFICATIONS)
                }
                add(Manifest.permission.READ_PHONE_STATE)
                add(Manifest.permission.READ_PHONE_NUMBERS)
                add(Manifest.permission.ANSWER_PHONE_CALLS)
                add(Manifest.permission.CALL_PHONE)
                add(Manifest.permission.READ_CALL_LOG)
                add(Manifest.permission.READ_CONTACTS)
                add(Manifest.permission.WRITE_CONTACTS)
                add(Manifest.permission.RECEIVE_SMS)
                add(Manifest.permission.READ_SMS)
                add(Manifest.permission.SEND_SMS)
                add(Manifest.permission.RECORD_AUDIO)
            }
        }
    }
}
