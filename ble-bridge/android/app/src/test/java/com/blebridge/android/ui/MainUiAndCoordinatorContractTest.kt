package com.blebridge.android.ui

import android.Manifest
import android.os.Build
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.BridgeLogStore.Level
import com.blebridge.android.logging.CrashGuard
import com.blebridge.android.shell.AdbPairingCoordinator
import com.blebridge.android.shell.AdbPairingCoordinator.PairingPhase
import com.blebridge.android.shell.AdbPairingCoordinator.PairingUiState
import com.blebridge.android.shell.AdbWirelessManager
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.xml.parsers.DocumentBuilderFactory

class MainUiAndCoordinatorContractTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private val executors = mutableListOf<ExecutorService>()

    @Before
    fun setUp() {
        BridgeLogStore.initForTest(tempFolder.newFolder("logs"))
    }

    @After
    fun tearDown() {
        for (exec in executors) {
            exec.shutdownNow()
        }
        executors.clear()
        BridgeLogStore.clear()
    }

    private fun newExecutor(): ExecutorService {
        return CrashGuard.wrapExecutor(
            "MainUiContractTest",
            Executors.newSingleThreadExecutor { r -> Thread(r, "ui-contract-worker").apply { isDaemon = true } },
        ).also { executors.add(it) }
    }

    @Test
    fun logViewerFilterMappingOrderingAndExportWorkAcrossAllSeverityLevels() {
        assertEquals(
            Level.DEBUG,
            MainActivity.mapChipToLogLevel(1, allId = 1, infoId = 2, warnId = 3, errorId = 4, crashId = 5),
        )
        assertEquals(
            Level.INFO,
            MainActivity.mapChipToLogLevel(2, allId = 1, infoId = 2, warnId = 3, errorId = 4, crashId = 5),
        )
        assertEquals(
            Level.WARN,
            MainActivity.mapChipToLogLevel(3, allId = 1, infoId = 2, warnId = 3, errorId = 4, crashId = 5),
        )
        assertEquals(
            Level.ERROR,
            MainActivity.mapChipToLogLevel(4, allId = 1, infoId = 2, warnId = 3, errorId = 4, crashId = 5),
        )
        assertEquals(
            Level.CRASH,
            MainActivity.mapChipToLogLevel(5, allId = 1, infoId = 2, warnId = 3, errorId = 4, crashId = 5),
        )
        assertEquals(
            Level.DEBUG,
            MainActivity.mapChipToLogLevel(999, allId = 1, infoId = 2, warnId = 3, errorId = 4, crashId = 5),
        )

        BridgeLogStore.d("UI", "debug line")
        BridgeLogStore.i("UI", "info line")
        BridgeLogStore.w("UI", "warn line")
        BridgeLogStore.e("UI", "error line", IllegalStateException("ui err"))
        BridgeLogStore.crash("UI", "main", RuntimeException("ui crash"))

        val allOrdered = MainActivity.filterAndOrderLogs(BridgeLogStore.getEntries(), Level.DEBUG)
        assertEquals(listOf(Level.CRASH, Level.ERROR, Level.WARN, Level.INFO, Level.DEBUG), allOrdered.map { it.level })

        val warnAndAbove = MainActivity.filterAndOrderLogs(BridgeLogStore.getEntries(), Level.WARN)
        assertEquals(listOf(Level.CRASH, Level.ERROR, Level.WARN), warnAndAbove.map { it.level })

        val crashOnly = MainActivity.filterAndOrderLogs(BridgeLogStore.getEntries(), Level.CRASH)
        assertEquals(1, crashOnly.size)
        assertEquals("ui crash", crashOnly.single().message)

        val exportedWarn = BridgeLogStore.exportAsText(Level.WARN)
        assertFalse(exportedWarn.contains("debug line"))
        assertFalse(exportedWarn.contains("info line"))
        assertTrue(exportedWarn.contains("warn line"))
        assertTrue(exportedWarn.contains("error line"))
        assertTrue(exportedWarn.contains("ui crash"))
    }

    @Test
    fun qrWindowBoundaryHelpersAndAdbStatusSummaryFormatAccurately() {
        assertFalse(MainActivity.isQrWindowActive(0L, 1000L))
        assertFalse(MainActivity.isQrWindowActive(1000L, 1000L))
        assertTrue(MainActivity.isQrWindowActive(1001L, 1000L))

        assertEquals(0L, MainActivity.remainingQrSeconds(1000L, 1000L))
        assertEquals(0L, MainActivity.remainingQrSeconds(500L, 1000L))
        assertEquals(1L, MainActivity.remainingQrSeconds(1001L, 1000L))
        assertEquals(1L, MainActivity.remainingQrSeconds(2000L, 1000L))
        assertEquals(2L, MainActivity.remainingQrSeconds(2001L, 1000L))
        assertEquals(300L, MainActivity.remainingQrSeconds(301_000L, 1000L))

        val idleState = PairingUiState(
            phase = PairingPhase.IDLE,
            statusMessage = "ADB Wireless not paired",
            isBusy = false,
        )
        assertEquals("ADB Wireless not paired", MainActivity.formatAdbStatusSummary(false, idleState))
        assertEquals(
            "ADB Shell Audio: Connected (UID 2000) • ADB Wireless not paired",
            MainActivity.formatAdbStatusSummary(true, idleState),
        )

        val api31Perms = MainActivity.requiredRuntimePermissions(Build.VERSION_CODES.S)
        val api32Perms = MainActivity.requiredRuntimePermissions(Build.VERSION_CODES.S_V2)
        val api33Perms = MainActivity.requiredRuntimePermissions(Build.VERSION_CODES.TIRAMISU)
        assertFalse(api31Perms.contains(Manifest.permission.POST_NOTIFICATIONS))
        assertFalse(api32Perms.contains(Manifest.permission.POST_NOTIFICATIONS))
        assertTrue(api33Perms.contains(Manifest.permission.POST_NOTIFICATIONS))
        assertTrue(api31Perms.contains(Manifest.permission.BLUETOOTH_CONNECT))
        assertTrue(api31Perms.contains(Manifest.permission.RECORD_AUDIO))

        val collapsed = MainActivity.formatCollapsedStackTrace(
            "Tap row to toggle full stack trace",
            "java.lang.RuntimeException: boom\n\tat com.blebridge.android.Foo.bar(Foo.kt:12)",
        )
        assertTrue(collapsed.startsWith("(Tap row to toggle full stack trace)\n"))
    }

    @Test
    fun dashboardManualSubmissionAndCrashGuardHandleInvalidValidAndErrorPaths() {
        val backend = FakeBackend()
        val notif = FakeNotif()
        val coordinator = AdbPairingCoordinator(backend, notif, newExecutor())

        // Invalid dashboard code never calls backend and does not post notification error
        coordinator.submitPairingCodeInternal("12ab", explicitPort = null, fromNotification = false)
        assertEquals(0, backend.pairCalls)
        assertEquals(PairingPhase.ERROR, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)
        assertTrue(notif.errors.isEmpty())

        // Valid dashboard code pairs and launches shell
        val pairedLatch = CountDownLatch(1)
        val reg = coordinator.addListener { state ->
            if (state.phase == PairingPhase.PAIRED && !state.isBusy) {
                pairedLatch.countDown()
            }
        }
        coordinator.submitPairingCodeInternal("048-291", explicitPort = null, fromNotification = false)
        assertTrue(pairedLatch.await(5, TimeUnit.SECONDS))
        reg.close()
        assertEquals(1, backend.pairCalls)
        assertEquals("048291", backend.lastCode)
        assertEquals(1, backend.shellCalls)
        assertFalse(BridgeLogStore.exportAsText().contains("048291"))

        // Guarded UI action catches exceptions without crashing and logs to BridgeLogStore
        val fallback = CrashGuard.runGuarded("MainActivityTest", "openDevOptions", fallback = false) {
            throw IllegalStateException("Intent failed")
        }
        assertFalse(fallback)
        assertTrue(BridgeLogStore.getEntries(Level.ERROR).any { it.message.contains("openDevOptions") })
    }

    @Test
    fun androidUiResourcesAreWellFormedContainAllRequiredKeysAndHaveZeroProhibitedUrls() {
        val resDir = listOf(File("src/main/res"), File("app/src/main/res")).firstOrNull { it.isDirectory }
        assertTrue("Expected src/main/res directory to exist", resDir != null)

        val requiredFiles = listOf(
            "values/strings.xml",
            "values/colors.xml",
            "values-night/colors.xml",
            "values/themes.xml",
            "values-night/themes.xml",
            "layout/activity_main.xml",
            "layout/item_log_entry.xml",
            "drawable/bg_pill_badge.xml",
            "drawable/bg_qr_frame.xml",
        )
        val docFactory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        val schemePrefix = "ht" + "tp://"
        val secureSchemePrefix = "ht" + "tps://"
        val allowedSchemas = listOf(
            "${schemePrefix}schemas.android.com/",
            "${schemePrefix}www.w3.org/",
        )
        for (rel in requiredFiles) {
            val file = File(resDir, rel)
            assertTrue("Missing resource file: $rel", file.isFile)
            val doc = docFactory.newDocumentBuilder().parse(file)
            assertTrue("Invalid XML root in $rel", doc.documentElement != null)
            for ((idx, line) in file.readLines().withIndex()) {
                if (line.contains(schemePrefix) || line.contains(secureSchemePrefix)) {
                    val allowed = allowedSchemas.any { line.contains(it) }
                    assertTrue("Unexpected URL in $rel:${idx + 1}: $line", allowed)
                }
            }
        }

        val stringsDoc = docFactory.newDocumentBuilder().parse(File(resDir, "values/strings.xml"))
        val stringNodes = stringsDoc.getElementsByTagName("string")
        val stringNames = HashSet<String>()
        for (i in 0 until stringNodes.length) {
            val nameAttr = stringNodes.item(i).attributes?.getNamedItem("name")?.nodeValue
            if (!nameAttr.isNullOrBlank()) {
                stringNames.add(nameAttr)
            }
        }
        val expectedKeys = listOf(
            "app_name",
            "bridge_status_idle",
            "service_notification_title",
            "service_notification_text",
            "offline_badge",
            "btn_start_bridge",
            "btn_stop_bridge",
            "btn_permissions",
            "btn_show_qr",
            "btn_unpair",
            "btn_pair_adb",
            "btn_test_call_check",
            "adb_wizard_title",
            "adb_pin_hint",
            "adb_pin_invalid",
            "adb_pairing_in_progress",
            "adb_status_connected",
            "adb_status_paired_waiting",
            "adb_status_not_paired",
            "qr_expires_fmt",
            "qr_expired",
            "bt_ready",
            "bt_not_ready",
            "peer_none",
            "status_stopped",
            "perms_all_granted",
            "test_call_blocked_active",
            "btn_pair_notification",
            "btn_open_dev_options",
            "btn_reconnect_shell",
            "card_logs_title",
            "log_filter_all",
            "log_filter_info",
            "log_filter_warn",
            "log_filter_error",
            "log_filter_crash",
            "btn_log_copy",
            "btn_log_export",
            "btn_log_clear",
        )
        for (key in expectedKeys) {
            assertTrue("Missing string resource key: $key", stringNames.contains(key))
        }
    }

    private class FakeBackend : AdbPairingCoordinator.PairingBackend {
        var paired = false
        var pairCalls = 0
        var shellCalls = 0
        var lastCode: String? = null

        override fun isPaired(): Boolean = paired

        override fun pairWithCode(code: String, explicitPort: Int?): AdbWirelessManager.PairingResult {
            pairCalls++
            lastCode = code
            paired = true
            return AdbWirelessManager.PairingResult(true, "Paired locally")
        }

        override fun launchShellService(explicitPort: Int?): Boolean {
            shellCalls++
            return true
        }
    }

    private class FakeNotif : AdbPairingCoordinator.PairingNotificationPort {
        val errors = mutableListOf<String>()
        override fun showPairingPrompt(): Boolean = true
        override fun showPairingInProgress(): Boolean = true
        override fun showPairingSuccess(statusMessage: String, detailMessage: String?): Boolean = true
        override fun showPairingError(errorMessage: String): Boolean {
            errors.add(errorMessage)
            return true
        }
    }
}
