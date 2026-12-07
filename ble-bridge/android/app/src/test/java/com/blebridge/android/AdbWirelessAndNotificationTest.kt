package com.blebridge.android

import android.os.Build
import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.CrashGuard
import com.blebridge.android.shell.AdbPairingActionReceiver
import com.blebridge.android.shell.AdbPairingCoordinator
import com.blebridge.android.shell.AdbPairingCoordinator.PairingPhase
import com.blebridge.android.shell.AdbPairingCoordinator.PairingUiState
import com.blebridge.android.shell.AdbPairingNotificationHelper
import com.blebridge.android.shell.AdbPairingNotificationHelper.NotificationMode
import com.blebridge.android.shell.AdbSpake2Plus
import com.blebridge.android.shell.AdbWirelessManager
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyPairGenerator
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AdbWirelessAndNotificationTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private val executorsToShutdown = mutableListOf<ExecutorService>()

    @Before
    fun setUp() {
        val logDir = tempFolder.newFolder("logs")
        BridgeLogStore.initForTest(logDir)
    }

    @After
    fun tearDown() {
        for (exec in executorsToShutdown) {
            exec.shutdownNow()
        }
        executorsToShutdown.clear()
        BridgeLogStore.clear()
    }

    private fun newTrackedExecutor(): ExecutorService {
        return Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "m2-test-worker").apply { isDaemon = true }
        }.also { executorsToShutdown.add(it) }
    }

    @Test
    fun pairingCodeNormalizationAcceptsValidFormatsAndRejectsEmbeddedLettersOrNonAsciiDigits() {
        assertEquals("123456", AdbSpake2Plus.normalizePairingCode("123456"))
        assertEquals("048291", AdbSpake2Plus.normalizePairingCode("048-291"))
        assertEquals("123456", AdbSpake2Plus.normalizePairingCode(" 123 456 "))
        assertEquals("001122", AdbSpake2Plus.normalizePairingCode("00-11-22"))

        assertNull(AdbSpake2Plus.normalizePairingCode(""))
        assertNull(AdbSpake2Plus.normalizePairingCode("   "))
        assertNull(AdbSpake2Plus.normalizePairingCode("12345"))
        assertNull(AdbSpake2Plus.normalizePairingCode("1234567"))
        assertNull(AdbSpake2Plus.normalizePairingCode("12ab56"))
        assertNull(AdbSpake2Plus.normalizePairingCode("12ab3456"))
        assertNull(AdbSpake2Plus.normalizePairingCode("١٢٣٤٥٦"))
        assertNull(AdbSpake2Plus.normalizePairingCode("123_456"))
        assertNull(AdbSpake2Plus.normalizePairingCode("123.456"))

        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val peerInfo = AdbSpake2Plus.buildPeerInfo(kp.public)
        assertEquals(AdbSpake2Plus.PEER_INFO_BYTES, peerInfo.size)
    }

    @Test
    fun explicitPortValidationAndPairingPipelineResilienceNeverThrowOrLeakSecrets() {
        assertTrue(AdbWirelessManager.validateExplicitPort(null))
        assertTrue(AdbWirelessManager.validateExplicitPort(1))
        assertTrue(AdbWirelessManager.validateExplicitPort(5555))
        assertTrue(AdbWirelessManager.validateExplicitPort(65535))
        assertFalse(AdbWirelessManager.validateExplicitPort(0))
        assertFalse(AdbWirelessManager.validateExplicitPort(-1))
        assertFalse(AdbWirelessManager.validateExplicitPort(65536))

        val badPortRes = AdbWirelessManager.executePairingPipeline(
            rawCode = "849-201",
            explicitPort = 65536,
            portResolver = { throw AssertionError("portResolver should not be called on invalid port") },
            identityLoader = { throw AssertionError("identityLoader should not be called on invalid port") },
            tlsFactory = { _, _ -> throw AssertionError("tlsFactory should not be called") },
            transportPairing = { _, _, _, _ -> throw AssertionError("transport should not be called") },
        )
        assertFalse(badPortRes.success)
        assertTrue(badPortRes.message.contains("Invalid port"))

        val identityErrRes = AdbWirelessManager.executePairingPipeline(
            rawCode = "849201",
            explicitPort = 41234,
            portResolver = { null },
            identityLoader = { throw IllegalStateException("Keystore corrupted") },
            tlsFactory = { _, _ -> throw AssertionError("tlsFactory should not be called") },
            transportPairing = { _, _, _, _ -> throw AssertionError("transport should not be called") },
        )
        assertFalse(identityErrRes.success)
        assertEquals("Keystore corrupted", identityErrRes.message)

        val identityDir = tempFolder.newFolder("adb-id")
        val keyFile = File(identityDir, "key.pk8")
        val certFile = File(identityDir, "cert.der")
        keyFile.writeBytes(byteArrayOf(0x01, 0x02, 0x03))
        certFile.writeBytes(byteArrayOf(0x04, 0x05, 0x06))

        val (kp, cert) = AdbWirelessManager.loadOrCreateClientIdentityInDir(identityDir)
        assertNotNull(kp.private)
        assertNotNull(cert)
        val sslContext = AdbWirelessManager.buildTls13ContextForIdentity(kp, cert)
        assertEquals("TLSv1.3", sslContext.protocol)

        val tlsFailureRes = AdbWirelessManager.executePairingPipeline(
            rawCode = "849201",
            explicitPort = 41234,
            portResolver = { 41234 },
            identityLoader = { kp to cert },
            tlsFactory = { _, _ -> throw IOException("TLS context init failed") },
            transportPairing = { _, _, _, _ -> throw AssertionError("transport should not be called") },
        )
        assertFalse(tlsFailureRes.success)
        assertEquals("TLS context init failed", tlsFailureRes.message)

        val resolverFailureRes = AdbWirelessManager.executePairingPipeline(
            rawCode = "849201",
            explicitPort = null,
            portResolver = { throw IllegalStateException("NSD binder dead") },
            identityLoader = { throw AssertionError("identityLoader should not be called") },
            tlsFactory = { _, _ -> throw AssertionError("tlsFactory should not be called") },
            transportPairing = { _, _, _, _ -> throw AssertionError("transport should not be called") },
        )
        assertFalse(resolverFailureRes.success)
        assertEquals("NSD binder dead", resolverFailureRes.message)

        val exportedLogs = BridgeLogStore.exportAsText()
        assertFalse(exportedLogs.contains("849201"))
        assertFalse(exportedLogs.contains("849-201"))
        assertTrue(exportedLogs.contains("NSD binder dead"))
    }

    @Test
    fun nsdResolveQueueSerializesCandidatesAndTracksDiscoveryState() {
        val queue = AdbWirelessManager.NsdResolveQueue<String>()
        assertFalse(queue.consumeShouldStopDiscovery())

        queue.markDiscoveryStarted()
        assertEquals("svc1", queue.onCandidateFound("svc1"))
        assertNull(queue.onCandidateFound("svc2"))
        assertNull(queue.onCandidateFound("svc3"))
        assertTrue(queue.isInFlight())
        assertEquals(2, queue.pendingCount())

        assertEquals("svc2", queue.onResolveFailed())
        assertTrue(queue.isInFlight())
        assertEquals(1, queue.pendingCount())

        assertEquals("svc3", queue.onCandidateEvaluated(accepted = false))
        assertTrue(queue.isInFlight())
        assertEquals(0, queue.pendingCount())

        assertNull(queue.onCandidateEvaluated(accepted = true))
        assertTrue(queue.isCompleted())
        assertFalse(queue.isInFlight())
        assertNull(queue.onCandidateFound("svc4"))

        assertTrue(queue.consumeShouldStopDiscovery())
        assertFalse(queue.consumeShouldStopDiscovery())

        val failedDiscoveryQueue = AdbWirelessManager.NsdResolveQueue<String>()
        assertTrue(failedDiscoveryQueue.markDiscoveryStarted())
        failedDiscoveryQueue.markDiscoveryFailedOrStopped()
        assertFalse(failedDiscoveryQueue.consumeShouldStopDiscovery())

        // Timeout / cancellation clears pending candidates and stops resolve chaining
        val timedOutQueue = AdbWirelessManager.NsdResolveQueue<String>()
        assertEquals("cand1", timedOutQueue.onCandidateFound("cand1"))
        assertNull(timedOutQueue.onCandidateFound("cand2"))
        assertNull(timedOutQueue.onCandidateFound("cand3"))
        assertEquals(2, timedOutQueue.pendingCount())
        timedOutQueue.markCompletedOrCancelled()
        assertTrue(timedOutQueue.isCompleted())
        assertFalse(timedOutQueue.isInFlight())
        assertEquals(0, timedOutQueue.pendingCount())
        assertNull(timedOutQueue.onResolveFailed())
        assertNull(timedOutQueue.onCandidateEvaluated(accepted = false))
        assertNull(timedOutQueue.onCandidateFound("cand4"))

        // If timeout completes/cancels BEFORE onDiscoveryStarted fires, late markDiscoveryStarted() returns false
        assertFalse(timedOutQueue.consumeShouldStopDiscovery())
        assertFalse(timedOutQueue.markDiscoveryStarted())
        assertFalse(timedOutQueue.consumeShouldStopDiscovery())
    }

    @Test
    fun resolvedServiceHostAndPortFilterRejectsRemoteHostsAndInvalidPorts() {
        val loopback = InetAddress.getLoopbackAddress()
        val remote = InetAddress.getByAddress(byteArrayOf(192.toByte(), 168.toByte(), 1, 77))
        val localWifi = InetAddress.getByAddress(byteArrayOf(10, 0, 0, 15))

        assertFalse(AdbWirelessManager.isAcceptableResolvedService(0, listOf(loopback)))
        assertFalse(AdbWirelessManager.isAcceptableResolvedService(-5, listOf(loopback)))
        assertFalse(AdbWirelessManager.isAcceptableResolvedService(65536, listOf(loopback)))

        assertTrue(AdbWirelessManager.isAcceptableResolvedService(37123, listOf(loopback)))
        assertFalse(
            AdbWirelessManager.isAcceptableResolvedService(
                37123,
                listOf(remote),
                isLocalInterface = { false },
            ),
        )
        assertTrue(
            AdbWirelessManager.isAcceptableResolvedService(
                37123,
                listOf(remote, localWifi),
                isLocalInterface = { addr -> addr == localWifi },
            ),
        )
    }

    @Test
    fun adbShellSessionWaitsForCmdOkayAndHandlesWrteClseAuthAndDuplicateStls() {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        assertNotNull(kp)

        // 1. Happy path: CNXN -> STLS -> AUTH(1) -> CNXN -> OPEN -> WRTE -> OKAY
        val cmdSeen = AtomicReference<String>("")
        val clientAckedWrte = AtomicBoolean(false)
        val okResult = runAgainstLoopbackServer(
            serverBehavior = { serverInp, serverOut ->
                val cnxn = AdbWirelessManager.readAdbPacket(serverInp)
                assertEquals(AdbWirelessManager.CMD_CNXN, cnxn.cmd)

                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_STLS, 0x01000000, 0, ByteArray(0))
                val stlsAck = AdbWirelessManager.readAdbPacket(serverInp)
                assertEquals(AdbWirelessManager.CMD_STLS, stlsAck.cmd)

                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_AUTH, 1, 0, ByteArray(20) { 0x5A })
                val authReply = AdbWirelessManager.readAdbPacket(serverInp)
                assertEquals(AdbWirelessManager.CMD_AUTH, authReply.cmd)
                assertEquals(2, authReply.arg0)

                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_CNXN, AdbWirelessManager.ADB_VERSION, 4096, "device::\u0000".toByteArray())
                val openPkt = AdbWirelessManager.readAdbPacket(serverInp)
                assertEquals(AdbWirelessManager.CMD_OPEN, openPkt.cmd)
                cmdSeen.set(String(openPkt.payload, Charsets.UTF_8))

                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_WRTE, 99, openPkt.arg0, "started\n".toByteArray())
                val wrteAck = AdbWirelessManager.readAdbPacket(serverInp)
                assertEquals(AdbWirelessManager.CMD_OKAY, wrteAck.cmd)
                assertEquals(99, wrteAck.arg1)
                clientAckedWrte.set(true)

                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_OKAY, 99, openPkt.arg0, ByteArray(0))
            },
            clientSession = { inp, out ->
                AdbWirelessManager.executeAdbShellSession(
                    inp = inp,
                    out = out,
                    localId = 7,
                    cmd = AdbWirelessManager.buildShellLaunchCommand("com.blebridge.android", "tok123"),
                    signToken = { byteArrayOf(0x01, 0x02, 0x03) },
                    upgradeTls = { inp to out },
                )
            },
        )
        assertTrue(okResult)
        assertTrue(clientAckedWrte.get())
        assertTrue(cmdSeen.get().contains("app_process"))

        // 2. CMD_OPEN followed by CMD_CLSE instead of CMD_OKAY -> false
        val closedResult = runAgainstLoopbackServer(
            serverBehavior = { serverInp, serverOut ->
                AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_CNXN, AdbWirelessManager.ADB_VERSION, 4096, "device::\u0000".toByteArray())
                val openPkt = AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_CLSE, 5, openPkt.arg0, ByteArray(0))
            },
            clientSession = { inp, out ->
                AdbWirelessManager.executeAdbShellSession(
                    inp = inp,
                    out = out,
                    localId = 1,
                    cmd = "echo hi",
                    signToken = { ByteArray(0) },
                    upgradeTls = { inp to out },
                )
            },
        )
        assertFalse(closedResult)

        // 3. Max-1 CMD_AUTH guard -> false on second CMD_AUTH
        val doubleAuthResult = runAgainstLoopbackServer(
            serverBehavior = { serverInp, serverOut ->
                AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_AUTH, 1, 0, ByteArray(20))
                AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_AUTH, 1, 0, ByteArray(20))
            },
            clientSession = { inp, out ->
                AdbWirelessManager.executeAdbShellSession(
                    inp = inp,
                    out = out,
                    localId = 1,
                    cmd = "echo hi",
                    signToken = { ByteArray(8) },
                    upgradeTls = { inp to out },
                )
            },
        )
        assertFalse(doubleAuthResult)

        // 4. Duplicate CMD_STLS rejected
        val doubleStlsResult = runAgainstLoopbackServer(
            serverBehavior = { serverInp, serverOut ->
                AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_STLS, 0x01000000, 0, ByteArray(0))
                AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_STLS, 0x01000000, 0, ByteArray(0))
            },
            clientSession = { inp, out ->
                AdbWirelessManager.executeAdbShellSession(
                    inp = inp,
                    out = out,
                    localId = 1,
                    cmd = "echo hi",
                    signToken = { ByteArray(0) },
                    upgradeTls = { inp to out },
                )
            },
        )
        assertFalse(doubleStlsResult)

        // 5. Socket timeout / EOF while awaiting CMD_OKAY -> false
        val timeoutResult = runAgainstLoopbackServer(
            serverBehavior = { serverInp, serverOut ->
                AdbWirelessManager.readAdbPacket(serverInp)
                AdbWirelessManager.sendAdbPacket(serverOut, AdbWirelessManager.CMD_CNXN, AdbWirelessManager.ADB_VERSION, 4096, "device::\u0000".toByteArray())
                AdbWirelessManager.readAdbPacket(serverInp)
                Thread.sleep(250)
            },
            clientSession = { inp, out ->
                AdbWirelessManager.executeAdbShellSession(
                    inp = inp,
                    out = out,
                    localId = 1,
                    cmd = "echo hi",
                    signToken = { ByteArray(0) },
                    upgradeTls = { inp to out },
                )
            },
            clientSoTimeoutMs = 80,
        )
        assertFalse(timeoutResult)
    }

    @Test
    fun notificationPermissionContentAndReceiverDispatchBehaveCorrectly() {
        assertTrue(AdbPairingNotificationHelper.canPostNotification(Build.VERSION_CODES.S, false, true))
        assertFalse(AdbPairingNotificationHelper.canPostNotification(Build.VERSION_CODES.S, false, false))
        assertFalse(AdbPairingNotificationHelper.canPostNotification(Build.VERSION_CODES.TIRAMISU, false, true))
        assertFalse(AdbPairingNotificationHelper.canPostNotification(35, true, false))
        assertTrue(AdbPairingNotificationHelper.canPostNotification(35, true, true))

        val prompt = AdbPairingNotificationHelper.buildNotificationContent(NotificationMode.PROMPT)
        assertTrue(prompt.includeRemoteInput)
        assertFalse(prompt.indeterminateProgress)

        val progress = AdbPairingNotificationHelper.buildNotificationContent(NotificationMode.IN_PROGRESS)
        assertFalse(progress.includeRemoteInput)
        assertTrue(progress.indeterminateProgress)
        assertTrue(progress.ongoing)

        val success = AdbPairingNotificationHelper.buildNotificationContent(
            NotificationMode.SUCCESS,
            statusMessage = "Paired & Shell Audio Ready",
            detailMessage = "Done",
        )
        assertFalse(success.includeRemoteInput)
        assertTrue(success.autoCancel)
        assertEquals("Paired & Shell Audio Ready", success.title)

        val error = AdbPairingNotificationHelper.buildNotificationContent(
            NotificationMode.ERROR,
            statusMessage = "Wrong pairing code",
        )
        assertTrue(error.includeRemoteInput)
        assertFalse(error.autoCancel)

        var progressCalls = 0
        val submitted = mutableListOf<String>()
        assertFalse(
            AdbPairingActionReceiver.handleNotificationAction(
                action = "com.example.OTHER",
                rawCode = "123456",
                showProgress = { progressCalls++ },
                submitCode = { submitted.add(it) },
            ),
        )
        assertEquals(0, progressCalls)
        assertTrue(submitted.isEmpty())

        assertTrue(
            AdbPairingActionReceiver.handleNotificationAction(
                action = AdbPairingNotificationHelper.ACTION_SUBMIT_PAIRING_CODE,
                rawCode = "048-291",
                showProgress = { progressCalls++ },
                submitCode = { submitted.add(it) },
            ),
        )
        assertEquals(1, progressCalls)
        assertEquals(listOf("048-291"), submitted)

        assertTrue(
            AdbPairingActionReceiver.handleNotificationAction(
                action = AdbPairingNotificationHelper.ACTION_SUBMIT_PAIRING_CODE,
                rawCode = "   ",
                showProgress = { progressCalls++ },
                submitCode = { submitted.add(it) },
            ),
        )
        assertEquals(1, progressCalls)
        assertEquals(listOf("048-291", "   "), submitted)
        assertFalse(BridgeLogStore.exportAsText().contains("048291"))
        assertFalse(BridgeLogStore.exportAsText().contains("048-291"))
    }

    @Test
    fun pairingCoordinatorHandlesInvalidCodesValidSuccessShellPendingAndErrors() {
        val backend = FakePairingBackend()
        val notif = FakeNotificationPort()
        val coordinator = AdbPairingCoordinator(backend, notif, newTrackedExecutor())

        assertEquals(PairingPhase.IDLE, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)

        assertTrue(coordinator.requestPairingNotificationInternal())
        assertEquals(PairingPhase.WAITING_FOR_CODE, coordinator.getState().phase)
        assertEquals(1, notif.promptCount)

        notif.promptResult = false
        assertFalse(coordinator.requestPairingNotificationInternal())
        assertEquals(PairingPhase.ERROR, coordinator.getState().phase)
        notif.promptResult = true

        // Invalid code never calls pairWithCode and posts retryable notification error
        coordinator.submitPairingCodeInternal("12ab3456", explicitPort = 37111, fromNotification = true)
        assertEquals(0, backend.pairCalls)
        assertEquals(PairingPhase.ERROR, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)
        assertEquals(1, notif.errorMessages.size)

        // Valid code -> PAIRING -> pairWithCode("048291", 37111) -> launchShellService(null) -> PAIRED
        val pairedLatch = CountDownLatch(1)
        val states = CopyOnWriteArrayList<PairingUiState>()
        val reg = coordinator.addListener { state ->
            states.add(state)
            if (state.phase == PairingPhase.PAIRED && !state.isBusy) {
                pairedLatch.countDown()
            }
        }
        coordinator.submitPairingCodeInternal("048-291", explicitPort = 37111, fromNotification = true)
        assertTrue(pairedLatch.await(5, TimeUnit.SECONDS))
        reg.close()

        assertEquals(1, backend.pairCalls)
        assertEquals("048291", backend.lastCode)
        assertEquals(37111, backend.lastPairPort)
        assertEquals(1, backend.shellCalls)
        assertNull("Shell launch must not reuse pairing explicitPort", backend.lastShellPort)
        assertEquals(PairingPhase.PAIRED, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)
        assertEquals(1, notif.progressCount)
        assertEquals("Paired & Shell Audio Ready", notif.successTitles.single())
        assertTrue(states.any { it.phase == PairingPhase.PAIRING && it.isBusy })

        // Shell launch returning false still marks PAIRED with pending detail
        backend.shellResult = false
        val pendingLatch = CountDownLatch(1)
        val regPending = coordinator.addListener { state ->
            if (state.phase == PairingPhase.PAIRED && !state.isBusy) {
                pendingLatch.countDown()
            }
        }
        coordinator.submitPairingCodeInternal("654321", explicitPort = null, fromNotification = true)
        assertTrue(pendingLatch.await(5, TimeUnit.SECONDS))
        regPending.close()
        assertTrue(coordinator.getState().statusMessage.contains("shell pending"))

        // Pairing exception recovers cleanly to ERROR without leaking code
        backend.pairException = IllegalStateException("Socket boom")
        val errLatch = CountDownLatch(1)
        val regErr = coordinator.addListener { state ->
            if (state.phase == PairingPhase.ERROR && !state.isBusy) {
                errLatch.countDown()
            }
        }
        coordinator.submitPairingCodeInternal("777888", explicitPort = null, fromNotification = true)
        assertTrue(errLatch.await(5, TimeUnit.SECONDS))
        regErr.close()
        assertFalse(coordinator.getState().isBusy)
        assertEquals("Socket boom", notif.errorMessages.last())
        val logs = BridgeLogStore.exportAsText()
        assertFalse(logs.contains("048291"))
        assertFalse(logs.contains("777888"))
    }

    @Test
    fun pairingCoordinatorGuardsConcurrentSubmissionsShutdownAndListeners() {
        val backend = FakePairingBackend()
        val notif = FakeNotificationPort()
        val blockFirst = CountDownLatch(1)
        val firstStarted = CountDownLatch(1)
        backend.onPairBlock = {
            firstStarted.countDown()
            blockFirst.await(5, TimeUnit.SECONDS)
        }

        val executor = newTrackedExecutor()
        val coordinator = AdbPairingCoordinator(backend, notif, executor)

        val doneLatch = CountDownLatch(1)
        val throwingReg = coordinator.addListener { throw RuntimeException("UI listener crash") }
        val healthyReg = coordinator.addListener { state ->
            if (state.phase == PairingPhase.PAIRED && !state.isBusy) {
                doneLatch.countDown()
            }
        }

        coordinator.submitPairingCodeInternal("111222", explicitPort = 40001, fromNotification = true)
        assertTrue(firstStarted.await(5, TimeUnit.SECONDS))

        // Concurrent submission must be ignored without launching a second pairWithCode
        coordinator.submitPairingCodeInternal("333444", explicitPort = 40002, fromNotification = true)
        assertEquals(1, backend.pairCalls)
        assertEquals(PairingPhase.PAIRING, coordinator.getState().phase)
        assertTrue(coordinator.getState().isBusy)

        blockFirst.countDown()
        assertTrue(doneLatch.await(5, TimeUnit.SECONDS))
        assertEquals(1, backend.pairCalls)
        assertEquals(PairingPhase.PAIRED, coordinator.getState().phase)

        throwingReg.close()
        throwingReg.close()
        healthyReg.close()

        // launchShellIfPaired transitions cleanly
        backend.paired = false
        coordinator.launchShellIfPairedInternal(null)
        assertEquals(PairingPhase.IDLE, coordinator.getState().phase)

        backend.paired = true
        backend.shellResult = false
        val shellErrLatch = CountDownLatch(1)
        val shellReg = coordinator.addListener { state ->
            if (state.phase == PairingPhase.ERROR && !state.isBusy) {
                shellErrLatch.countDown()
            }
        }
        coordinator.launchShellIfPairedInternal(39000)
        assertTrue(shellErrLatch.await(5, TimeUnit.SECONDS))
        shellReg.close()
        assertEquals(39000, backend.lastShellPort)

        // Shutdown executor recovers to ERROR
        executor.shutdownNow()
        coordinator.submitPairingCodeInternal("555666", fromNotification = true)
        assertEquals(PairingPhase.ERROR, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)
    }

    @Test
    fun pairingCoordinatorRecoversFromRejectedExecutionWhileNotShutdownWithoutWedging() {
        val worker = newTrackedExecutor()
        val rejectSubmissions = AtomicBoolean(true)
        val flakyDelegate = object : AbstractExecutorService() {
            override fun shutdown() = worker.shutdown()
            override fun shutdownNow(): MutableList<Runnable> = worker.shutdownNow()
            override fun isShutdown(): Boolean = worker.isShutdown
            override fun isTerminated(): Boolean = worker.isTerminated
            override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean =
                worker.awaitTermination(timeout, unit)

            override fun execute(command: Runnable) {
                if (rejectSubmissions.get()) {
                    throw RejectedExecutionException("Simulated queue saturation")
                }
                worker.execute(command)
            }
        }
        val guardedExecutor = CrashGuard.wrapExecutor("AdbPairingCoordinator", flakyDelegate)
        val backend = FakePairingBackend()
        val notif = FakeNotificationPort()
        val coordinator = AdbPairingCoordinator(backend, notif, guardedExecutor)

        // 1. Rejection while isShutdown == false must recover to ERROR (isBusy = false)
        coordinator.submitPairingCodeInternal("123456", explicitPort = 37111, fromNotification = true)
        assertEquals(0, backend.pairCalls)
        assertEquals(PairingPhase.ERROR, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)
        assertEquals(1, notif.errorMessages.size)

        // 2. Subsequent valid submission after rejection clears must succeed
        rejectSubmissions.set(false)
        val pairedLatch = CountDownLatch(1)
        val reg = coordinator.addListener { state ->
            if (state.phase == PairingPhase.PAIRED && !state.isBusy) {
                pairedLatch.countDown()
            }
        }
        coordinator.submitPairingCodeInternal("654321", explicitPort = 37112, fromNotification = true)
        assertTrue(pairedLatch.await(5, TimeUnit.SECONDS))
        reg.close()

        assertEquals(1, backend.pairCalls)
        assertEquals("654321", backend.lastCode)
        assertEquals(37112, backend.lastPairPort)
        assertEquals(PairingPhase.PAIRED, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)

        // 3. launchShellIfPairedInternal also recovers from RejectedExecutionException without wedging
        rejectSubmissions.set(true)
        coordinator.launchShellIfPairedInternal(explicitPort = 39001)
        assertEquals(1, backend.shellCalls) // unchanged from pairing launch
        assertEquals(PairingPhase.ERROR, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)

        rejectSubmissions.set(false)
        val shellLatch = CountDownLatch(1)
        val shellReg = coordinator.addListener { state ->
            if (state.phase == PairingPhase.PAIRED && !state.isBusy) {
                shellLatch.countDown()
            }
        }
        coordinator.launchShellIfPairedInternal(explicitPort = 39002)
        assertTrue(shellLatch.await(5, TimeUnit.SECONDS))
        shellReg.close()

        assertEquals(2, backend.shellCalls)
        assertEquals(39002, backend.lastShellPort)
        assertEquals(PairingPhase.PAIRED, coordinator.getState().phase)
        assertFalse(coordinator.getState().isBusy)

        // 4. Unwrapped ExecutorService throwing RejectedExecutionException directly also recovers
        val rawRejectingCoordinator = AdbPairingCoordinator(FakePairingBackend(), FakeNotificationPort(), flakyDelegate)
        rejectSubmissions.set(true)
        rawRejectingCoordinator.submitPairingCodeInternal("111222", explicitPort = 37113, fromNotification = false)
        assertEquals(PairingPhase.ERROR, rawRejectingCoordinator.getState().phase)
        assertFalse(rawRejectingCoordinator.getState().isBusy)
    }

    private fun runAgainstLoopbackServer(
        serverBehavior: (DataInputStream, DataOutputStream) -> Unit,
        clientSession: (DataInputStream, DataOutputStream) -> Boolean,
        clientSoTimeoutMs: Int = 3_000,
    ): Boolean {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            val serverError = AtomicReference<Throwable?>()
            val serverThread = Thread {
                try {
                    server.accept().use { sock ->
                        sock.soTimeout = 3_000
                        serverBehavior(
                            DataInputStream(sock.getInputStream()),
                            DataOutputStream(sock.getOutputStream()),
                        )
                    }
                } catch (t: Throwable) {
                    serverError.set(t)
                }
            }.apply {
                isDaemon = true
                start()
            }

            val result = Socket(InetAddress.getLoopbackAddress(), server.localPort).use { client ->
                client.soTimeout = clientSoTimeoutMs
                clientSession(
                    DataInputStream(client.getInputStream()),
                    DataOutputStream(client.getOutputStream()),
                )
            }
            serverThread.join(3_000)
            return result
        }
    }

    private class FakePairingBackend : AdbPairingCoordinator.PairingBackend {
        var paired: Boolean = false
        var pairResult: AdbWirelessManager.PairingResult = AdbWirelessManager.PairingResult(true, "Paired on 37111")
        var pairException: Throwable? = null
        var shellResult: Boolean = true
        var onPairBlock: (() -> Unit)? = null

        var pairCalls: Int = 0
        var shellCalls: Int = 0
        var lastCode: String? = null
        var lastPairPort: Int? = null
        var lastShellPort: Int? = -1

        override fun isPaired(): Boolean = paired

        override fun pairWithCode(code: String, explicitPort: Int?): AdbWirelessManager.PairingResult {
            pairCalls++
            lastCode = code
            lastPairPort = explicitPort
            onPairBlock?.invoke()
            pairException?.let { throw it }
            if (pairResult.success) {
                paired = true
            }
            return pairResult
        }

        override fun launchShellService(explicitPort: Int?): Boolean {
            shellCalls++
            lastShellPort = explicitPort
            return shellResult
        }
    }

    private class FakeNotificationPort : AdbPairingCoordinator.PairingNotificationPort {
        var promptResult: Boolean = true
        var promptCount: Int = 0
        var progressCount: Int = 0
        val successTitles = mutableListOf<String>()
        val errorMessages = mutableListOf<String>()

        override fun showPairingPrompt(): Boolean {
            promptCount++
            return promptResult
        }

        override fun showPairingInProgress(): Boolean {
            progressCount++
            return true
        }

        override fun showPairingSuccess(statusMessage: String, detailMessage: String?): Boolean {
            successTitles.add(statusMessage)
            return true
        }

        override fun showPairingError(errorMessage: String): Boolean {
            errorMessages.add(errorMessage)
            return true
        }
    }
}
