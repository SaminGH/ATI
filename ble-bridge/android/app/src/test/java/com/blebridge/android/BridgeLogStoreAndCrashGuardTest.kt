package com.blebridge.android

import com.blebridge.android.logging.BridgeLogStore
import com.blebridge.android.logging.BridgeLogStore.Level
import com.blebridge.android.logging.CrashGuard
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.PrintStream
import java.io.PrintWriter
import java.time.Instant
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class BridgeLogStoreAndCrashGuardTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private lateinit var logDir: File
    private var originalDefaultHandler: Thread.UncaughtExceptionHandler? = null

    @Before
    fun setUp() {
        originalDefaultHandler = Thread.getDefaultUncaughtExceptionHandler()
        CrashGuard.uninstallForTest()
        logDir = tempFolder.newFolder("logs")
        BridgeLogStore.initForTest(logDir)
    }

    @After
    fun tearDown() {
        CrashGuard.uninstallForTest()
        Thread.setDefaultUncaughtExceptionHandler(originalDefaultHandler)
        BridgeLogStore.clear()
    }

    @Test
    fun structuredEntriesRecordMetadataLevelsAndExportText() {
        val boom = IllegalStateException("sample failure")
        BridgeLogStore.d("TagD", "debug msg")
        BridgeLogStore.i("TagI", "info msg")
        BridgeLogStore.w("TagW", "warn msg")
        BridgeLogStore.e("TagE", "error msg", boom)
        BridgeLogStore.crash("TagCrash", "worker-9", IllegalArgumentException("fatal bug"))

        val all = BridgeLogStore.getEntries()
        assertEquals(5, all.size)
        for (idx in 1 until all.size) {
            assertTrue(all[idx].id > all[idx - 1].id)
        }
        all.forEach { entry ->
            assertNotNull(Instant.parse(entry.timestampUtc))
            assertTrue(entry.timestampUtc.endsWith("Z"))
        }

        assertEquals(Level.DEBUG, all[0].level)
        assertNull(all[0].stackTrace)
        assertEquals(Thread.currentThread().name, all[0].threadName)

        assertEquals(Level.ERROR, all[3].level)
        assertNotNull(all[3].stackTrace)
        assertTrue(all[3].stackTrace!!.contains("IllegalStateException"))

        assertEquals(Level.CRASH, all[4].level)
        assertEquals("worker-9", all[4].threadName)
        assertEquals("fatal bug", all[4].message)
        assertNotNull(all[4].stackTrace)

        val warnAndUp = BridgeLogStore.getEntries(Level.WARN)
        assertEquals(listOf(Level.WARN, Level.ERROR, Level.CRASH), warnAndUp.map { it.level })

        val crashOnly = BridgeLogStore.getEntries(Level.CRASH)
        assertEquals(1, crashOnly.size)
        assertEquals("worker-9", crashOnly[0].threadName)

        val exportedError = BridgeLogStore.exportAsText(Level.ERROR)
        assertFalse(exportedError.contains("debug msg"))
        assertFalse(exportedError.contains("warn msg"))
        assertTrue(exportedError.contains("[ERROR]"))
        assertTrue(exportedError.contains("[CRASH] [worker-9] TagCrash: fatal bug"))
        assertTrue(exportedError.contains("IllegalArgumentException"))
    }

    @Test
    fun boundedRingBufferAndConcurrentLoggingPreserveNewestEntries() {
        val total = 1150
        for (i in 1..total) {
            BridgeLogStore.i("RingTest", "entry-$i")
        }
        val entries = BridgeLogStore.getEntries()
        assertEquals(1000, entries.size)
        assertEquals("entry-151", entries.first().message)
        assertEquals("entry-1150", entries.last().message)

        BridgeLogStore.clear()
        val threads = 8
        val perThread = 50
        val startLatch = CountDownLatch(1)
        val doneLatch = CountDownLatch(threads)
        val workers = (0 until threads).map { tIdx ->
            Thread({
                startLatch.await()
                for (j in 0 until perThread) {
                    BridgeLogStore.d("Concurrent", "t=$tIdx-$j")
                }
                doneLatch.countDown()
            }, "log-worker-$tIdx")
        }
        workers.forEach { it.start() }
        startLatch.countDown()
        assertTrue(doneLatch.await(10, TimeUnit.SECONDS))

        val concurrentEntries = BridgeLogStore.getEntries()
        assertEquals(threads * perThread, concurrentEntries.size)
        assertEquals(
            concurrentEntries.size,
            concurrentEntries.map { it.id }.toSet().size,
        )
        for (idx in 1 until concurrentEntries.size) {
            assertTrue(
                "Expected strictly ascending id at index $idx: " +
                    "${concurrentEntries[idx - 1].id} -> ${concurrentEntries[idx].id}",
                concurrentEntries[idx].id > concurrentEntries[idx - 1].id,
            )
            assertFalse(
                "Expected non-decreasing timestampUtc at index $idx",
                Instant.parse(concurrentEntries[idx].timestampUtc)
                    .isBefore(Instant.parse(concurrentEntries[idx - 1].timestampUtc)),
            )
        }
        val diskIds = BridgeLogStore.getLogFiles()
            .asReversed()
            .flatMap { it.readLines() }
            .filter { it.isNotBlank() }
        assertEquals(concurrentEntries.size, diskIds.size)
    }

    @Test
    fun redactSecretsMasksPinsAndPrivateKeysWithoutCorruptingTimestampsPortsPhonesOrHex() {
        val pemSample = "-----BEGIN PRIVATE KEY-----\n" +
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n" +
            "-----END PRIVATE KEY-----"
        val truncatedPem = "-----BEGIN EC PRIVATE KEY-----\nMIIBaQIBADAQBgkqhkiG9w0BAQEFA"

        assertEquals("Pairing [REDACTED_CODE]", BridgeLogStore.redactSecrets("Pairing 123456"))
        assertEquals("Submitted [REDACTED_CODE].", BridgeLogStore.redactSecrets("Submitted 123456."))
        assertEquals("Code [REDACTED_CODE] failed", BridgeLogStore.redactSecrets("Code 048-291 failed"))
        assertEquals("code=[REDACTED_CODE]", BridgeLogStore.redactSecrets("code=123 456"))
        assertEquals("PIN is [REDACTED_CODE]", BridgeLogStore.redactSecrets("PIN is 123 456"))
        assertEquals(
            "User typed [REDACTED_CODE] into dialog",
            BridgeLogStore.redactSecrets("User typed 123 456 into dialog"),
        )
        assertEquals("PIN: [REDACTED_CODE]", BridgeLogStore.redactSecrets("PIN: 123456"))
        assertEquals("pairing_code=[REDACTED_CODE]", BridgeLogStore.redactSecrets("pairing_code=048-291"))
        assertEquals("[REDACTED_PRIVATE_KEY]", BridgeLogStore.redactSecrets(pemSample))
        assertEquals("[REDACTED_PRIVATE_KEY]", BridgeLogStore.redactSecrets(truncatedPem))
        assertEquals(
            "privateKey=[REDACTED_PRIVATE_KEY] pkcs8: [REDACTED_PRIVATE_KEY]",
            BridgeLogStore.redactSecrets(
                "privateKey=MIIEvQIBADANBgkqhkiG9w0BAQEFA pkcs8: ABCDEFGH1234567890",
            ),
        )

        val safeStrings = listOf(
            "2026-12-06T22:30:00.123Z",
            "127.0.0.1:41234",
            "123-456-7890",
            "123 456 7890",
            "555 123 4567",
            "5551234567",
            "a1b2c3123456ef09",
            "550e8400-e29b-41d4-a716-446655440000",
        )
        safeStrings.forEach { safe ->
            assertEquals("Should not corrupt: $safe", safe, BridgeLogStore.redactSecrets(safe))
        }

        val secretException = RuntimeException("pairing PIN: 654321 failed with key private_key=MIIEvQIBADANBgkqhkiG")
        BridgeLogStore.e("AdbPair", "Failed code=123 456", secretException)
        val entry = BridgeLogStore.getEntries().single()
        assertFalse(entry.message.contains("123 456"))
        assertTrue(entry.message.contains("[REDACTED_CODE]"))
        assertNotNull(entry.stackTrace)
        assertFalse(entry.stackTrace!!.contains("654321"))
        assertFalse(entry.stackTrace!!.contains("MIIEvQIBADANBgkqhkiG"))
        assertTrue(entry.stackTrace!!.contains("[REDACTED_CODE]"))
        assertTrue(entry.stackTrace!!.contains("[REDACTED_PRIVATE_KEY]"))
    }

    @Test
    fun persistenceSyncFlushRotationGetLogFilesAndClearWorkAsExpected() {
        BridgeLogStore.initForTest(logDir, maxFileBytes = 220L, maxFiles = 4)

        BridgeLogStore.log(
            level = Level.INFO,
            tag = "SyncTest",
            message = "immediate-disk-entry",
            syncFlush = true,
        )
        val filesAfterOne = BridgeLogStore.getLogFiles()
        assertEquals(1, filesAfterOne.size)
        assertEquals("blebridge.log", filesAfterOne[0].name)
        assertTrue(filesAfterOne[0].readText().contains("immediate-disk-entry"))

        for (i in 1..25) {
            BridgeLogStore.i("Rotate", "rotated-payload-line-$i-0123456789abcdef")
        }

        val rotatedFiles = BridgeLogStore.getLogFiles()
        assertTrue(rotatedFiles.size in 2..4)
        assertEquals("blebridge.log", rotatedFiles.first().name)
        for (idx in 1 until rotatedFiles.size) {
            assertEquals("blebridge.log.$idx", rotatedFiles[idx].name)
        }
        val combinedDiskText = rotatedFiles.joinToString("\n") { it.readText() }
        assertTrue(combinedDiskText.contains("rotated-payload-line-25"))

        BridgeLogStore.clear()
        assertTrue(BridgeLogStore.getEntries().isEmpty())
        assertTrue(BridgeLogStore.getLogFiles().isEmpty())
    }

    @Test
    fun initHydratesPersistedCrashAndRotatedEntriesWithStackTracesIntact() {
        BridgeLogStore.initForTest(logDir, maxFileBytes = 450L, maxFiles = 4)

        BridgeLogStore.i("BootTag", "older-rotated-entry-0123456789abcdef0123456789abcdef")
        BridgeLogStore.w("WarnTag", "second-entry-0123456789abcdef0123456789abcdef")
        val fatal = IllegalStateException("fatal persisted crash PIN is 123 456")
        BridgeLogStore.crash("CrashTag", "main", fatal)

        val originalAll = BridgeLogStore.getEntries()
        val originalCrash = BridgeLogStore.getEntries(Level.CRASH).single()
        assertTrue(BridgeLogStore.getLogFiles().isNotEmpty())

        // Simulate process restart by re-initializing BridgeLogStore on the same directory
        BridgeLogStore.initForTest(logDir, maxFileBytes = 450L, maxFiles = 4)

        val reloadedAll = BridgeLogStore.getEntries()
        assertEquals(originalAll.size, reloadedAll.size)
        for (idx in 1 until reloadedAll.size) {
            assertTrue(reloadedAll[idx].id > reloadedAll[idx - 1].id)
        }

        val reloadedCrash = BridgeLogStore.getEntries(Level.CRASH).single()
        assertEquals(originalCrash.timestampUtc, reloadedCrash.timestampUtc)
        assertEquals("CrashTag", reloadedCrash.tag)
        assertEquals("main", reloadedCrash.threadName)
        assertEquals("fatal persisted crash PIN is [REDACTED_CODE]", reloadedCrash.message)
        assertNotNull(reloadedCrash.stackTrace)
        assertEquals(originalCrash.stackTrace, reloadedCrash.stackTrace)
        assertTrue(reloadedCrash.stackTrace!!.contains("IllegalStateException"))

        // Subsequent logging continues with strictly ascending ids
        BridgeLogStore.i("PostRestart", "after-hydration")
        val afterNewLog = BridgeLogStore.getEntries()
        assertEquals(originalAll.size + 1, afterNewLog.size)
        assertTrue(afterNewLog.last().id > reloadedCrash.id)
    }

    @Test
    fun observableListenersSupportIdentityRegistrationCloseExceptionIsolationAndClear() {
        val countA = AtomicInteger(0)
        val countB = AtomicInteger(0)
        val seenEntriesInsideCallback = AtomicInteger(0)
        val sameCallback: () -> Unit = {
            countA.incrementAndGet()
            seenEntriesInsideCallback.set(BridgeLogStore.getEntries().size)
        }

        val handle1 = BridgeLogStore.addListener(sameCallback)
        val handle2 = BridgeLogStore.addListener(sameCallback)
        val throwingHandle = BridgeLogStore.addListener { throw IllegalStateException("listener boom") }
        val handleB = BridgeLogStore.addListener { countB.incrementAndGet() }

        BridgeLogStore.i("Listener", "first")
        assertEquals(2, countA.get())
        assertEquals(1, countB.get())
        assertEquals(1, seenEntriesInsideCallback.get())

        handle1.close()
        handle1.close() // idempotent close
        BridgeLogStore.i("Listener", "second")
        assertEquals(3, countA.get())
        assertEquals(2, countB.get())

        handle2.close()
        throwingHandle.close()
        BridgeLogStore.clear()
        assertEquals(3, countA.get())
        assertEquals(3, countB.get())
        handleB.close()
    }

    @Test
    fun runGuardedHandlesSuccessAndFailuresInBothOverloads() {
        val ok = CrashGuard.runGuarded("GuardTag", "compute", fallback = -1) { 42 }
        assertEquals(42, ok)

        val recovered = CrashGuard.runGuarded("GuardTag", "computeFail", fallback = -1) {
            throw IllegalStateException("bad compute")
        }
        assertEquals(-1, recovered)

        val sideEffect = AtomicBoolean(false)
        CrashGuard.runGuarded("GuardTag", "unitSuccess") {
            sideEffect.set(true)
        }
        assertTrue(sideEffect.get())

        CrashGuard.runGuarded("GuardTag", "unitFail") {
            throw AssertionError("assertion failure")
        }

        val errors = BridgeLogStore.getEntries(Level.ERROR)
        assertEquals(2, errors.size)
        assertTrue(errors[0].message.contains("computeFail"))
        assertTrue(errors[0].message.contains("bad compute"))
        assertTrue(errors[1].message.contains("unitFail"))
        assertTrue(errors[1].message.contains("assertion failure"))
    }

    @Test
    fun wrapExecutorKeepsWorkerAlivePropagatesFuturesHandlesShutdownAndIsIdempotent() {
        val raw = Executors.newSingleThreadExecutor()
        val guarded = CrashGuard.wrapExecutor("ExecTag", raw)
        assertSame(guarded, CrashGuard.wrapExecutor("ExecTag", guarded))

        try {
            val survived = CountDownLatch(1)
            guarded.execute { throw RuntimeException("execute boom") }
            guarded.execute { survived.countDown() }
            assertTrue("Worker thread should survive execute failure", survived.await(5, TimeUnit.SECONDS))

            val callableFuture = guarded.submit(Callable<String> {
                throw IllegalArgumentException("callable boom")
            })
            try {
                callableFuture.get(5, TimeUnit.SECONDS)
                fail("Expected ExecutionException from submit(Callable)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is IllegalArgumentException)
            }

            val runnableFuture = guarded.submit(Runnable {
                throw IllegalStateException("runnable boom")
            })
            try {
                runnableFuture.get(5, TimeUnit.SECONDS)
                fail("Expected ExecutionException from submit(Runnable)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is IllegalStateException)
            }

            val runnableWithResult = guarded.submit(
                Runnable { throw UnsupportedOperationException("runnable result boom") },
                "ignored",
            )
            try {
                runnableWithResult.get(5, TimeUnit.SECONDS)
                fail("Expected ExecutionException from submit(Runnable, T)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is UnsupportedOperationException)
            }

            val allFutures = guarded.invokeAll(
                listOf(
                    Callable { "ok" },
                    Callable<String> { throw RuntimeException("invokeAll boom") },
                ),
            )
            assertEquals("ok", allFutures[0].get())
            try {
                allFutures[1].get()
                fail("Expected ExecutionException from invokeAll failing task")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RuntimeException)
            }

            val anyResult = guarded.invokeAny(
                listOf(
                    Callable<String> { throw RuntimeException("invokeAny fail 1") },
                    Callable { "winner" },
                ),
            )
            assertEquals("winner", anyResult)

            val errors = BridgeLogStore.getEntries(Level.ERROR)
            assertTrue(errors.size >= 6)

            guarded.shutdown()
            assertTrue(guarded.isShutdown)
            assertTrue(guarded.awaitTermination(5, TimeUnit.SECONDS))
            assertTrue(guarded.isTerminated)

            // RejectedExecutionException on execute/submit/invokeAll/invokeAny after shutdown is guarded with WARN
            guarded.execute { }

            val rejectedCallableFuture = guarded.submit(Callable { "never" })
            assertTrue(rejectedCallableFuture.isDone)
            try {
                rejectedCallableFuture.get(1, TimeUnit.SECONDS)
                fail("Expected ExecutionException for rejected submit(Callable)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RejectedExecutionException)
            }

            val rejectedRunnableFuture = guarded.submit(Runnable { })
            assertTrue(rejectedRunnableFuture.isDone)
            try {
                rejectedRunnableFuture.get(1, TimeUnit.SECONDS)
                fail("Expected ExecutionException for rejected submit(Runnable)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RejectedExecutionException)
            }

            val rejectedRunnableValFuture = guarded.submit(Runnable { }, "val")
            assertTrue(rejectedRunnableValFuture.isDone)
            try {
                rejectedRunnableValFuture.get(1, TimeUnit.SECONDS)
                fail("Expected ExecutionException for rejected submit(Runnable, T)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RejectedExecutionException)
            }

            val rejectedAll = guarded.invokeAll(listOf(Callable { "a" }, Callable { "b" }))
            assertEquals(2, rejectedAll.size)
            assertTrue(rejectedAll.all { it.isDone })
            try {
                rejectedAll[0].get(1, TimeUnit.SECONDS)
                fail("Expected ExecutionException for rejected invokeAll")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RejectedExecutionException)
            }

            val rejectedAllTimed = guarded.invokeAll(listOf(Callable { "a" }), 50, TimeUnit.MILLISECONDS)
            assertEquals(1, rejectedAllTimed.size)
            assertTrue(rejectedAllTimed[0].isDone)

            try {
                guarded.invokeAny(listOf(Callable { "a" }))
                fail("Expected ExecutionException for rejected invokeAny")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RejectedExecutionException)
            }

            try {
                guarded.invokeAny(listOf(Callable { "a" }), 50, TimeUnit.MILLISECONDS)
                fail("Expected ExecutionException for rejected invokeAny(timeout)")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is RejectedExecutionException)
            }

            val warns = BridgeLogStore.getEntries(Level.WARN)
            assertTrue(warns.count { it.level == Level.WARN && it.message.contains("rejected") } >= 8)
            assertTrue(guarded.shutdownNow().isEmpty())
        } finally {
            guarded.shutdownNow()
        }
    }

    @Test
    fun bleBridgeApplicationExtendsAndroidApplication() {
        assertEquals(
            android.app.Application::class.java,
            BleBridgeApplication::class.java.superclass,
        )
    }

    @Test
    fun uncaughtExceptionHandlerAbsorbsBackgroundThreadsAndDelegatesMainThreadAfterSyncFlush() {
        val prevCalls = AtomicInteger(0)
        val prevThread = AtomicReference<Thread?>()
        val prevThrowable = AtomicReference<Throwable?>()
        val fakePrev = Thread.UncaughtExceptionHandler { thread, throwable ->
            prevCalls.incrementAndGet()
            prevThread.set(thread)
            prevThrowable.set(throwable)
        }

        // 1. Background thread crash: logged + sync flushed + absorbed
        CrashGuard.installForTest(previousHandlerOverride = fakePrev) { false }
        val bgThread = Thread({
            throw IllegalStateException("bg uncaught crash PIN: 123456")
        }, "bg-crash-thread")
        bgThread.start()
        bgThread.join(5000)

        assertEquals(0, prevCalls.get())
        assertEquals(1L, CrashGuard.getCrashCountForTest())
        val bgCrashes = BridgeLogStore.getEntries(Level.CRASH)
        assertEquals(1, bgCrashes.size)
        assertEquals("bg-crash-thread", bgCrashes[0].threadName)
        assertFalse(bgCrashes[0].message.contains("123456"))
        assertTrue(bgCrashes[0].message.contains("[REDACTED_CODE]"))
        val diskText = BridgeLogStore.getLogFiles().joinToString("\n") { it.readText() }
        assertTrue(diskText.contains("[CRASH] [bg-crash-thread] CrashGuard"))

        // 2. Simulated main thread crash: logged + sync flushed + delegated once
        val mainRef = AtomicReference<Thread?>()
        val reentrantPrev = Thread.UncaughtExceptionHandler { thread, throwable ->
            prevCalls.incrementAndGet()
            prevThread.set(thread)
            prevThrowable.set(throwable)
            // Simulate reentrant invocation on the active handler on the same thread; must not infinite-loop
            Thread.getDefaultUncaughtExceptionHandler()?.uncaughtException(thread, throwable)
        }
        CrashGuard.installForTest(
            previousHandlerOverride = reentrantPrev,
            isMainThread = { thread -> thread === mainRef.get() },
        )
        val activeMainHandler = Thread.getDefaultUncaughtExceptionHandler()
        val simulatedMain = Thread({
            throw RuntimeException("main uncaught fatal")
        }, "simulated-main")
        mainRef.set(simulatedMain)
        simulatedMain.start()
        simulatedMain.join(5000)

        assertEquals(1, prevCalls.get())
        assertSame(simulatedMain, prevThread.get())
        assertEquals("main uncaught fatal", prevThrowable.get()?.message)
        val mainCrashes = BridgeLogStore.getEntries(Level.CRASH)
        assertEquals(2, mainCrashes.size)
        assertEquals("simulated-main", mainCrashes[1].threadName)
        assertNotNull(activeMainHandler)
    }

    @Test
    fun redactSecretsHandlesJsonQuotedSecretsAndArmoredShortTailTruncatedPems() {
        val jsonPayload = """{"private_key": "MIIEvQIBADANBgkqhkiG9w0BAQEFA", "code": "123 456"}"""
        val redactedJson = BridgeLogStore.redactSecrets(jsonPayload)
        assertEquals(
            """{"private_key": "[REDACTED_PRIVATE_KEY]", "code": "[REDACTED_CODE]"}""",
            redactedJson,
        )
        assertEquals(redactedJson, BridgeLogStore.redactSecrets(redactedJson))

        assertEquals(
            "'pkcs8': '[REDACTED_PRIVATE_KEY]', 'pairing_code': '[REDACTED_CODE]'",
            BridgeLogStore.redactSecrets("'pkcs8': 'ABCDEFGH1234567890', 'pairing_code': '654321'"),
        )
        assertEquals(
            """{"pin": "[REDACTED_CODE]", "pairing_code": "[REDACTED_CODE]"}""",
            BridgeLogStore.redactSecrets("""{"pin": "048-291", "pairing_code": "654321"}"""),
        )

        val armoredTruncatedPem = "-----BEGIN RSA PRIVATE KEY-----\n" +
            "Proc-Type: 4,ENCRYPTED\n" +
            "DEK-Info: AES-128-CBC,AABBCCDD\n\n" +
            "MIIEowIBAAKCAQEA1234567890abcdef"
        assertEquals("[REDACTED_PRIVATE_KEY]", BridgeLogStore.redactSecrets(armoredTruncatedPem))

        val shortTailPemWithNextLine = "-----BEGIN EC PRIVATE KEY-----\n" +
            "MIIBaQIBADAQBgkqhkiG9w0BAQEFA\n" +
            "AA==\n" +
            "next"
        assertEquals("[REDACTED_PRIVATE_KEY]\nnext", BridgeLogStore.redactSecrets(shortTailPemWithNextLine))

        val shortTailZgPem = "-----BEGIN PRIVATE KEY-----\n" +
            "MIIEvQIBADANBgkqhkiG9w0BAQEFA\n" +
            "Zg=="
        assertEquals("[REDACTED_PRIVATE_KEY]", BridgeLogStore.redactSecrets(shortTailZgPem))

        val armoredShortTailPem = "-----BEGIN RSA PRIVATE KEY-----\r\n" +
            "Proc-Type: 4,ENCRYPTED\r\n" +
            "DEK-Info: AES-128-CBC,11223344\r\n\r\n" +
            "MIIEowIBAAKCAQEA1234567890abcdef\r\n" +
            "Zg==\r\n" +
            "after-pem"
        assertEquals("[REDACTED_PRIVATE_KEY]\r\nafter-pem", BridgeLogStore.redactSecrets(armoredShortTailPem))

        val preservedBoundaryInputs = listOf(
            """{"code": "123-456-7890"}""",
            "code: 123-456-7890",
            """{"code": "1234567890"}""",
            "2026-12-06T22:30:00.123Z",
            "127.0.0.1:5555",
            "port=5555, tlsPort=37123",
            "5551234567",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "550e8400-e29b-41d4-a716-446655440000",
        )
        preservedBoundaryInputs.forEach { safe ->
            assertEquals("Should preserve boundary for: $safe", safe, BridgeLogStore.redactSecrets(safe))
        }
    }

    @Test
    fun hostileThrowableStillRecordsAndFlushesCrashAndErrorEntries() {
        class HostileThrowable : Throwable() {
            override val message: String?
                get() = throw IllegalStateException("evil getMessage boom")

            override fun printStackTrace(s: PrintWriter) {
                throw RuntimeException("evil printStackTrace(PrintWriter) boom")
            }

            override fun printStackTrace(s: PrintStream) {
                throw RuntimeException("evil printStackTrace(PrintStream) boom")
            }
        }

        // 1. Direct BridgeLogStore.crash and BridgeLogStore.e
        BridgeLogStore.crash("HostileTag", "hostile-thread", HostileThrowable())
        BridgeLogStore.e("HostileErrTag", "direct error with hostile throwable", HostileThrowable())

        val entriesAfterDirect = BridgeLogStore.getEntries()
        assertEquals(2, entriesAfterDirect.size)
        assertEquals(Level.CRASH, entriesAfterDirect[0].level)
        assertEquals("hostile-thread", entriesAfterDirect[0].threadName)
        assertTrue(entriesAfterDirect[0].message.contains("HostileThrowable"))
        assertTrue(entriesAfterDirect[0].message.contains("<message unavailable:"))
        assertTrue(entriesAfterDirect[0].stackTrace!!.contains("<stackTrace unavailable:"))

        assertEquals(Level.ERROR, entriesAfterDirect[1].level)
        assertEquals("direct error with hostile throwable", entriesAfterDirect[1].message)
        assertTrue(entriesAfterDirect[1].stackTrace!!.contains("<stackTrace unavailable:"))

        // 2. CrashGuard.runGuarded (both overloads)
        val fallback = CrashGuard.runGuarded("HostileGuard", "computeAction", fallback = "SAFE") {
            throw HostileThrowable()
        }
        assertEquals("SAFE", fallback)
        CrashGuard.runGuarded("HostileGuard", "unitAction") {
            throw HostileThrowable()
        }
        val guardErrors = BridgeLogStore.getEntries(Level.ERROR).filter { it.tag == "HostileGuard" }
        assertEquals(2, guardErrors.size)
        assertTrue(guardErrors[0].message.contains("computeAction"))
        assertTrue(guardErrors[0].message.contains("<message unavailable:"))
        assertTrue(guardErrors[0].stackTrace!!.contains("<stackTrace unavailable:"))
        assertTrue(guardErrors[1].message.contains("unitAction"))

        // 3. CrashGuard.wrapExecutor (execute & submit)
        val guardedExec = CrashGuard.wrapExecutor("HostileExec", Executors.newSingleThreadExecutor())
        try {
            val done = CountDownLatch(1)
            guardedExec.execute { throw HostileThrowable() }
            guardedExec.execute { done.countDown() }
            assertTrue(done.await(5, TimeUnit.SECONDS))

            val future = guardedExec.submit(Callable<String> { throw HostileThrowable() })
            try {
                future.get(5, TimeUnit.SECONDS)
                fail("Expected future.get to throw")
            } catch (ex: ExecutionException) {
                assertTrue(ex.cause is HostileThrowable)
            } catch (ex: IllegalStateException) {
                // JDK ExecutionException(cause) calls cause.toString() -> getMessage()
                assertEquals("evil getMessage boom", ex.message)
            }
            val execErrors = BridgeLogStore.getEntries(Level.ERROR).filter { it.tag == "HostileExec" }
            assertEquals(2, execErrors.size)
            assertTrue(execErrors.all { it.stackTrace!!.contains("<stackTrace unavailable:") })
        } finally {
            guardedExec.shutdownNow()
        }

        // 4. CrashGuard UncaughtExceptionHandler on background thread
        CrashGuard.installForTest(previousHandlerOverride = null) { false }
        val bgThread = Thread({ throw HostileThrowable() }, "hostile-bg-thread")
        bgThread.start()
        bgThread.join(5000)

        assertEquals(1L, CrashGuard.getCrashCountForTest())
        val crashEntries = BridgeLogStore.getEntries(Level.CRASH)
        assertEquals(2, crashEntries.size)
        assertEquals("hostile-bg-thread", crashEntries[1].threadName)
        assertTrue(crashEntries[1].message.contains("<message unavailable:"))
        assertTrue(crashEntries[1].stackTrace!!.contains("<stackTrace unavailable:"))

        val diskText = BridgeLogStore.getLogFiles().joinToString("\n") { it.readText() }
        val currentThread = Thread.currentThread().name
        assertTrue(diskText.contains("[CRASH] [hostile-thread] HostileTag:"))
        assertTrue(diskText.contains("[CRASH] [hostile-bg-thread] CrashGuard:"))
        assertTrue(diskText.contains("[ERROR] [$currentThread] HostileErrTag: direct error with hostile throwable"))
        assertTrue(diskText.contains("HostileGuard: Guarded failure in computeAction"))
        assertTrue(diskText.contains("HostileExec: Uncaught exception in executor task"))
    }
}
