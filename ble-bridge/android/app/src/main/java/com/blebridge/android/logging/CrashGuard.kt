package com.blebridge.android.logging

import android.app.Application
import android.os.Looper
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object CrashGuard {

    private const val TAG = "CrashGuard"

    private val installed = AtomicBoolean(false)
    private val crashCount = AtomicLong(0L)
    private val handlingException = ThreadLocal.withInitial { false }

    @Volatile
    private var previousHandler: Thread.UncaughtExceptionHandler? = null

    @Volatile
    private var activeHandler: Thread.UncaughtExceptionHandler? = null

    @Volatile
    private var mainThreadPredicate: (Thread) -> Boolean = { false }

    fun install(application: Application) {
        try {
            BridgeLogStore.init(application)
        } catch (_: Throwable) {
        }
        val mainThread = try {
            Looper.getMainLooper()?.thread
        } catch (_: Throwable) {
            null
        } ?: Thread.currentThread()

        installInternal(
            prevHandler = Thread.getDefaultUncaughtExceptionHandler(),
            isMainThread = { thread -> thread === mainThread },
        )
    }

    internal fun installForTest(
        isMainThread: (Thread) -> Boolean = { false },
    ) {
        uninstallForTest()
        installInternal(
            prevHandler = Thread.getDefaultUncaughtExceptionHandler(),
            isMainThread = isMainThread,
        )
    }

    internal fun installForTest(
        previousHandlerOverride: Thread.UncaughtExceptionHandler?,
        isMainThread: (Thread) -> Boolean = { false },
    ) {
        uninstallForTest()
        installInternal(
            prevHandler = previousHandlerOverride,
            isMainThread = isMainThread,
        )
    }

    internal fun uninstallForTest() {
        val prev = previousHandler
        val current = Thread.getDefaultUncaughtExceptionHandler()
        if (installed.compareAndSet(true, false) && current === activeHandler) {
            Thread.setDefaultUncaughtExceptionHandler(prev)
        }
        previousHandler = null
        activeHandler = null
        mainThreadPredicate = { false }
        crashCount.set(0L)
    }

    internal fun getCrashCountForTest(): Long = crashCount.get()

    private fun installInternal(
        prevHandler: Thread.UncaughtExceptionHandler?,
        isMainThread: (Thread) -> Boolean,
    ) {
        if (!installed.compareAndSet(false, true)) {
            return
        }
        previousHandler = if (prevHandler === activeHandler) null else prevHandler
        mainThreadPredicate = isMainThread

        val handler = Thread.UncaughtExceptionHandler { thread, throwable ->
            handleUncaughtException(thread, throwable)
        }
        activeHandler = handler
        Thread.setDefaultUncaughtExceptionHandler(handler)
        try {
            BridgeLogStore.i(
                TAG,
                "CrashGuard installed (previous=${previousHandler?.javaClass?.name ?: "none"})",
            )
        } catch (_: Throwable) {
        }
    }

    private fun handleUncaughtException(thread: Thread, throwable: Throwable) {
        if (handlingException.get() == true) {
            return
        }
        handlingException.set(true)
        try {
            crashCount.incrementAndGet()
            try {
                BridgeLogStore.crash(TAG, thread.name, throwable)
            } catch (_: Throwable) {
            }

            val isMain = try {
                mainThreadPredicate(thread)
            } catch (_: Throwable) {
                false
            }

            if (isMain) {
                val prev = previousHandler
                if (prev != null && prev !== activeHandler) {
                    prev.uncaughtException(thread, throwable)
                }
            }
        } finally {
            handlingException.set(false)
        }
    }

    @PublishedApi
    internal fun recordGuardedFailure(tag: String, actionName: String, throwable: Throwable) {
        try {
            val detail = BridgeLogStore.safeThrowableMessage(throwable, preferSimpleName = true)
            BridgeLogStore.e(tag, "Guarded failure in $actionName: $detail", throwable)
        } catch (_: Throwable) {
        }
    }

    inline fun <T> runGuarded(
        tag: String,
        actionName: String,
        fallback: T,
        block: () -> T,
    ): T {
        return try {
            block()
        } catch (t: Throwable) {
            recordGuardedFailure(tag, actionName, t)
            fallback
        }
    }

    inline fun runGuarded(
        tag: String,
        actionName: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (t: Throwable) {
            recordGuardedFailure(tag, actionName, t)
        }
    }

    fun wrapExecutor(tag: String, delegate: ExecutorService): ExecutorService {
        if (delegate is GuardedExecutorService) {
            return delegate
        }
        return GuardedExecutorService(tag, delegate)
    }

    private class GuardedExecutorService(
        private val tag: String,
        private val delegate: ExecutorService,
    ) : ExecutorService {

        override fun execute(command: Runnable) {
            try {
                delegate.execute(wrapExecuteRunnable(command))
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor task rejected (shutdown=${delegate.isShutdown})", rejected)
            } catch (t: Throwable) {
                safeError("Executor execute failed", t)
            }
        }

        override fun <T> submit(task: Callable<T>): Future<T> {
            return try {
                delegate.submit(wrapCallable(task))
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor submit rejected (shutdown=${delegate.isShutdown})", rejected)
                rejectedFuture(rejected)
            } catch (t: Throwable) {
                safeError("Executor submit failed", t)
                rejectedFuture(t)
            }
        }

        override fun <T> submit(task: Runnable, result: T): Future<T> {
            return try {
                delegate.submit(wrapSubmitRunnable(task), result)
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor submit rejected (shutdown=${delegate.isShutdown})", rejected)
                rejectedFuture(rejected)
            } catch (t: Throwable) {
                safeError("Executor submit failed", t)
                rejectedFuture(t)
            }
        }

        override fun submit(task: Runnable): Future<*> {
            return try {
                delegate.submit(wrapSubmitRunnable(task))
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor submit rejected (shutdown=${delegate.isShutdown})", rejected)
                rejectedFuture<Any?>(rejected)
            } catch (t: Throwable) {
                safeError("Executor submit failed", t)
                rejectedFuture<Any?>(t)
            }
        }

        override fun <T> invokeAll(tasks: Collection<Callable<T>>): List<Future<T>> {
            return try {
                delegate.invokeAll(tasks.map { wrapCallable(it) })
            } catch (ie: InterruptedException) {
                throw ie
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor invokeAll rejected (shutdown=${delegate.isShutdown})", rejected)
                tasks.map { rejectedFuture(rejected) }
            } catch (t: Throwable) {
                safeError("Executor invokeAll failed", t)
                tasks.map { rejectedFuture(t) }
            }
        }

        override fun <T> invokeAll(
            tasks: Collection<Callable<T>>,
            timeout: Long,
            unit: TimeUnit,
        ): List<Future<T>> {
            return try {
                delegate.invokeAll(tasks.map { wrapCallable(it) }, timeout, unit)
            } catch (ie: InterruptedException) {
                throw ie
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor invokeAll rejected (shutdown=${delegate.isShutdown})", rejected)
                tasks.map { rejectedFuture(rejected) }
            } catch (t: Throwable) {
                safeError("Executor invokeAll failed", t)
                tasks.map { rejectedFuture(t) }
            }
        }

        override fun <T> invokeAny(tasks: Collection<Callable<T>>): T {
            return try {
                delegate.invokeAny(tasks.map { wrapCallable(it) })
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor invokeAny rejected (shutdown=${delegate.isShutdown})", rejected)
                throw ExecutionException("Executor invokeAny rejected", rejected)
            }
        }

        override fun <T> invokeAny(
            tasks: Collection<Callable<T>>,
            timeout: Long,
            unit: TimeUnit,
        ): T {
            return try {
                delegate.invokeAny(tasks.map { wrapCallable(it) }, timeout, unit)
            } catch (rejected: RejectedExecutionException) {
                safeWarn("Executor invokeAny rejected (shutdown=${delegate.isShutdown})", rejected)
                throw ExecutionException("Executor invokeAny rejected", rejected)
            }
        }

        private fun <T> rejectedFuture(t: Throwable): Future<T> =
            CompletableFuture<T>().apply { completeExceptionally(t) }

        override fun shutdown() = delegate.shutdown()

        override fun shutdownNow(): MutableList<Runnable> = delegate.shutdownNow()

        override fun isShutdown(): Boolean = delegate.isShutdown

        override fun isTerminated(): Boolean = delegate.isTerminated

        override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean =
            delegate.awaitTermination(timeout, unit)

        private fun wrapExecuteRunnable(task: Runnable): Runnable = Runnable {
            try {
                task.run()
            } catch (t: Throwable) {
                safeError("Uncaught exception in executor task on ${Thread.currentThread().name}", t)
            }
        }

        private fun wrapSubmitRunnable(task: Runnable): Runnable = Runnable {
            try {
                task.run()
            } catch (t: Throwable) {
                safeError("Exception in submitted task on ${Thread.currentThread().name}", t)
                throw t
            }
        }

        private fun <T> wrapCallable(task: Callable<T>): Callable<T> = Callable {
            try {
                task.call()
            } catch (t: Throwable) {
                safeError("Exception in callable task on ${Thread.currentThread().name}", t)
                throw t
            }
        }

        private fun safeError(prefix: String, t: Throwable) {
            try {
                val detail = BridgeLogStore.safeThrowableMessage(t, preferSimpleName = true)
                BridgeLogStore.log(
                    level = BridgeLogStore.Level.ERROR,
                    tag = tag,
                    message = "$prefix: $detail",
                    throwable = t,
                    syncFlush = true,
                )
            } catch (_: Throwable) {
            }
        }

        private fun safeWarn(message: String, t: Throwable) {
            try {
                BridgeLogStore.w(tag, message, t)
            } catch (_: Throwable) {
            }
        }
    }
}
