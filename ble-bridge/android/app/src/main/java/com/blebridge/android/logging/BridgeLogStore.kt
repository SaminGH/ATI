package com.blebridge.android.logging

import android.content.Context
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

object BridgeLogStore {

    enum class Level {
        DEBUG,
        INFO,
        WARN,
        ERROR,
        CRASH,
    }

    data class LogEntry(
        val id: Long,
        val timestampUtc: String,
        val level: Level,
        val tag: String,
        val threadName: String,
        val message: String,
        val stackTrace: String? = null,
    )

    private class ListenerRegistration(val callback: () -> Unit)

    private const val MAX_MEMORY_ENTRIES = 1000
    private const val DEFAULT_MAX_FILE_BYTES = 256L * 1024L
    private const val DEFAULT_MAX_FILES = 5
    private const val ACTIVE_FILE_NAME = "blebridge.log"
    private const val LOGS_DIR_NAME = "logs"

    private val timestampFormatter: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
            .withZone(ZoneOffset.UTC)

    private val pemBlockRegex = Regex(
        "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    )
    private val pemTruncatedRegex = Regex(
        "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\\r\\n]*" +
            "(?:[\\r\\n]+(?i:Proc-Type|DEK-Info|Key-Info|MIC-Info|Originator-[A-Za-z-]+|Recipient-[A-Za-z-]+):[^\\r\\n]*)*" +
            "(?:[\\r\\n]+[ \\t]*(?=[\\r\\n]+(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/]{2,}={1,2}|(?=[A-Za-z0-9+/]*(?:[0-9+/]|[A-Z].*[A-Z]))[A-Za-z0-9+/=]{4,15})(?=$|[\\r\\n])))?" +
            "(?:[\\r\\n]+[A-Za-z0-9+/=]{16,})*" +
            "(?:[\\r\\n]+(?:[A-Za-z0-9+/]{2,}={1,2}|(?=[A-Za-z0-9+/]*(?:[0-9+/]|[A-Z].*[A-Z]))[A-Za-z0-9+/=]{4,15})(?=$|[\\r\\n]))?",
    )
    private val keyValueSecretRegex = Regex(
        "(?i)([\"']?\\b(?:private[\\s_-]?key|pkcs8)\\b[\"']?)(\\s*[:=]\\s*)(?:([\"'])([A-Za-z0-9+/=_-]{16,})(\\3?)|([A-Za-z0-9+/=_-]{16,}))",
    )
    private val contextualPinRegex = Regex(
        "(?i)([\"']?\\b(?:pairing[\\s_-]*(?:code|pin)|pair[\\s_-]*(?:code|pin)|code|pin)\\b[\"']?)(\\s*[:=]\\s*|\\s+)(?:([\"'])(\\d{3}[\\s-]?\\d{3})(?![\\d-])(\\3?)|(\\d{3}[\\s-]?\\d{3})(?![\\d-]))",
    )
    private val hyphenatedPinRegex = Regex("(?<![\\d-])\\d{3}-\\d{3}(?![\\d-])")
    private val spacedPinRegex = Regex(
        "(?<![\\dA-Fa-fxX-]|\\d\\.|\\d{3} )\\d{3} \\d{3}(?![\\dA-Fa-f-]|\\.\\d| \\d{4}(?!\\d))",
    )
    private val standalonePinRegex = Regex("(?<![\\dA-Fa-fxX-]|\\d\\.)\\d{6}(?![\\dA-Fa-f-]|\\.\\d)")
    private val persistedHeaderRegex = Regex(
        "^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?Z) \\[(DEBUG|INFO|WARN|ERROR|CRASH)\\] \\[([^\\]]+)\\] (.+?)(?:: (.*)|:$)$",
    )

    private val lock = Any()
    private val entries = ArrayDeque<LogEntry>(MAX_MEMORY_ENTRIES)
    private val nextId = AtomicLong(0L)
    private val listeners = CopyOnWriteArrayList<ListenerRegistration>()

    private var logDir: File? = null
    private var maxFileBytes: Long = DEFAULT_MAX_FILE_BYTES
    private var maxFiles: Int = DEFAULT_MAX_FILES
    private var initialized: Boolean = false

    fun init(context: Context) {
        val appCtx = context.applicationContext ?: context
        val targetDir = File(appCtx.filesDir, LOGS_DIR_NAME)
        synchronized(lock) {
            if (initialized && isSameDirectory(logDir, targetDir)) {
                ensureDirectoryLocked(targetDir)
                return
            }
            val preInitEntries = if (entries.isNotEmpty()) entries.toList() else emptyList()
            entries.clear()
            nextId.set(0L)
            logDir = targetDir
            maxFileBytes = DEFAULT_MAX_FILE_BYTES
            maxFiles = DEFAULT_MAX_FILES
            initialized = true
            ensureDirectoryLocked(targetDir)
            hydrateFromDiskLocked(targetDir)
            for (pre in preInitEntries) {
                appendMemoryEntryLocked(pre.copy(id = nextId.incrementAndGet()))
            }
        }
    }

    fun initForTest(logDir: File) {
        initForTest(logDir, DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_FILES)
    }

    internal fun initForTest(logDir: File, maxFileBytes: Long, maxFiles: Int) {
        synchronized(lock) {
            entries.clear()
            nextId.set(0L)
            listeners.clear()
            this.logDir = logDir
            this.maxFileBytes = maxFileBytes.coerceAtLeast(1L)
            this.maxFiles = maxFiles.coerceAtLeast(1)
            this.initialized = true
            ensureDirectoryLocked(logDir)
            hydrateFromDiskLocked(logDir)
        }
    }

    fun log(
        level: Level,
        tag: String,
        message: String,
        throwable: Throwable? = null,
        syncFlush: Boolean = false,
    ) {
        logInternal(
            level = level,
            tag = tag,
            message = message,
            throwable = throwable,
            syncFlush = syncFlush,
            threadNameOverride = null,
        )
    }

    fun d(tag: String, message: String) {
        log(Level.DEBUG, tag, message)
    }

    fun i(tag: String, message: String) {
        log(Level.INFO, tag, message)
    }

    fun w(tag: String, message: String, t: Throwable? = null) {
        log(Level.WARN, tag, message, t)
    }

    fun e(tag: String, message: String, t: Throwable? = null) {
        log(Level.ERROR, tag, message, t)
    }

    fun crash(tag: String, threadName: String, t: Throwable) {
        val crashMessage = safeThrowableMessage(t)
        logInternal(
            level = Level.CRASH,
            tag = tag,
            message = crashMessage,
            throwable = t,
            syncFlush = true,
            threadNameOverride = threadName,
        )
    }

    internal fun safeThrowableMessage(throwable: Throwable, preferSimpleName: Boolean = false): String {
        val fallbackName = try {
            if (preferSimpleName) {
                throwable.javaClass.simpleName.ifBlank { throwable.javaClass.name }
            } else {
                throwable.javaClass.name
            }
        } catch (_: Throwable) {
            "Throwable"
        }
        return try {
            throwable.message?.takeIf { it.isNotBlank() } ?: fallbackName
        } catch (err: Throwable) {
            val errName = try {
                err.javaClass.name
            } catch (_: Throwable) {
                "Throwable"
            }
            "$fallbackName (<message unavailable: $errName>)"
        }
    }

    fun redactSecrets(input: String): String {
        if (input.isEmpty()) {
            return input
        }
        var result = pemBlockRegex.replace(input, "[REDACTED_PRIVATE_KEY]")
        result = pemTruncatedRegex.replace(result, "[REDACTED_PRIVATE_KEY]")
        result = keyValueSecretRegex.replace(result) { match ->
            val openQuote = match.groupValues[3]
            val closeQuote = match.groupValues[5]
            "${match.groupValues[1]}${match.groupValues[2]}$openQuote[REDACTED_PRIVATE_KEY]$closeQuote"
        }
        result = contextualPinRegex.replace(result) { match ->
            val openQuote = match.groupValues[3]
            val closeQuote = match.groupValues[5]
            "${match.groupValues[1]}${match.groupValues[2]}$openQuote[REDACTED_CODE]$closeQuote"
        }
        result = hyphenatedPinRegex.replace(result, "[REDACTED_CODE]")
        result = spacedPinRegex.replace(result, "[REDACTED_CODE]")
        result = standalonePinRegex.replace(result, "[REDACTED_CODE]")
        return result
    }

    fun getEntries(minLevel: Level? = null): List<LogEntry> {
        synchronized(lock) {
            if (minLevel == null) {
                return entries.toList()
            }
            return entries.filter { it.level.ordinal >= minLevel.ordinal }
        }
    }

    fun exportAsText(minLevel: Level? = null): String {
        val snapshot = getEntries(minLevel)
        if (snapshot.isEmpty()) {
            return ""
        }
        return snapshot.joinToString(separator = "\n") { formatEntry(it) }
    }

    fun clear() {
        synchronized(lock) {
            entries.clear()
            logDir?.let { deleteLogFilesLocked(it) }
        }
        notifyListeners()
    }

    fun getLogFiles(): List<File> {
        synchronized(lock) {
            val dir = logDir ?: return emptyList()
            val candidates = ArrayList<File>(maxFiles)
            candidates.add(File(dir, ACTIVE_FILE_NAME))
            for (idx in 1 until maxFiles) {
                candidates.add(File(dir, "$ACTIVE_FILE_NAME.$idx"))
            }
            return candidates.filter { it.isFile }
        }
    }

    fun addListener(listener: () -> Unit): AutoCloseable {
        val registration = ListenerRegistration(listener)
        listeners.add(registration)
        return AutoCloseable { listeners.remove(registration) }
    }

    private fun logInternal(
        level: Level,
        tag: String,
        message: String,
        throwable: Throwable?,
        syncFlush: Boolean,
        threadNameOverride: String?,
    ) {
        val safeTag = tag.ifBlank { "BleBridge" }
        val resolvedThreadName = try {
            (threadNameOverride ?: Thread.currentThread().name).ifBlank { "unknown" }
        } catch (_: Throwable) {
            "unknown"
        }
        val redactedMessage = try {
            redactSecrets(message)
        } catch (err: Throwable) {
            "<message redaction failed: ${err.javaClass.name}>"
        }
        val redactedStack = throwable?.let {
            try {
                redactSecrets(formatStackTrace(it))
            } catch (err: Throwable) {
                "<stackTrace unavailable: ${err.javaClass.name}>"
            }
        }

        val entry: LogEntry
        synchronized(lock) {
            entry = LogEntry(
                id = nextId.incrementAndGet(),
                timestampUtc = timestampFormatter.format(Instant.now()),
                level = level,
                tag = safeTag,
                threadName = resolvedThreadName,
                message = redactedMessage,
                stackTrace = redactedStack,
            )
            appendMemoryEntryLocked(entry)
            appendToDiskLocked(entry, forceSync = syncFlush || level == Level.CRASH)
        }

        forwardToLogcat(entry)
        notifyListeners()
    }

    private fun appendMemoryEntryLocked(entry: LogEntry) {
        while (entries.size >= MAX_MEMORY_ENTRIES) {
            entries.removeFirst()
        }
        entries.addLast(entry)
    }

    private fun hydrateFromDiskLocked(dir: File) {
        try {
            val filesToRead = ArrayList<File>(maxFiles)
            for (idx in (maxFiles - 1) downTo 1) {
                val rotated = File(dir, "$ACTIVE_FILE_NAME.$idx")
                if (rotated.isFile) {
                    filesToRead.add(rotated)
                }
            }
            val active = File(dir, ACTIVE_FILE_NAME)
            if (active.isFile) {
                filesToRead.add(active)
            }
            for (file in filesToRead) {
                hydrateSingleFileLocked(file)
            }
        } catch (_: Throwable) {
        }
    }

    private fun hydrateSingleFileLocked(file: File) {
        try {
            var currentTimestamp: String? = null
            var currentLevel: Level? = null
            var currentThread: String? = null
            var currentTag: String? = null
            var currentMessage: String? = null
            val stackLines = ArrayList<String>()

            fun flushCurrent() {
                val ts = currentTimestamp ?: return
                val lvl = currentLevel ?: return
                val thread = currentThread ?: return
                val tag = currentTag ?: return
                val msg = currentMessage ?: return
                val trace = if (stackLines.isEmpty()) {
                    null
                } else {
                    stackLines.joinToString(separator = "\n").trimEnd().ifEmpty { null }
                }
                appendMemoryEntryLocked(
                    LogEntry(
                        id = nextId.incrementAndGet(),
                        timestampUtc = ts,
                        level = lvl,
                        tag = tag,
                        threadName = thread,
                        message = msg,
                        stackTrace = trace,
                    ),
                )
                currentTimestamp = null
                currentLevel = null
                currentThread = null
                currentTag = null
                currentMessage = null
                stackLines.clear()
            }

            file.bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (line in lines) {
                    val match = persistedHeaderRegex.matchEntire(line)
                    if (match != null) {
                        flushCurrent()
                        currentTimestamp = match.groupValues[1]
                        currentLevel = runCatching { Level.valueOf(match.groupValues[2]) }.getOrNull()
                        currentThread = match.groupValues[3]
                        currentTag = match.groupValues[4]
                        currentMessage = match.groupValues[5]
                    } else if (currentTimestamp != null) {
                        stackLines.add(line)
                    }
                }
            }
            flushCurrent()
        } catch (_: Throwable) {
        }
    }

    private fun appendToDiskLocked(entry: LogEntry, forceSync: Boolean) {
        val dir = logDir ?: return
        try {
            ensureDirectoryLocked(dir)
            val lineBytes = (formatEntry(entry) + "\n").toByteArray(Charsets.UTF_8)
            val activeFile = File(dir, ACTIVE_FILE_NAME)
            if (activeFile.exists() &&
                activeFile.length() > 0L &&
                activeFile.length() + lineBytes.size > maxFileBytes
            ) {
                rotateFilesLocked(dir, activeFile)
            }
            FileOutputStream(activeFile, true).use { fos ->
                fos.write(lineBytes)
                fos.flush()
                if (forceSync) {
                    fos.fd.sync()
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun rotateFilesLocked(dir: File, activeFile: File) {
        if (maxFiles <= 1) {
            if (activeFile.exists()) {
                activeFile.delete()
            }
            return
        }
        val oldest = File(dir, "$ACTIVE_FILE_NAME.${maxFiles - 1}")
        if (oldest.exists()) {
            oldest.delete()
        }
        for (idx in (maxFiles - 2) downTo 1) {
            val src = File(dir, "$ACTIVE_FILE_NAME.$idx")
            if (src.exists()) {
                val dst = File(dir, "$ACTIVE_FILE_NAME.${idx + 1}")
                if (dst.exists()) {
                    dst.delete()
                }
                src.renameTo(dst)
            }
        }
        if (activeFile.exists()) {
            val firstBackup = File(dir, "$ACTIVE_FILE_NAME.1")
            if (firstBackup.exists()) {
                firstBackup.delete()
            }
            activeFile.renameTo(firstBackup)
        }
    }

    private fun deleteLogFilesLocked(dir: File) {
        try {
            val files = dir.listFiles { file ->
                file.name == ACTIVE_FILE_NAME || file.name.startsWith("$ACTIVE_FILE_NAME.")
            } ?: return
            for (file in files) {
                try {
                    file.delete()
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun ensureDirectoryLocked(dir: File) {
        try {
            if (!dir.exists()) {
                dir.mkdirs()
            }
        } catch (_: Throwable) {
        }
    }

    private fun isSameDirectory(first: File?, second: File): Boolean {
        if (first == null) {
            return false
        }
        return try {
            first.canonicalPath == second.canonicalPath
        } catch (_: Throwable) {
            first.absolutePath == second.absolutePath
        }
    }

    private fun formatEntry(entry: LogEntry): String {
        val header = String.format(
            Locale.US,
            "%s [%s] [%s] %s: %s",
            entry.timestampUtc,
            entry.level.name,
            entry.threadName,
            entry.tag,
            entry.message,
        )
        val trace = entry.stackTrace?.trimEnd()
        return if (trace.isNullOrEmpty()) header else "$header\n$trace"
    }

    private fun formatStackTrace(throwable: Throwable): String {
        val writer = StringWriter()
        return try {
            PrintWriter(writer).use { printWriter ->
                throwable.printStackTrace(printWriter)
            }
            writer.toString().replace("\r\n", "\n").trimEnd()
        } catch (err: Throwable) {
            val partial = try {
                writer.toString().replace("\r\n", "\n").trimEnd()
            } catch (_: Throwable) {
                ""
            }
            val errName = try {
                err.javaClass.name
            } catch (_: Throwable) {
                "Throwable"
            }
            val fallbackLine = "<stackTrace unavailable: $errName>"
            if (partial.isBlank()) fallbackLine else "$partial\n$fallbackLine"
        }
    }

    private fun forwardToLogcat(entry: LogEntry) {
        val text = if (entry.stackTrace.isNullOrEmpty()) {
            entry.message
        } else {
            "${entry.message}\n${entry.stackTrace}"
        }
        try {
            when (entry.level) {
                Level.DEBUG -> Log.d(entry.tag, text)
                Level.INFO -> Log.i(entry.tag, text)
                Level.WARN -> Log.w(entry.tag, text)
                Level.ERROR, Level.CRASH -> Log.e(entry.tag, text)
            }
        } catch (_: Throwable) {
        }
    }

    private fun notifyListeners() {
        for (registration in listeners) {
            try {
                registration.callback()
            } catch (_: Throwable) {
            }
        }
    }
}
