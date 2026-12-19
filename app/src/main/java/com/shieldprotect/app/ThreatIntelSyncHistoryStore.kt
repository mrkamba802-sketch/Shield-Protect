package com.shieldprotect.app

import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption

internal enum class ThreatIntelSyncStatus {
    SUCCESS,
    FAILED,
    CANCELLED
}

internal data class ThreatIntelSyncHistoryEntry(
    val timestamp: Long,
    val status: ThreatIntelSyncStatus,
    val received: Int = 0,
    val added: Int = 0,
    val totalStored: Int = 0
) {
    init {
        require(timestamp > 0L) { "Время записи должно быть положительным." }
        require(received >= 0 && added >= 0 && totalStored >= 0) {
            "Счётчики журнала не могут быть отрицательными."
        }
        require(added <= received) { "Число новых индикаторов не может превышать число полученных." }
    }
}

/**
 * Privacy-minimal local log. The format has no free-form text fields:
 * timestamp, fixed enum status, and numeric counters only.
 */
internal class ThreatIntelSyncHistoryStore(
    private val directory: File
) {
    private val historyFile = File(directory, FILE_NAME)

    @Synchronized
    fun entries(): List<ThreatIntelSyncHistoryEntry> {
        if (!historyFile.isFile) return emptyList()
        require(historyFile.length() <= MAX_FILE_BYTES) {
            "Локальный журнал синхронизаций повреждён или слишком велик."
        }
        return historyFile.readLines(StandardCharsets.UTF_8)
            .mapNotNull(::parseLine)
            .takeLast(MAX_ENTRIES)
            .asReversed()
    }

    @Synchronized
    fun record(entry: ThreatIntelSyncHistoryEntry) {
        val retained = (entries().asReversed() + entry).takeLast(MAX_ENTRIES)
        writeEntries(retained)
    }

    @Synchronized
    fun clear() {
        if (historyFile.exists() && !historyFile.delete()) {
            throw IllegalStateException("Не удалось очистить журнал синхронизаций.")
        }
    }

    private fun parseLine(line: String): ThreatIntelSyncHistoryEntry? {
        val parts = line.split('\t')
        if (parts.size != 5) return null
        val timestamp = parts[0].toLongOrNull()?.takeIf { it > 0L } ?: return null
        val status = runCatching { ThreatIntelSyncStatus.valueOf(parts[1]) }.getOrNull() ?: return null
        val received = parts[2].toIntOrNull()?.takeIf { it >= 0 } ?: return null
        val added = parts[3].toIntOrNull()?.takeIf { it >= 0 && it <= received } ?: return null
        val totalStored = parts[4].toIntOrNull()?.takeIf { it >= 0 } ?: return null
        return ThreatIntelSyncHistoryEntry(timestamp, status, received, added, totalStored)
    }

    private fun writeEntries(entries: List<ThreatIntelSyncHistoryEntry>) {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("Не удалось открыть локальное хранилище журнала синхронизаций.")
        }
        val content = entries.joinToString(separator = "\n", postfix = if (entries.isEmpty()) "" else "\n") { entry ->
            listOf(
                entry.timestamp.toString(),
                entry.status.name,
                entry.received.toString(),
                entry.added.toString(),
                entry.totalStored.toString()
            ).joinToString("\t")
        }
        val bytes = content.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= MAX_FILE_BYTES) { "Журнал синхронизаций превысил допустимый размер." }
        val temporary = File.createTempFile("threat-sync-history-", ".tmp", directory)
        try {
            FileOutputStream(temporary).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            Files.move(
                temporary.toPath(),
                historyFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        } finally {
            temporary.delete()
        }
    }

    companion object {
        private const val FILE_NAME = "threat_intel_sync_history.tsv"
        private const val MAX_ENTRIES = 30
        private const val MAX_FILE_BYTES = 8 * 1024L
    }
}
