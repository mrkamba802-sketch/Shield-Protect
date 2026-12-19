package com.shieldprotect.app

import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

internal enum class ThreatTrendSource {
    INSTALLED_APPS,
    SHARED_STORAGE,
    SELECTED_FILE
}

internal enum class ThreatTrendSeverity {
    LOW,
    MEDIUM,
    HIGH
}

internal data class ThreatTrendFinding(
    val id: String,
    val severity: ThreatTrendSeverity
)

internal data class ThreatTrendSnapshot(
    val timestamp: Long,
    val source: ThreatTrendSource,
    val findings: List<ThreatTrendFinding>,
    val hasPrevious: Boolean,
    val newCount: Int,
    val resolvedCount: Int,
    val unchangedCount: Int
) {
    val totalCount: Int get() = findings.size
    val highCount: Int get() = findings.count { it.severity == ThreatTrendSeverity.HIGH }
    val mediumCount: Int get() = findings.count { it.severity == ThreatTrendSeverity.MEDIUM }
    val lowCount: Int get() = findings.count { it.severity == ThreatTrendSeverity.LOW }
}

/**
 * Local comparison history. Only one-way finding identifiers, fixed enums,
 * timestamps and aggregate counts are persisted. No package or file identifiers
 * in their original form, file hashes, names or finding texts are stored.
 */
internal class ThreatTrendStore(private val directory: File) {
    private val historyFile = File(directory, FILE_NAME)

    @Synchronized
    fun record(
        source: ThreatTrendSource,
        timestamp: Long,
        findings: List<ThreatTrendFinding>
    ): ThreatTrendSnapshot {
        require(timestamp > 0L) { "Время проверки должно быть положительным." }
        require(findings.size <= MAX_FINDINGS_PER_SNAPSHOT) { "Слишком много сигналов для одной сводки." }
        require(findings.all { isValidId(it.id) }) { "Идентификатор сигнала должен быть SHA-256." }

        val currentFindings = findings.distinctBy { it.id }
        val snapshots = readSnapshots()
        snapshots.firstOrNull { it.source == source && it.timestamp == timestamp }?.let { return it }

        val previous = snapshots
            .asSequence()
            .filter { it.source == source && it.timestamp < timestamp }
            .maxByOrNull { it.timestamp }

        val previousIds = previous?.findings?.map { it.id }?.toSet().orEmpty()
        val currentIds = currentFindings.map { it.id }.toSet()
        val comparison = ThreatTrendSnapshot(
            timestamp = timestamp,
            source = source,
            findings = currentFindings,
            hasPrevious = previous != null,
            newCount = if (previous == null) 0 else currentIds.count { it !in previousIds },
            resolvedCount = if (previous == null) 0 else previousIds.count { it !in currentIds },
            unchangedCount = if (previous == null) 0 else currentIds.count { it in previousIds }
        )

        val updated = (snapshots + comparison)
            .groupBy { it.source }
            .values
            .flatMap { sourceSnapshots -> sourceSnapshots.sortedBy { it.timestamp }.takeLast(MAX_PER_SOURCE) }
            .sortedBy { it.timestamp }
        writeSnapshots(updated)
        return comparison
    }

    @Synchronized
    fun history(source: ThreatTrendSource): List<ThreatTrendSnapshot> =
        readSnapshots().filter { it.source == source }.sortedByDescending { it.timestamp }

    @Synchronized
    fun snapshots(): List<ThreatTrendSnapshot> = readSnapshots().sortedByDescending { it.timestamp }

    @Synchronized
    fun clear() {
        if (historyFile.exists() && !historyFile.delete()) {
            throw IllegalStateException("Не удалось очистить историю динамики угроз.")
        }
    }

    private fun readSnapshots(): List<ThreatTrendSnapshot> {
        if (!historyFile.isFile) return emptyList()
        require(historyFile.length() <= MAX_FILE_BYTES) {
            "История динамики повреждена или слишком велика."
        }
        return historyFile.readLines(StandardCharsets.UTF_8)
            .mapNotNull(::parseLine)
            .sortedBy { it.timestamp }
            .groupBy { it.source }
            .values
            .flatMap { it.takeLast(MAX_PER_SOURCE) }
            .sortedBy { it.timestamp }
    }

    private fun parseLine(line: String): ThreatTrendSnapshot? {
        val parts = line.split('\t')
        if (parts.size != 7) return null
        val timestamp = parts[0].toLongOrNull()?.takeIf { it > 0L } ?: return null
        val source = runCatching { ThreatTrendSource.valueOf(parts[1]) }.getOrNull() ?: return null
        val hasPrevious = when (parts[2]) {
            "1" -> true
            "0" -> false
            else -> return null
        }
        val newCount = parts[3].toIntOrNull()?.takeIf { it in 0..MAX_FINDINGS_PER_SNAPSHOT } ?: return null
        val resolvedCount = parts[4].toIntOrNull()?.takeIf { it in 0..MAX_FINDINGS_PER_SNAPSHOT } ?: return null
        val unchangedCount = parts[5].toIntOrNull()?.takeIf { it in 0..MAX_FINDINGS_PER_SNAPSHOT } ?: return null
        val findings = if (parts[6].isBlank() || parts[6] == "-") {
            emptyList()
        } else {
            parts[6].split(',').mapNotNull { token ->
                val pair = token.split(':')
                if (pair.size != 2 || !isValidId(pair[0])) return@mapNotNull null
                val severity = runCatching { ThreatTrendSeverity.valueOf(pair[1]) }.getOrNull()
                    ?: return@mapNotNull null
                ThreatTrendFinding(pair[0], severity)
            }
        }
        if (findings.size > MAX_FINDINGS_PER_SNAPSHOT || findings.distinctBy { it.id }.size != findings.size) {
            return null
        }
        if (!hasPrevious && (newCount != 0 || resolvedCount != 0 || unchangedCount != 0)) return null
        return ThreatTrendSnapshot(
            timestamp, source, findings, hasPrevious, newCount, resolvedCount, unchangedCount
        )
    }

    private fun writeSnapshots(snapshots: List<ThreatTrendSnapshot>) {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("Не удалось открыть локальное хранилище истории динамики.")
        }
        val content = snapshots.joinToString(
            separator = "\n",
            postfix = if (snapshots.isEmpty()) "" else "\n"
        ) { snapshot ->
            listOf(
                snapshot.timestamp.toString(),
                snapshot.source.name,
                if (snapshot.hasPrevious) "1" else "0",
                snapshot.newCount.toString(),
                snapshot.resolvedCount.toString(),
                snapshot.unchangedCount.toString(),
                snapshot.findings.joinToString(",") { "${it.id}:${it.severity.name}" }.ifBlank { "-" }
            ).joinToString("\t")
        }
        val bytes = content.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= MAX_FILE_BYTES) { "История динамики превысила допустимый размер." }
        val temporary = File.createTempFile("threat-trend-", ".tmp", directory)
        try {
            FileOutputStream(temporary).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            Files.move(temporary.toPath(), historyFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
        } finally {
            temporary.delete()
        }
    }

    private fun isValidId(value: String): Boolean = value.matches(Regex("^[a-f0-9]{64}$"))

    companion object {
        private const val FILE_NAME = "threat_trend_history.tsv"
        private const val MAX_PER_SOURCE = 30
        private const val MAX_FINDINGS_PER_SNAPSHOT = 100
        private const val MAX_FILE_BYTES = 512 * 1024L

        fun fingerprint(source: ThreatTrendSource, stableIdentifier: String): String {
            require(stableIdentifier.isNotBlank()) { "Идентификатор сигнала не может быть пустым." }
            val bytes = (source.name + "\u001f" + stableIdentifier).toByteArray(StandardCharsets.UTF_8)
            return MessageDigest.getInstance("SHA-256")
                .digest(bytes)
                .joinToString("") { byte -> "%02x".format(byte) }
        }

        fun severityFor(score: Int, knownHashMatch: Boolean = false): ThreatTrendSeverity = when {
            knownHashMatch || score >= 8 -> ThreatTrendSeverity.HIGH
            score >= 4 -> ThreatTrendSeverity.MEDIUM
            score >= 1 -> ThreatTrendSeverity.LOW
            else -> ThreatTrendSeverity.LOW
        }
    }
}
