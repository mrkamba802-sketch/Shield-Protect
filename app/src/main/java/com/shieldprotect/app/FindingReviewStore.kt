package com.shieldprotect.app

import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

internal enum class FindingReviewType { APP, FILE }
internal enum class FindingReviewStatus { NEW, REVIEWED, IGNORED }
internal enum class FindingReviewAction { MARKED_REVIEWED, IGNORED, RESTORED }

internal data class FindingReviewState(
    val key: String,
    val type: FindingReviewType,
    val status: FindingReviewStatus,
    val firstSeenAt: Long,
    val updatedAt: Long
)

internal data class FindingReviewEvent(
    val key: String,
    val type: FindingReviewType,
    val action: FindingReviewAction,
    val timestamp: Long
)

/**
 * Stores only opaque one-way identifiers and fixed review metadata.
 * Package names, file names, file hashes, reasons, and free-form text are never persisted.
 */
internal class FindingReviewStore(private val directory: File) {
    private val statesFile = File(directory, STATES_FILE)
    private val eventsFile = File(directory, EVENTS_FILE)

    @Synchronized
    fun register(key: String, type: FindingReviewType, discoveredAt: Long): FindingReviewState {
        require(isValidKey(key)) { "Некорректный идентификатор сигнала." }
        require(discoveredAt > 0L) { "Время обнаружения должно быть положительным." }
        val states = readStates().toMutableList()
        val existing = states.firstOrNull { it.key == key && it.type == type }
        if (existing != null) return existing
        val created = FindingReviewState(key, type, FindingReviewStatus.NEW, discoveredAt, discoveredAt)
        writeStates((states + created).sortedByDescending { it.updatedAt }.take(MAX_STATES))
        return created
    }

    @Synchronized
    fun state(key: String, type: FindingReviewType): FindingReviewState? {
        if (!isValidKey(key)) return null
        return readStates().firstOrNull { it.key == key && it.type == type }
    }

    @Synchronized
    fun setStatus(
        key: String,
        type: FindingReviewType,
        status: FindingReviewStatus,
        timestamp: Long
    ): FindingReviewState {
        require(isValidKey(key)) { "Некорректный идентификатор сигнала." }
        require(timestamp > 0L) { "Время отметки должно быть положительным." }
        val states = readStates().toMutableList()
        val previous = states.firstOrNull { it.key == key && it.type == type }
        val current = previous ?: FindingReviewState(key, type, FindingReviewStatus.NEW, timestamp, timestamp)
        if (current.status == status) return current
        val updated = current.copy(status = status, updatedAt = timestamp)
        writeStates((states.filterNot { it.key == key && it.type == type } + updated)
            .sortedByDescending { it.updatedAt }.take(MAX_STATES))
        val action = when (status) {
            FindingReviewStatus.NEW -> FindingReviewAction.RESTORED
            FindingReviewStatus.REVIEWED -> FindingReviewAction.MARKED_REVIEWED
            FindingReviewStatus.IGNORED -> FindingReviewAction.IGNORED
        }
        writeEvents((readEventsOldestFirst() + FindingReviewEvent(key, type, action, timestamp)).takeLast(MAX_EVENTS))
        return updated
    }

    @Synchronized
    fun events(): List<FindingReviewEvent> = readEventsOldestFirst().asReversed()

    @Synchronized
    fun clear() {
        if (statesFile.exists() && !statesFile.delete()) {
            throw IllegalStateException("Не удалось очистить отметки обнаруженных сигналов.")
        }
        if (eventsFile.exists() && !eventsFile.delete()) {
            throw IllegalStateException("Не удалось очистить историю статусов сигналов.")
        }
    }

    private fun readStates(): List<FindingReviewState> {
        if (!statesFile.isFile) return emptyList()
        require(statesFile.length() <= MAX_FILE_BYTES) { "Файл отметок сигналов повреждён или слишком велик." }
        return statesFile.readLines(StandardCharsets.UTF_8).mapNotNull { line ->
            val parts = line.split('\t')
            if (parts.size != 5 || !isValidKey(parts[0])) return@mapNotNull null
            val type = runCatching { FindingReviewType.valueOf(parts[1]) }.getOrNull() ?: return@mapNotNull null
            val status = runCatching { FindingReviewStatus.valueOf(parts[2]) }.getOrNull() ?: return@mapNotNull null
            val firstSeen = parts[3].toLongOrNull()?.takeIf { it > 0L } ?: return@mapNotNull null
            val updated = parts[4].toLongOrNull()?.takeIf { it > 0L } ?: return@mapNotNull null
            FindingReviewState(parts[0], type, status, firstSeen, updated)
        }.distinctBy { it.key to it.type }.take(MAX_STATES)
    }

    private fun readEventsOldestFirst(): List<FindingReviewEvent> {
        if (!eventsFile.isFile) return emptyList()
        require(eventsFile.length() <= MAX_FILE_BYTES) { "История статусов повреждена или слишком велика." }
        return eventsFile.readLines(StandardCharsets.UTF_8).mapNotNull { line ->
            val parts = line.split('\t')
            if (parts.size != 4 || !isValidKey(parts[0])) return@mapNotNull null
            val type = runCatching { FindingReviewType.valueOf(parts[1]) }.getOrNull() ?: return@mapNotNull null
            val action = runCatching { FindingReviewAction.valueOf(parts[2]) }.getOrNull() ?: return@mapNotNull null
            val timestamp = parts[3].toLongOrNull()?.takeIf { it > 0L } ?: return@mapNotNull null
            FindingReviewEvent(parts[0], type, action, timestamp)
        }.takeLast(MAX_EVENTS)
    }

    private fun writeStates(states: List<FindingReviewState>) {
        val content = states.joinToString(separator = "\n", postfix = if (states.isEmpty()) "" else "\n") {
            listOf(it.key, it.type.name, it.status.name, it.firstSeenAt.toString(), it.updatedAt.toString())
                .joinToString("\t")
        }
        writeAtomically(statesFile, content)
    }

    private fun writeEvents(events: List<FindingReviewEvent>) {
        val content = events.joinToString(separator = "\n", postfix = if (events.isEmpty()) "" else "\n") {
            listOf(it.key, it.type.name, it.action.name, it.timestamp.toString()).joinToString("\t")
        }
        writeAtomically(eventsFile, content)
    }

    private fun writeAtomically(target: File, content: String) {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("Не удалось открыть локальный журнал отметок.")
        }
        val bytes = content.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= MAX_FILE_BYTES) { "Локальный журнал отметок превысил допустимый размер." }
        val temporary = File.createTempFile("finding-review-", ".tmp", directory)
        try {
            FileOutputStream(temporary).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        } finally {
            temporary.delete()
        }
    }

    private fun isValidKey(value: String): Boolean = value.matches(Regex("^[a-f0-9]{64}$"))

    companion object {
        private const val STATES_FILE = "finding_review_state.tsv"
        private const val EVENTS_FILE = "finding_review_events.tsv"
        private const val MAX_STATES = 200
        private const val MAX_EVENTS = 100
        private const val MAX_FILE_BYTES = 32 * 1024L

        fun keyFor(type: FindingReviewType, stableIdentifier: String): String {
            require(stableIdentifier.isNotBlank()) { "Идентификатор сигнала не может быть пустым." }
            val bytes = (type.name + "\u001f" + stableIdentifier).toByteArray(StandardCharsets.UTF_8)
            return MessageDigest.getInstance("SHA-256")
                .digest(bytes)
                .joinToString("") { byte -> "%02x".format(byte) }
        }
    }
}
