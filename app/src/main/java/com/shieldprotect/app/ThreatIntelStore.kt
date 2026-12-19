package com.shieldprotect.app

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.URL
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

data class ThreatIntelIndicator(
    val sha256: String,
    val signature: String,
    val firstSeen: String
)

internal data class ThreatIntelSyncResult(
    val received: Int,
    val added: Int,
    val totalStored: Int,
    val updatedAt: Long
)

internal class ThreatIntelSyncCancelledException : Exception("Синхронизация отменена пользователем.")

/**
 * Optional MalwareBazaar recent-detection feed.
 *
 * Only public SHA-256 indicators and their public labels are cached locally.
 * The user's Auth-Key is encrypted with an AES-GCM key held by Android Keystore.
 * No APK, file contents, device identifiers, or scanned hashes are uploaded.
 */
internal class ThreatIntelStore(
    private val appNoBackupDirectory: File
) {
    private val authFile = File(appNoBackupDirectory, "threat_intel_auth.enc")
    private val databaseFile = File(appNoBackupDirectory, "threat_intel_recent.json")
    private val keyAlias = "ShieldProtect_ThreatIntel_AES_GCM_v1"
    private val magic = "SPTI1".toByteArray(StandardCharsets.US_ASCII)

    @Volatile
    private var cachedSnapshot: Snapshot? = null

    @Volatile
    private var activeConnection: HttpsURLConnection? = null

    @Volatile
    private var syncInProgress = false

    @Volatile
    private var cancellationRequested = false

    fun cancelCurrentSync(): Boolean {
        synchronized(this) {
            if (!syncInProgress) return false
            cancellationRequested = true
            activeConnection?.disconnect()
            return true
        }
    }

    private fun ensureNotCancelled() {
        if (cancellationRequested) throw ThreatIntelSyncCancelledException()
    }

    fun hasApiKey(): Boolean = authFile.isFile && authFile.length() > MIN_ENCRYPTED_BYTES

    @Synchronized
    fun saveApiKey(rawKey: String) {
        val key = rawKey.trim()
        require(key.length in 16..256 && key.none { it.isWhitespace() }) {
            "Проверь ключ: он должен содержать от 16 до 256 символов без пробелов."
        }
        writeEncryptedKey(key)
    }

    @Synchronized
    fun clearApiKey() {
        if (authFile.exists() && !authFile.delete()) {
            throw IllegalStateException("Не удалось удалить сохранённый API-ключ.")
        }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(keyAlias)) keyStore.deleteEntry(keyAlias)
    }

    @Synchronized
    fun clearAllData() {
        if (authFile.exists() && !authFile.delete()) {
            throw IllegalStateException("Не удалось удалить зашифрованный API-ключ.")
        }
        if (databaseFile.exists() && !databaseFile.delete()) {
            throw IllegalStateException("Не удалось удалить локальную базу индикаторов.")
        }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(keyAlias)) keyStore.deleteEntry(keyAlias)
        cachedSnapshot = Snapshot(0L, emptyList(), emptyMap())
    }

    fun indicatorCount(): Int = snapshot().items.size

    fun lastUpdatedAt(): Long = snapshot().updatedAt

    fun findIndicator(hash: String): ThreatIntelIndicator? {
        val normalized = ThreatIntelHash.normalize(hash) ?: return null
        return snapshot().byHash[normalized]
    }

    fun findIndicator(file: File): ThreatIntelIndicator? =
        findIndicator(sha256(file))

    fun syncRecentDetections(hours: Int = DEFAULT_LOOKBACK_HOURS): ThreatIntelSyncResult {
        require(hours in 1..168) { "Период обновления должен быть от 1 до 168 часов." }
        synchronized(this) {
            check(!syncInProgress) { "Синхронизация уже выполняется." }
            syncInProgress = true
            cancellationRequested = false
        }

        try {
            ensureNotCancelled()
            val apiKey = readEncryptedKey()
                ?: throw IllegalStateException("Сначала добавь API-ключ MalwareBazaar.")

            val response = requestRecentDetections(apiKey, hours)
            ensureNotCancelled()
            val status = response.optString("query_status")
            if (status != "ok" && status != "no_results") {
                val detail = response.optString("message").take(160)
                throw IllegalStateException(
                    if (detail.isNotBlank()) "MalwareBazaar: $detail"
                    else "MalwareBazaar вернул статус: $status"
                )
            }

            val data = response.optJSONArray("data") ?: JSONArray()
            val fresh = linkedMapOf<String, ThreatIntelIndicator>()
            for (index in 0 until data.length()) {
                ensureNotCancelled()
                val item = data.optJSONObject(index) ?: continue
                val hash = ThreatIntelHash.normalize(item.optString("sha256_hash")) ?: continue

                fresh[hash] = ThreatIntelIndicator(
                    sha256 = hash,
                    signature = item.optString("signature").trim().take(MAX_LABEL_CHARS),
                    firstSeen = item.optString("first_seen").trim().take(40)
                )
                if (fresh.size >= MAX_SYNC_ITEMS) break
            }

            val now = System.currentTimeMillis()
            synchronized(this) {
                ensureNotCancelled()
                val existing = snapshot()
                val merged = linkedMapOf<String, ThreatIntelIndicator>()
                fresh.forEach { (hash, indicator) -> merged[hash] = indicator }
                existing.items.forEach { indicator ->
                    if (indicator.sha256 !in merged && merged.size < MAX_DATABASE_ITEMS) {
                        merged[indicator.sha256] = indicator
                    }
                }

                val bounded = merged.values.take(MAX_DATABASE_ITEMS)
                val updated = Snapshot(
                    updatedAt = now,
                    items = bounded,
                    byHash = bounded.associateBy { it.sha256 }
                )
                writeSnapshot(updated)
                cachedSnapshot = updated
                syncInProgress = false
                return ThreatIntelSyncResult(
                    received = fresh.size,
                    added = (fresh.keys - existing.byHash.keys).size,
                    totalStored = updated.items.size,
                    updatedAt = now
                )
            }
        } catch (error: Exception) {
            if (cancellationRequested) throw ThreatIntelSyncCancelledException()
            throw error
        } finally {
            synchronized(this) {
                activeConnection = null
                syncInProgress = false
                cancellationRequested = false
            }
        }
    }

    private fun requestRecentDetections(apiKey: String, hours: Int): JSONObject {
        val connection = (URL(API_URL).openConnection() as HttpsURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            doOutput = true
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
            setRequestProperty("Auth-Key", apiKey)
            useCaches = false
        }

        activeConnection = connection
        try {
            ensureNotCancelled()
            val body = "query=recent_detections&hours=$hours"
                .toByteArray(StandardCharsets.UTF_8)
            connection.outputStream.use { output -> output.write(body) }
            ensureNotCancelled()
            val statusCode = connection.responseCode
            require(statusCode in 200..299) {
                "Сервер MalwareBazaar вернул HTTP $statusCode."
            }
            val text = connection.inputStream.use { input ->
                readUtf8Limited(input, MAX_RESPONSE_BYTES)
            }
            return JSONObject(text)
        } finally {
            if (activeConnection === connection) activeConnection = null
            connection.disconnect()
        }
    }

    private fun readUtf8Limited(input: InputStream, maxBytes: Int): String {
        val output = ByteArrayOutputStream(minOf(maxBytes, 8 * 1024))
        val buffer = ByteArray(8 * 1024)
        var totalBytes = 0

        input.use { stream ->
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                require(count <= maxBytes - totalBytes) {
                    "Ответ базы угроз слишком большой и не был сохранён."
                }
                output.write(buffer, 0, count)
                totalBytes += count
            }
        }

        return output.toString(StandardCharsets.UTF_8.name())
    }

    private fun snapshot(): Snapshot {
        cachedSnapshot?.let { return it }
        synchronized(this) {
            cachedSnapshot?.let { return it }
            if (!databaseFile.isFile) {
                return Snapshot(0L, emptyList(), emptyMap()).also { cachedSnapshot = it }
            }
            require(databaseFile.length() in 2L..MAX_DATABASE_BYTES) {
                "Локальная база угроз повреждена или имеет недопустимый размер."
            }
            val json = databaseFile.bufferedReader(StandardCharsets.UTF_8).use { JSONObject(it.readText()) }
            val array = json.optJSONArray("data") ?: JSONArray()
            val items = mutableListOf<ThreatIntelIndicator>()
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val hash = ThreatIntelHash.normalize(item.optString("sha256")) ?: continue
                items.add(
                    ThreatIntelIndicator(
                        sha256 = hash,
                        signature = item.optString("signature").take(MAX_LABEL_CHARS),
                        firstSeen = item.optString("firstSeen").take(40)
                    )
                )
                if (items.size >= MAX_DATABASE_ITEMS) break
            }
            return Snapshot(
                updatedAt = json.optLong("updatedAt", 0L),
                items = items.distinctBy { it.sha256 },
                byHash = items.distinctBy { it.sha256 }.associateBy { it.sha256 }
            ).also { cachedSnapshot = it }
        }
    }

    private fun writeSnapshot(snapshot: Snapshot) {
        if (!appNoBackupDirectory.exists() && !appNoBackupDirectory.mkdirs()) {
            throw IllegalStateException("Не удалось открыть локальное хранилище базы угроз.")
        }
        val data = JSONArray()
        snapshot.items.forEach { indicator ->
            data.put(JSONObject().apply {
                put("sha256", indicator.sha256)
                put("signature", indicator.signature)
                put("firstSeen", indicator.firstSeen)
            })
        }
        val json = JSONObject().apply {
            put("source", "MalwareBazaar")
            put("updatedAt", snapshot.updatedAt)
            put("data", data)
        }
        val temporary = File.createTempFile("threat-intel-", ".tmp", appNoBackupDirectory)
        try {
            FileOutputStream(temporary).use { output ->
                output.write(json.toString().toByteArray(StandardCharsets.UTF_8))
                output.fd.sync()
            }
            Files.move(
                temporary.toPath(),
                databaseFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        } finally {
            temporary.delete()
        }
    }

    private fun writeEncryptedKey(value: String) {
        val plain = value.toByteArray(StandardCharsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        cipher.updateAAD(magic)
        val encrypted = cipher.doFinal(plain)
        plain.fill(0)
        val iv = cipher.iv ?: throw IllegalStateException("Android Keystore не вернул IV.")
        if (!appNoBackupDirectory.exists() && !appNoBackupDirectory.mkdirs()) {
            encrypted.fill(0)
            throw IllegalStateException("Не удалось открыть закрытое хранилище приложения.")
        }
        val temporary = File.createTempFile("threat-key-", ".tmp", appNoBackupDirectory)
        try {
            FileOutputStream(temporary).use { output ->
                output.write(magic)
                output.write(iv)
                output.write(encrypted)
                output.fd.sync()
            }
            Files.move(
                temporary.toPath(),
                authFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        } finally {
            temporary.delete()
            encrypted.fill(0)
        }
    }

    private fun readEncryptedKey(): String? {
        if (!authFile.isFile) return null
        require(authFile.length() in MIN_ENCRYPTED_BYTES..MAX_ENCRYPTED_BYTES) {
            "Зашифрованный API-ключ повреждён."
        }
        val payload = DataInputStream(FileInputStream(authFile)).use { input ->
            val header = ByteArray(magic.size)
            input.readFully(header)
            require(header.contentEquals(magic)) { "Формат сохранённого API-ключа не распознан." }
            val iv = ByteArray(IV_BYTES)
            input.readFully(iv)
            Triple(iv, input.readBytes(), header)
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            getExistingKey(),
            GCMParameterSpec(TAG_BITS, payload.first)
        )
        cipher.updateAAD(payload.third)
        val plain = cipher.doFinal(payload.second)
        return try {
            String(plain, StandardCharsets.UTF_8)
        } finally {
            plain.fill(0)
            payload.second.fill(0)
        }
    }

    private fun getExistingKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return keyStore.getKey(keyAlias, null) as? SecretKey
            ?: throw IllegalStateException("Ключ шифрования API-ключа недоступен.")
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing
        val generator = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        generator.init(
            android.security.keystore.KeyGenParameterSpec.Builder(
                keyAlias,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or
                    android.security.keystore.KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build()
        )
        return generator.generateKey()
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(24 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
    }

    private data class Snapshot(
        val updatedAt: Long,
        val items: List<ThreatIntelIndicator>,
        val byHash: Map<String, ThreatIntelIndicator>
    )

    companion object {
        private const val API_URL = "https://mb-api.abuse.ch/api/v1/"
        private const val DEFAULT_LOOKBACK_HOURS = 168
        private const val CONNECT_TIMEOUT_MS = 15_000
        private const val READ_TIMEOUT_MS = 25_000
        private const val MAX_RESPONSE_BYTES = 8 * 1024 * 1024
        private const val MAX_SYNC_ITEMS = 20_000
        private const val MAX_DATABASE_ITEMS = 20_000
        private const val MAX_DATABASE_BYTES = 8L * 1024L * 1024L
        private const val MAX_LABEL_CHARS = 120
        private const val IV_BYTES = 12
        private const val TAG_BITS = 128
        private const val TAG_BYTES = 16
        private const val MIN_ENCRYPTED_BYTES = 5L + IV_BYTES + TAG_BYTES + 1L
        private const val MAX_ENCRYPTED_BYTES = 8_192L
    }
}
