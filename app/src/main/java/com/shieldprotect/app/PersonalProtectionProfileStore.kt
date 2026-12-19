package com.shieldprotect.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores only the user's own anti-dox reference values.
 *
 * The profile file lives in noBackupFilesDir and contains AES-GCM ciphertext.
 * The non-exportable AES key is created in Android Keystore. No profile values
 * are written to SharedPreferences, logs, history, notifications, or network.
 */
internal class PersonalProtectionProfileStore(
    private val appNoBackupDirectory: File
) {
    private val profileFile = File(appNoBackupDirectory, "personal_anti_dox_profile.enc")
    private val keyAlias = "ShieldProtect_PersonalAntiDox_AES_GCM_v1"
    private val magic = "SPDX1".toByteArray(StandardCharsets.US_ASCII)
    private val allowedFields = setOf(
        "full_name",
        "address_area",
        "phone",
        "email",
        "usernames",
        "school_work",
        "profile_links"
    )

    fun hasStoredProfile(): Boolean = profileFile.isFile

    @Synchronized
    fun load(): Map<String, String> {
        if (!profileFile.exists()) return emptyMap()
        require(profileFile.isFile && profileFile.length() in MIN_FILE_BYTES..MAX_FILE_BYTES) {
            "Зашифрованный профиль повреждён или имеет недопустимый размер."
        }
        val payload = DataInputStream(FileInputStream(profileFile)).use { input ->
            val header = ByteArray(magic.size)
            input.readFully(header)
            require(header.contentEquals(magic)) { "Формат профиля не распознан." }
            val iv = ByteArray(IV_BYTES)
            input.readFully(iv)
            Triple(iv, input.readBytes(), header)
        }
        val encrypted = payload.second
        require(encrypted.size >= TAG_BYTES) { "Зашифрованный профиль неполный." }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            getExistingKey(),
            GCMParameterSpec(TAG_BITS, payload.first)
        )
        cipher.updateAAD(payload.third)
        val plain = cipher.doFinal(encrypted)
        try {
            val json = JSONObject(String(plain, StandardCharsets.UTF_8))
            val result = linkedMapOf<String, String>()
            val iterator = json.keys()
            while (iterator.hasNext()) {
                val key = iterator.next()
                if (key !in allowedFields) continue
                val value = json.optString(key, "").trim()
                if (value.isNotBlank() && value.length <= MAX_VALUE_CHARS) {
                    result[key] = value
                }
            }
            return result
        } finally {
            plain.fill(0)
        }
    }

    @Synchronized
    fun save(values: Map<String, String>) {
        val safeValues = linkedMapOf<String, String>()
        values.forEach { (key, rawValue) ->
            if (key !in allowedFields) return@forEach
            val value = rawValue.trim()
            require(value.length <= MAX_VALUE_CHARS) {
                "Значение слишком длинное."
            }
            if (value.isNotBlank()) safeValues[key] = value
        }
        if (safeValues.isEmpty()) {
            deleteAll()
            return
        }

        val json = JSONObject()
        safeValues.forEach { (key, value) -> json.put(key, value) }
        val plain = json.toString().toByteArray(StandardCharsets.UTF_8)
        require(plain.size <= MAX_FILE_BYTES.toInt()) {
            "Профиль слишком большой."
        }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        cipher.updateAAD(magic)
        val encrypted = cipher.doFinal(plain)
        plain.fill(0)
        val iv = cipher.iv ?: throw IllegalStateException("Android Keystore не вернул вектор шифрования.")
        require(iv.size == IV_BYTES) { "Недопустимый вектор шифрования." }

        if (!appNoBackupDirectory.exists() && !appNoBackupDirectory.mkdirs()) {
            throw IllegalStateException("Не удалось открыть закрытое хранилище приложения.")
        }
        val temporary = File.createTempFile("anti-dox-", ".tmp", appNoBackupDirectory)
        try {
            FileOutputStream(temporary).use { output ->
                output.write(magic)
                output.write(iv)
                output.write(encrypted)
                output.fd.sync()
            }
            Files.move(
                temporary.toPath(),
                profileFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        } finally {
            temporary.delete()
            encrypted.fill(0)
        }
    }

    @Synchronized
    fun deleteAll() {
        if (profileFile.exists() && !profileFile.delete()) {
            throw IllegalStateException("Не удалось удалить файл профиля.")
        }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    private fun getExistingKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return keyStore.getKey(keyAlias, null) as? SecretKey
            ?: throw IllegalStateException(
                "Ключ шифрования профиля недоступен. Файл не перезаписан; проверь состояние Android Keystore."
            )
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing
        if (profileFile.exists()) {
            throw IllegalStateException(
                "Ключ профиля отсутствует. Существующий зашифрованный файл сохранён и не будет перезаписан."
            )
        }

        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore"
        )
        generator.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private const val IV_BYTES = 12
        private const val TAG_BITS = 128
        private const val TAG_BYTES = 16
        private const val MAX_VALUE_CHARS = 220
        private const val MAX_FILE_BYTES = 64L * 1024L
        private const val MIN_FILE_BYTES = 5L + IV_BYTES + TAG_BYTES
    }
}
