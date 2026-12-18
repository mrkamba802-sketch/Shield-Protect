package com.shieldprotect.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class SecureVaultEntry(
    val id: String,
    val encryptedBytes: Long,
    val modifiedAt: Long
)

data class DecryptedVaultFile(
    val file: File,
    val displayName: String
)

/**
 * Private, no-backup vault.
 *
 * Files are encrypted with AES-256-GCM. The AES key is generated in Android
 * Keystore and requires per-operation user authentication (strong biometric
 * or device credential). The caller must pass the Cipher returned by a
 * successful system BiometricPrompt CryptoObject callback.
 */
class SecureVault(private val appNoBackupDirectory: File) {

    private val vaultDirectory = File(appNoBackupDirectory, "secure_vault")
    private val keyAlias = "ShieldProtect_SecureVault_AES_GCM"
    private val magic = byteArrayOf(0x53, 0x50, 0x56, 0x31) // SPV1

    init {
        if (!vaultDirectory.exists() && !vaultDirectory.mkdirs()) {
            throw IllegalStateException("Не удалось создать закрытое хранилище.")
        }
    }

    fun createEncryptionCipher(): Cipher {
        val key = getOrCreateKey()
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    fun createDecryptionCipher(id: String): Cipher {
        val file = entryFile(id)
        require(file.isFile) { "Файл хранилища не найден." }
        FileInputStream(file).use { input ->
            val header = ByteArray(magic.size)
            require(input.read(header) == header.size && header.contentEquals(magic)) {
                "Формат защищённого файла не распознан."
            }
            val iv = ByteArray(12)
            require(input.read(iv) == iv.size) { "Заголовок защищённого файла повреждён." }
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, getExistingKey(), GCMParameterSpec(128, iv))
            }
        }
    }

    fun encrypt(
        input: java.io.InputStream,
        originalName: String,
        cipher: Cipher
    ): SecureVaultEntry {
        val safeName = originalName
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(Regex("[\\u0000-\\u001F]"), "_")
            .take(180)
            .ifBlank { "private-file" }
        val nameBytes = safeName.toByteArray(StandardCharsets.UTF_8)
        require(nameBytes.size in 1..1024) { "Недопустимое имя файла." }
        require(cipher.opmodeForVault() == Cipher.ENCRYPT_MODE) {
            "Ключ шифрования не прошёл проверку."
        }

        val id = UUID.randomUUID().toString()
        val destination = entryFile(id)
        var total = 0L

        try {
            FileOutputStream(destination).use { raw ->
                raw.write(magic)
                val iv = cipher.iv ?: throw IllegalStateException("Keystore не вернул вектор шифрования.")
                require(iv.size == 12) { "Неподдерживаемый вектор шифрования." }
                raw.write(iv)

                DataOutputStream(raw).apply {
                    // Name is encrypted together with the file content.
                    val nameHeader = ByteBuffer.allocate(4 + nameBytes.size)
                        .putInt(nameBytes.size)
                        .put(nameBytes)
                        .array()
                    writeCipherOutput(raw, cipher.update(nameHeader))
                }

                input.use { source ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = source.read(buffer)
                        if (count < 0) break
                        total += count
                        require(total <= MAX_FILE_BYTES) {
                            "Файл больше 100 МБ. Выбери файл меньшего размера."
                        }
                        writeCipherOutput(raw, cipher.update(buffer, 0, count))
                    }
                }
                writeCipherOutput(raw, cipher.doFinal())
                raw.fd.sync()
            }
            return SecureVaultEntry(id, destination.length(), destination.lastModified())
        } catch (error: Exception) {
            destination.delete()
            throw error
        }
    }

    /**
     * Decrypts to an app-private cache file, verifies the GCM authentication tag
     * via doFinal(), and only then exposes the recovered document for export.
     */
    fun decryptToCache(id: String, cipher: Cipher, cacheDirectory: File): DecryptedVaultFile {
        require(cipher.opmodeForVault() == Cipher.DECRYPT_MODE) {
            "Ключ расшифровки не прошёл проверку."
        }
        val encrypted = entryFile(id)
        require(encrypted.isFile) { "Файл хранилища не найден." }

        val payload = File.createTempFile("shield-vault-payload-", ".tmp", cacheDirectory)
        var recovered: File? = null

        try {
            FileInputStream(encrypted).use { input ->
                val header = ByteArray(magic.size)
                require(input.read(header) == header.size && header.contentEquals(magic)) {
                    "Формат защищённого файла не распознан."
                }
                val iv = ByteArray(12)
                require(input.read(iv) == iv.size) { "Заголовок защищённого файла повреждён." }

                FileOutputStream(payload).use { output ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        writeCipherOutput(output, cipher.update(buffer, 0, count))
                    }
                    // GCM authentication is verified here. On failure, do not
                    // return or export any plaintext file.
                    writeCipherOutput(output, cipher.doFinal())
                    output.fd.sync()
                }
            }

            val resultFile = File.createTempFile("shield-vault-export-", ".tmp", cacheDirectory)
            recovered = resultFile
            val displayName = DataInputStream(FileInputStream(payload)).use { data ->
                val nameLength = data.readInt()
                require(nameLength in 1..1024) { "Зашифрованное имя файла повреждено." }
                val nameBytes = ByteArray(nameLength)
                data.readFully(nameBytes)
                val name = String(nameBytes, StandardCharsets.UTF_8)
                    .substringAfterLast('/')
                    .substringAfterLast('\\')
                    .take(180)
                    .ifBlank { "private-file" }

                FileOutputStream(resultFile).use { output ->
                    val buffer = ByteArray(32 * 1024)
                    var total = 0L
                    while (true) {
                        val count = data.read(buffer)
                        if (count < 0) break
                        total += count
                        require(total <= MAX_FILE_BYTES) { "Размер расшифрованного файла превышает лимит." }
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
                name
            }

            return DecryptedVaultFile(resultFile, displayName)
        } catch (error: Exception) {
            recovered?.delete()
            throw error
        } finally {
            payload.delete()
        }
    }

    fun listEntries(): List<SecureVaultEntry> {
        return vaultDirectory.listFiles()
            .orEmpty()
            .filter { it.isFile && it.name.endsWith(".spv") }
            .mapNotNull { file ->
                val id = file.name.removeSuffix(".spv")
                if (!isValidId(id)) null
                else SecureVaultEntry(id, file.length(), file.lastModified())
            }
            .sortedByDescending { it.modifiedAt }
    }

    fun delete(id: String) {
        val file = entryFile(id)
        if (file.exists() && !file.delete()) {
            throw IllegalStateException("Не удалось удалить защищённый файл.")
        }
    }

    private fun getExistingKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = store.getKey(keyAlias, null) as? SecretKey
        return key ?: throw IllegalStateException(
            "Ключ защищённого хранилища недоступен. Существующие файлы не удалены."
        )
    }

    private fun getOrCreateKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing
        if (listEntries().isNotEmpty()) {
            throw IllegalStateException(
                "Ключ утерян или сброшен. Новые файлы не будут созданы, чтобы не скрыть потерю старых данных."
            )
        }

        val authTypes = KeyProperties.AUTH_BIOMETRIC_STRONG or
            KeyProperties.AUTH_DEVICE_CREDENTIAL
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, authTypes)
                .build()
        )
        return generator.generateKey()
    }

    private fun entryFile(id: String): File {
        require(isValidId(id)) { "Некорректный идентификатор защищённого файла." }
        return File(vaultDirectory, "$id.spv")
    }

    private fun isValidId(id: String): Boolean =
        id.matches(Regex("[0-9a-fA-F-]{36}"))

    private fun writeCipherOutput(output: FileOutputStream, bytes: ByteArray?) {
        if (bytes != null && bytes.isNotEmpty()) output.write(bytes)
    }

    private fun Cipher.opmodeForVault(): Int = try {
        this.javaClass.getDeclaredField("opmode").apply { isAccessible = true }.getInt(this)
    } catch (_: Exception) {
        // The helper is private to this app. A new encrypt/decrypt cipher is
        // also validated by its IV/GCM parameters in the calling operation.
        -1
    }

    companion object {
        const val MAX_FILE_BYTES = 100L * 1024L * 1024L
    }
}
