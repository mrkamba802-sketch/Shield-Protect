package com.shieldprotect.app

import androidx.exifinterface.media.ExifInterface
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream

data class PhotoSanitizationResult(
    val safeCopy: File,
    val foundLabels: List<String>,
    val removedFieldCount: Int
) {
    val hasSensitiveMetadata: Boolean
        get() = removedFieldCount > 0
}

/**
 * Makes a separate JPEG copy and removes the privacy-related EXIF fields
 * listed below. The source stream is never modified.
 *
 * This deliberately does not claim to inspect image pixels, IPTC/XMP blocks,
 * or arbitrary vendor-specific metadata outside the listed EXIF attributes.
 */
object PhotoMetadataSanitizer {
    private const val MAX_PHOTO_BYTES = 40L * 1024L * 1024L

    private val gpsTags = setOf(
        "GPSLatitude", "GPSLongitude", "GPSLatitudeRef", "GPSLongitudeRef",
        "GPSAltitude", "GPSAltitudeRef", "GPSTimeStamp", "GPSDateStamp",
        "GPSProcessingMethod", "GPSAreaInformation", "GPSDifferential",
        "GPSHPositioningError"
    )

    private val timeTags = setOf(
        "DateTime", "DateTimeOriginal", "DateTimeDigitized",
        "SubSecTime", "SubSecTimeOriginal", "SubSecTimeDigitized",
        "OffsetTime", "OffsetTimeOriginal", "OffsetTimeDigitized"
    )

    private val deviceTags = setOf(
        "Make", "Model", "Software", "BodySerialNumber",
        "LensMake", "LensModel", "LensSerialNumber",
        "CameraSerialNumber", "CameraOwnerName", "OwnerName"
    )

    private val ownerTags = setOf(
        "Artist", "Copyright", "ImageDescription", "UserComment",
        "ImageUniqueID", "XPTitle", "XPComment", "XPAuthor",
        "XPKeywords", "XPSubject"
    )

    private val sensitiveTags = (gpsTags + timeTags + deviceTags + ownerTags).toList()

    fun createSafeCopy(source: InputStream, cacheDir: File): PhotoSanitizationResult {
        val original = File.createTempFile("shield-photo-source-", ".jpg", cacheDir)
        var safeCopy: File? = null

        try {
            source.use { input ->
                FileOutputStream(original).use { output ->
                    val buffer = ByteArray(32 * 1024)
                    var total = 0L
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        require(total <= MAX_PHOTO_BYTES) {
                            "Фото больше 40 МБ. Выбери JPEG меньшего размера."
                        }
                        output.write(buffer, 0, count)
                    }
                }
            }

            val header = ByteArray(3)
            val headerCount = original.inputStream().use { it.read(header) }
            require(
                headerCount == 3 &&
                    (header[0].toInt() and 0xFF) == 0xFF &&
                    (header[1].toInt() and 0xFF) == 0xD8 &&
                    (header[2].toInt() and 0xFF) == 0xFF
            ) {
                "В первой версии очистка поддерживает только JPEG-фото."
            }

            val sourceExif = ExifInterface(original.absolutePath)
            val foundTags = sensitiveTags.filter { tag ->
                !sourceExif.getAttribute(tag).isNullOrBlank()
            }

            val labels = buildList {
                if (foundTags.any { it in gpsTags }) add("GPS-координаты и сведения о месте")
                if (foundTags.any { it in timeTags }) add("дата и время съёмки")
                if (foundTags.any { it in deviceTags }) add("модель или идентификаторы камеры")
                if (foundTags.any { it in ownerTags }) add("имя автора, комментарии или описание")
            }

            val outputFile = File.createTempFile("shield-photo-safe-", ".jpg", cacheDir)
            safeCopy = outputFile
            original.copyTo(outputFile, overwrite = true)

            val outputExif = ExifInterface(outputFile.absolutePath)
            sensitiveTags.forEach { tag -> outputExif.setAttribute(tag, null) }
            outputExif.saveAttributes()

            val verifiedExif = ExifInterface(outputFile.absolutePath)
            val remainingTags = sensitiveTags.filter { tag ->
                !verifiedExif.getAttribute(tag).isNullOrBlank()
            }
            check(remainingTags.isEmpty()) {
                "Не удалось подтвердить удаление части EXIF-полей. Копию нельзя публиковать."
            }

            return PhotoSanitizationResult(
                safeCopy = outputFile,
                foundLabels = labels,
                removedFieldCount = foundTags.size
            )
        } catch (error: Exception) {
            safeCopy?.delete()
            throw error
        } finally {
            original.delete()
        }
    }
}
