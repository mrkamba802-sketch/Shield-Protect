package com.shieldprotect.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Environment
import java.io.File
import java.util.ArrayDeque
import java.util.Locale

data class SharedStorageScanSummary(
    val entriesVisited: Int,
    val apkFilesChecked: Int,
    val suspiciousApks: List<ThreatFinding>,
    val unreadableEntries: Int,
    val truncated: Boolean
)

object SharedStorageScanner {

    private const val MAX_ENTRIES = 24_000
    private const val MAX_APK_FILES = 1_500
    private const val MAX_APK_BYTES = 150L * 1024L * 1024L
    private const val MAX_HASH_LOOKUP_BYTES = 64L * 1024L * 1024L
    private const val MAX_DEPTH = 18
    private val APK_EXTENSIONS = setOf("apk")

    fun scan(context: Context): SharedStorageScanSummary {
        check(Environment.isExternalStorageManager()) {
            "Для сканирования общего хранилища сначала предоставь Shield Protect доступ ко всем файлам."
        }

        val root = Environment.getExternalStorageDirectory()
        require(root.exists() && root.isDirectory && root.canRead()) {
            "Общее хранилище недоступно для чтения."
        }

        val rootPath = root.canonicalPath
        val rootPrefix = rootPath.trimEnd(File.separatorChar) + File.separator
        val queue = ArrayDeque<DirectoryEntry>()
        queue.add(DirectoryEntry(root, 0))

        val suspicious = mutableListOf<ThreatFinding>()
        var visited = 0
        var apkChecked = 0
        var unreadable = 0
        var truncated = false

        val packageManager = context.packageManager
        val threatIntelStore = ThreatIntelStore(context.noBackupFilesDir)
        val parseFlags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_SIGNING_CERTIFICATES

        while (queue.isNotEmpty()) {
            if (visited >= MAX_ENTRIES || apkChecked >= MAX_APK_FILES) {
                truncated = true
                break
            }

            val current = queue.removeFirst()
            val children = try {
                current.directory.listFiles()
            } catch (_: SecurityException) {
                null
            }

            if (children == null) {
                unreadable++
                continue
            }

            for (child in children) {
                if (visited >= MAX_ENTRIES || apkChecked >= MAX_APK_FILES) {
                    truncated = true
                    break
                }
                visited++

                val path = try {
                    child.canonicalPath
                } catch (_: Exception) {
                    unreadable++
                    continue
                }

                // Stay within shared storage and do not probe protected app-private areas.
                if (path != rootPath && !path.startsWith(rootPrefix)) continue
                val normalized = path.replace(File.separatorChar, '/').lowercase(Locale.ROOT)
                if (normalized.contains("/android/data/") ||
                    normalized.contains("/android/obb/") ||
                    normalized.contains("/android/sandbox/")
                ) {
                    continue
                }

                if (child.isDirectory) {
                    if (current.depth < MAX_DEPTH && child.canRead()) {
                        queue.add(DirectoryEntry(child, current.depth + 1))
                    }
                    continue
                }

                if (!child.isFile || !child.canRead()) {
                    unreadable++
                    continue
                }

                val extension = child.extension.lowercase(Locale.ROOT)
                if (extension !in APK_EXTENSIONS) continue

                val length = child.length()
                if (length <= 0L || length > MAX_APK_BYTES) {
                    unreadable++
                    continue
                }

                apkChecked++
                try {
                    val parsed = packageManager.getPackageArchiveInfo(child.absolutePath, parseFlags)
                        ?: continue
                    parsed.applicationInfo?.let { appInfo ->
                        appInfo.sourceDir = child.absolutePath
                        appInfo.publicSourceDir = child.absolutePath
                    }
                    ThreatEngine.assessApkArchive(
                        packageManager = packageManager,
                        info = parsed,
                        fileName = child.name,
                        fileLastModified = child.lastModified(),
                        mlModel = PermissionMlModel.get(context),
                        knownThreat = if (child.length() <= MAX_HASH_LOOKUP_BYTES) {
                            threatIntelStore.findIndicator(child)
                        } else null
                    )?.let { suspicious.add(it) }
                } catch (_: SecurityException) {
                    unreadable++
                } catch (_: Exception) {
                    unreadable++
                }
            }
        }

        suspicious.sortByDescending { it.score }
        return SharedStorageScanSummary(
            entriesVisited = visited,
            apkFilesChecked = apkChecked,
            suspiciousApks = suspicious,
            unreadableEntries = unreadable,
            truncated = truncated
        )
    }

    private data class DirectoryEntry(
        val directory: File,
        val depth: Int
    )
}
