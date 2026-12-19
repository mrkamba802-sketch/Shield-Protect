package com.shieldprotect.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Environment
import androidx.work.Data
import androidx.work.ForegroundInfo
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.io.File
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

internal object FullScanProgressMath {
    fun percent(completed: Int, total: Int): Int {
        if (total <= 0) return 100
        val bounded = completed.coerceIn(0, total)
        return ((bounded.toLong() * 100L) / total.toLong()).toInt().coerceIn(0, 100)
    }
}

/**
 * A user-started local scan. It checks visible installed package metadata and
 * hashes readable files from shared external storage. APKs also receive a
 * manifest/permission heuristic review. File contents are never uploaded.
 */
class FullDeviceScanWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : Worker(appContext, workerParams) {

    override fun doWork(): Result {
        val preferences = applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val history = ScanHistoryStore(applicationContext)
        val threatIntel = ThreatIntelStore(applicationContext.noBackupFilesDir)
        val startedAt = System.currentTimeMillis()
        var partial = false
        var unreadable = 0
        var skipped = 0
        var protectedAreas = 0

        return try {
            promoteToForeground()
            publishProgress("Получение списка приложений…", 0, 0, 0)

            val apps = try {
                applicationContext.packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
            } catch (_: Exception) {
                partial = true
                unreadable++
                emptyList()
            }

            val enumeration = enumerateSharedFiles()
            unreadable += enumeration.unreadable
            skipped += enumeration.skipped
            protectedAreas += enumeration.protectedAreas
            partial = partial || enumeration.partial

            val files = enumeration.files
            val total = apps.size + files.size
            val indicatorCount = runCatching { threatIntel.indicatorCount() }.getOrDefault(0)
            publishProgress("Подготовлено: ${apps.size} приложений · ${files.size} файлов", 0, total, 0)

            val packageManager = applicationContext.packageManager
            val model = runCatching { PermissionMlModel.get(applicationContext) }.getOrNull()
            val findings = mutableListOf<ScanResultItem>()
            val appFindings = mutableListOf<ThreatFinding>()
            var appsChecked = 0
            var filesChecked = 0
            var hashMatches = 0
            var processed = 0
            var lastPublishedPercent = -1
            var hashedBytes = 0L

            for (app in apps) {
                if (isStopped) return cancelledResult(history, processed, findings.size)
                try {
                    val info = packageManager.getPackageInfo(
                        app.packageName,
                        PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
                            PackageManager.GET_SIGNING_CERTIFICATES
                    )
                    val installedApk = app.sourceDir?.let(::File)
                    val knownThreat = if (
                        indicatorCount > 0 &&
                        installedApk != null &&
                        installedApk.isFile &&
                        installedApk.canRead() &&
                        installedApk.length() in 1L..MAX_INSTALLED_APK_HASH_BYTES
                    ) {
                        threatIntel.findIndicator(sha256(installedApk))
                    } else null

                    if (knownThreat != null) hashMatches++
                    ThreatEngine.assessInstalledApp(
                        packageManager = packageManager,
                        app = app,
                        info = info,
                        mlModel = model,
                        knownThreat = knownThreat,
                        includeSystemApps = true
                    )?.let {
                        appFindings.add(it)
                        findings.add(ScanResultItem("Приложение", it.label, it.packageName, it.score, it.reasons))
                    }
                    appsChecked++
                } catch (_: SecurityException) {
                    unreadable++
                    partial = true
                } catch (_: Exception) {
                    unreadable++
                    partial = true
                }

                processed++
                val percent = FullScanProgressMath.percent(processed, total)
                if (processed % PROGRESS_BATCH == 0 || percent != lastPublishedPercent) {
                    publishProgress("Проверка установленных приложений", processed, total, percent)
                    lastPublishedPercent = percent
                }
            }

            for (file in files) {
                if (isStopped) return cancelledResult(history, processed, findings.size)
                val length = runCatching { file.length() }.getOrDefault(-1L)
                if (length < 0L || length > MAX_SINGLE_FILE_BYTES ||
                    hashedBytes + length > MAX_TOTAL_HASHED_BYTES
                ) {
                    skipped++
                    partial = true
                    processed++
                    val percent = FullScanProgressMath.percent(processed, total)
                    if (processed % PROGRESS_BATCH == 0 || percent != lastPublishedPercent) {
                        publishProgress("Пропуск файла по лимиту размера", processed, total, percent)
                        lastPublishedPercent = percent
                    }
                    continue
                }

                try {
                    val digest = sha256(file)
                    hashedBytes += length
                    filesChecked++
                    val knownThreat = if (indicatorCount > 0) threatIntel.findIndicator(digest) else null
                    if (knownThreat != null) {
                        hashMatches++
                        findings.add(
                            ScanResultItem(
                                "Файл",
                                file.name,
                                file.name,
                                100,
                                listOf(
                                    "SHA-256 совпал с локальной базой MalwareBazaar: " +
                                        knownThreat.signature.ifBlank { "семейство не указано" }
                                )
                            )
                        )
                    }

                    if (file.extension.equals("apk", ignoreCase = true)) {
                        val parsed = packageManager.getPackageArchiveInfo(
                            file.absolutePath,
                            PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
                                PackageManager.GET_SIGNING_CERTIFICATES
                        )
                        if (parsed != null) {
                            parsed.applicationInfo?.let { archiveApp ->
                                archiveApp.sourceDir = file.absolutePath
                                archiveApp.publicSourceDir = file.absolutePath
                            }
                            val apkFinding = ThreatEngine.assessApkArchive(
                                packageManager = packageManager,
                                info = parsed,
                                fileName = file.name,
                                fileLastModified = file.lastModified(),
                                mlModel = model,
                                knownThreat = knownThreat
                            )
                            if (apkFinding != null && knownThreat == null) {
                                findings.add(
                                    ScanResultItem(
                                        "APK",
                                        apkFinding.label,
                                        apkFinding.packageName,
                                        apkFinding.score,
                                        apkFinding.reasons
                                    )
                                )
                            }
                        }
                    }
                } catch (_: SecurityException) {
                    unreadable++
                    partial = true
                } catch (_: Exception) {
                    unreadable++
                    partial = true
                }

                processed++
                val percent = FullScanProgressMath.percent(processed, total)
                if (processed % PROGRESS_BATCH == 0 || percent != lastPublishedPercent) {
                    publishProgress("Проверка доступных файлов", processed, total, percent)
                    lastPublishedPercent = percent
                }
            }

            if (isStopped) return cancelledResult(history, processed, findings.size)

            val now = System.currentTimeMillis()
            val sorted = findings.sortedByDescending { it.score }
            val resultJson = JSONArray()
            sorted.take(MAX_STORED_FINDINGS).forEach { item ->
                resultJson.put(JSONObject().apply {
                    put("kind", item.kind)
                    put("label", item.label)
                    put("package", item.stableId)
                    put("score", item.score)
                    put("reasons", item.reasons.joinToString("; ").take(900))
                })
            }

            val appJson = JSONArray()
            appFindings.sortedByDescending { it.score }.take(30).forEach { item ->
                appJson.put(JSONObject().apply {
                    put("label", item.label)
                    put("package", item.packageName)
                    put("score", item.score)
                    put("reasons", JSONArray(item.reasons))
                })
            }

            val finalStatus = if (partial || unreadable > 0 || skipped > 0) "Частично завершено" else "Завершено"
            preferences.edit()
                .putLong(KEY_LAST_SCAN_AT, now)
                .putInt(KEY_APPS_CHECKED, appsChecked)
                .putInt(KEY_FILES_CHECKED, filesChecked)
                .putInt(KEY_FINDINGS, sorted.size)
                .putInt(KEY_HASH_MATCHES, hashMatches)
                .putInt(KEY_SKIPPED, skipped)
                .putInt(KEY_UNREADABLE, unreadable)
                .putInt(KEY_PROTECTED_AREAS, protectedAreas)
                .putInt(KEY_INDICATOR_COUNT, indicatorCount)
                .putInt(KEY_TOTAL_ITEMS, total)
                .putBoolean(KEY_PARTIAL, partial || unreadable > 0 || skipped > 0)
                .putString(KEY_FINDINGS_JSON, resultJson.toString())
                .putString(ScheduledSecurityScanWorker.KEY_AUTO_FINDINGS_JSON, appJson.toString())
                .putLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, now)
                .putInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, appsChecked)
                .putInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS, appFindings.size)
                .putString(
                    ScheduledSecurityScanWorker.KEY_AUTO_LAST_SUMMARY,
                    "Полная проверка: приложений $appsChecked · файлов $filesChecked · сигналов ${sorted.size}"
                )
                .apply()

            runCatching {
                ThreatTrendStore(applicationContext.noBackupFilesDir).record(
                    source = ThreatTrendSource.INSTALLED_APPS,
                    timestamp = now,
                    findings = appFindings.take(100).map { item ->
                        val categories = ThreatReasonExplainer.categories(item.reasons).sorted().joinToString("|")
                        ThreatTrendFinding(
                            id = ThreatTrendStore.fingerprint(
                                ThreatTrendSource.INSTALLED_APPS,
                                item.packageName + "|" + categories
                            ),
                            severity = ThreatTrendStore.severityFor(item.score)
                        )
                    }
                )
            }
            if (!partial && unreadable == 0 && skipped == 0) {
                runCatching {
                    val fileFindings = sorted.filter { it.kind == "Файл" || it.kind == "APK" }
                    ThreatTrendStore(applicationContext.noBackupFilesDir).record(
                        source = ThreatTrendSource.SHARED_STORAGE,
                        timestamp = now,
                        findings = fileFindings.take(100).map { item ->
                            val categories = ThreatReasonExplainer.categories(item.reasons).sorted().joinToString("|")
                            ThreatTrendFinding(
                                id = ThreatTrendStore.fingerprint(
                                    ThreatTrendSource.SHARED_STORAGE,
                                    item.stableId + "|" + categories
                                ),
                                severity = ThreatTrendStore.severityFor(item.score, item.score >= 100)
                            )
                        }
                    )
                }
            }

            history.record(
                source = "Полное сканирование",
                status = finalStatus,
                checkedCount = processed,
                findingCount = sorted.size,
                reasons = sorted.flatMap { it.reasons }
            )

            publishProgress(
                if (partial || unreadable > 0 || skipped > 0) "Завершено частично" else "Проверка завершена",
                total,
                total,
                100
            )

            Result.success(Data.Builder()
                .putBoolean(KEY_PARTIAL, partial || unreadable > 0 || skipped > 0)
                .putInt(KEY_APPS_CHECKED, appsChecked)
                .putInt(KEY_FILES_CHECKED, filesChecked)
                .putInt(KEY_FINDINGS, sorted.size)
                .putInt(KEY_HASH_MATCHES, hashMatches)
                .build())
        } catch (_: Exception) {
            history.record(
                source = "Полное сканирование",
                status = "Ошибка",
                checkedCount = 0,
                findingCount = 0,
                reasons = emptyList()
            )
            Result.failure()
        }
    }

    private fun cancelledResult(
        history: ScanHistoryStore,
        processed: Int,
        findingCount: Int
    ): Result {
        history.record(
            source = "Полное сканирование",
            status = "Остановлено пользователем",
            checkedCount = processed,
            findingCount = findingCount,
            reasons = emptyList()
        )
        return Result.failure()
    }

    private fun promoteToForeground() {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(
            NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "Shield Protect · полное сканирование",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Текущий этап и ход ручной проверки устройства"
                setShowBadge(false)
            }
        )
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val pendingIntent = PendingIntent.getActivity(
            applicationContext,
            NOTIFICATION_REQUEST_CODE,
            Intent(applicationContext, MainActivity::class.java),
            pendingFlags
        )
        val notification = Notification.Builder(applicationContext, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("Shield Protect · сканирование")
            .setContentText("Подготовка списка приложений и файлов…")
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(100, 0, true)
            .build()
        val foregroundInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ForegroundInfo(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            ForegroundInfo(NOTIFICATION_ID, notification)
        }
        setForegroundAsync(foregroundInfo).get(30, TimeUnit.SECONDS)
        foregroundActive = true
    }

    private var foregroundActive = false
    private var lastNotificationPercent = -1
    private var lastNotificationStage = ""

    private fun publishProgress(stage: String, processed: Int, total: Int, percent: Int) {
        val safePercent = percent.coerceIn(0, 100)
        setProgressAsync(Data.Builder()
            .putString(KEY_PROGRESS_STAGE, stage)
            .putInt(KEY_PROGRESS_PROCESSED, processed)
            .putInt(KEY_PROGRESS_TOTAL, total)
            .putInt(KEY_PROGRESS_PERCENT, safePercent)
            .build())

        if (foregroundActive &&
            (safePercent == 100 || safePercent >= lastNotificationPercent + 5 || stage != lastNotificationStage)
        ) {
            val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            val pendingIntent = PendingIntent.getActivity(
                applicationContext,
                NOTIFICATION_REQUEST_CODE,
                Intent(applicationContext, MainActivity::class.java),
                flags
            )
            val notification = Notification.Builder(applicationContext, NOTIFICATION_CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_menu_search)
                .setContentTitle("Shield Protect · сканирование")
                .setContentText("$stage · $safePercent%")
                .setContentIntent(pendingIntent)
                .setOngoing(safePercent < 100)
                .setOnlyAlertOnce(true)
                .setProgress(100, safePercent, false)
                .build()
            runCatching { manager.notify(NOTIFICATION_ID, notification) }
            lastNotificationPercent = safePercent
            lastNotificationStage = stage
        }
    }

    private fun enumerateSharedFiles(): EnumerationResult {
        if (!Environment.isExternalStorageManager()) {
            return EnumerationResult(emptyList(), 0, 1, 0, true)
        }

        val roots = linkedMapOf<String, File>()
        runCatching {
            Environment.getExternalStorageDirectory().canonicalFile
        }.getOrNull()?.let { roots[it.path] = it }

        applicationContext.getExternalFilesDirs(null).filterNotNull().forEach { appFiles ->
            var root: File? = appFiles
            repeat(4) { root = root?.parentFile }
            val canonical = runCatching { root?.canonicalFile }.getOrNull()
            if (canonical != null && canonical.isDirectory) roots[canonical.path] = canonical
        }

        val queue = ArrayDeque<DirectoryNode>()
        var unreadable = 0
        var skipped = 0
        var protectedAreas = 0
        var partial = false
        val files = mutableListOf<File>()
        val seenFiles = hashSetOf<String>()
        val seenDirectories = hashSetOf<String>()
        val seenProtected = hashSetOf<String>()

        roots.values.forEach { root ->
            if (!root.isDirectory || !root.canRead()) {
                unreadable++
                partial = true
            } else {
                queue.add(DirectoryNode(root, 0, root.canonicalPath))
            }
        }

        var entries = 0
        while (queue.isNotEmpty()) {
            if (isStopped) break
            if (entries >= MAX_DIRECTORY_ENTRIES || files.size >= MAX_FILES) {
                partial = true
                skipped++
                break
            }
            val current = queue.removeFirst()
            val currentPath = runCatching { current.directory.canonicalPath }.getOrNull()
            if (currentPath == null || !seenDirectories.add(currentPath)) continue

            val children = try {
                current.directory.listFiles()
            } catch (_: SecurityException) {
                null
            }
            if (children == null) {
                unreadable++
                partial = true
                continue
            }

            for (child in children) {
                if (entries >= MAX_DIRECTORY_ENTRIES || files.size >= MAX_FILES) {
                    partial = true
                    skipped++
                    break
                }
                entries++
                val path = runCatching { child.canonicalPath }.getOrNull()
                if (path == null) {
                    unreadable++
                    partial = true
                    continue
                }
                val rootPrefix = current.rootPath.trimEnd(File.separatorChar) + File.separator
                if (path != current.rootPath && !path.startsWith(rootPrefix)) {
                    skipped++
                    continue
                }

                val relative = path.removePrefix(current.rootPath)
                    .replace(File.separatorChar, '/')
                    .trimStart('/')
                    .split('/')
                    .filter { it.isNotBlank() }
                if (relative.size >= 2 &&
                    relative[0].equals("Android", true) &&
                    relative[1].lowercase(Locale.ROOT) in PROTECTED_ANDROID_DIRS
                ) {
                    if (seenProtected.add(current.rootPath + "/" + relative[0] + "/" + relative[1])) {
                        protectedAreas++
                    }
                    partial = true
                    continue
                }

                if (child.isDirectory) {
                    if (current.depth >= MAX_DEPTH) {
                        skipped++
                        partial = true
                    } else if (!child.canRead()) {
                        unreadable++
                        partial = true
                    } else {
                        queue.add(DirectoryNode(child, current.depth + 1, current.rootPath))
                    }
                    continue
                }

                if (!child.isFile || !child.canRead()) {
                    unreadable++
                    partial = true
                    continue
                }
                if (seenFiles.add(path)) files.add(child)
            }
        }

        if (queue.isNotEmpty()) partial = true
        return EnumerationResult(files, unreadable, skipped, protectedAreas, partial)
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(32 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
    }

    private data class DirectoryNode(val directory: File, val depth: Int, val rootPath: String)
    private data class EnumerationResult(
        val files: List<File>,
        val unreadable: Int,
        val skipped: Int,
        val protectedAreas: Int,
        val partial: Boolean
    )
    private data class ScanResultItem(
        val kind: String,
        val label: String,
        val stableId: String,
        val score: Int,
        val reasons: List<String>
    )

    companion object {
        const val PREFS_NAME = "shield_local_data"
        const val KEY_LAST_SCAN_AT = "full_device_scan_last_at"
        const val KEY_APPS_CHECKED = "full_device_scan_apps_checked"
        const val KEY_FILES_CHECKED = "full_device_scan_files_checked"
        const val KEY_FINDINGS = "full_device_scan_findings"
        const val KEY_HASH_MATCHES = "full_device_scan_hash_matches"
        const val KEY_SKIPPED = "full_device_scan_skipped"
        const val KEY_UNREADABLE = "full_device_scan_unreadable"
        const val KEY_PROTECTED_AREAS = "full_device_scan_protected"
        const val KEY_INDICATOR_COUNT = "full_device_scan_indicator_count"
        const val KEY_TOTAL_ITEMS = "full_device_scan_total"
        const val KEY_PARTIAL = "full_device_scan_partial"
        const val KEY_FINDINGS_JSON = "full_device_scan_findings_json"
        const val KEY_PROGRESS_STAGE = "progress_stage"
        const val KEY_PROGRESS_PROCESSED = "progress_processed"
        const val KEY_PROGRESS_TOTAL = "progress_total"
        const val KEY_PROGRESS_PERCENT = "progress_percent"
        private const val PROGRESS_BATCH = 8
        private const val NOTIFICATION_CHANNEL_ID = "shield_full_scan_foreground"
        private const val NOTIFICATION_ID = 4601
        private const val NOTIFICATION_REQUEST_CODE = 4602
        private const val MAX_DIRECTORY_ENTRIES = 60_000
        private const val MAX_FILES = 30_000
        private const val MAX_DEPTH = 24
        private const val MAX_SINGLE_FILE_BYTES = 150L * 1024L * 1024L
        private const val MAX_TOTAL_HASHED_BYTES = 1024L * 1024L * 1024L
        private const val MAX_INSTALLED_APK_HASH_BYTES = 64L * 1024L * 1024L
        private const val MAX_STORED_FINDINGS = 60
        private val PROTECTED_ANDROID_DIRS = setOf("data", "obb", "sandbox")
    }
}
