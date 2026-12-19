package com.shieldprotect.app

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONArray
import org.json.JSONObject

class SharedStorageScanWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : Worker(appContext, workerParams) {

    override fun doWork(): Result {
        val preferences = applicationContext.getSharedPreferences(
            PREFS_NAME,
            Context.MODE_PRIVATE
        )

        if (!Environment.isExternalStorageManager()) {
            preferences.edit()
                .putLong(KEY_LAST_SCAN, System.currentTimeMillis())
                .putString(KEY_LAST_SUMMARY, "Доступ ко всем файлам не предоставлен. Выборочная проверка файлов по-прежнему доступна.")
                .putInt(KEY_LAST_APKS, 0)
                .putInt(KEY_LAST_FINDINGS, 0)
                .apply()
            ScanHistoryStore(applicationContext).record(
                source = "Общая память",
                status = "Ожидает разрешения",
                checkedCount = 0,
                findingCount = 0,
                reasons = emptyList()
            )
            return Result.success()
        }

        return try {
            val result = SharedStorageScanner.scan(applicationContext)
            val now = System.currentTimeMillis()
            val findingsJson = JSONArray()
            result.suspiciousApks.take(40).forEach { finding ->
                findingsJson.put(JSONObject().apply {
                    put("label", finding.label)
                    put("package", finding.packageName)
                    put("score", finding.score)
                    put("reasons", finding.reasons.joinToString("; "))
                })
            }

            val summary = buildString {
                append("Просмотрено элементов: ")
                append(result.entriesVisited)
                append(" · APK проверено: ")
                append(result.apkFilesChecked)
                append(" · серьёзных индикаторов: ")
                append(result.suspiciousApks.size)
                if (result.truncated) append(" · остановлено по лимиту объёма")
                if (result.unreadableEntries > 0) {
                    append(" · недоступно: ")
                    append(result.unreadableEntries)
                }
            }

            preferences.edit()
                .putLong(KEY_LAST_SCAN, now)
                .putString(KEY_LAST_SUMMARY, summary)
                .putInt(KEY_LAST_APKS, result.apkFilesChecked)
                .putInt(KEY_LAST_FINDINGS, result.suspiciousApks.size)
                .putString(KEY_LAST_FINDINGS_JSON, findingsJson.toString())
                .apply()

            ScanHistoryStore(applicationContext).record(
                source = "Общая память",
                status = if (result.truncated) "Частично завершено" else "Завершено",
                checkedCount = result.apkFilesChecked,
                findingCount = result.suspiciousApks.size,
                reasons = result.suspiciousApks.flatMap { it.reasons }
            )
            runCatching {
            if (!result.truncated && result.unreadableEntries == 0) {
                ThreatTrendStore(applicationContext.noBackupFilesDir).record(
                    source = ThreatTrendSource.SHARED_STORAGE,
                    timestamp = now,
                    findings = result.suspiciousApks.map { finding ->
                        val categories = ThreatReasonExplainer.categories(finding.reasons)
                            .sorted()
                            .joinToString("|")
                        ThreatTrendFinding(
                            id = ThreatTrendStore.fingerprint(
                                ThreatTrendSource.SHARED_STORAGE,
                                finding.packageName + "|" + categories
                            ),
                            severity = ThreatTrendStore.severityFor(finding.score)
                        )
                    }
                )
            }
            }
            postFindings(result.suspiciousApks, preferences)
            Result.success()
        } catch (_: SecurityException) {
            ScanHistoryStore(applicationContext).record(
                source = "Общая память",
                status = "Ограниченный доступ",
                checkedCount = 0,
                findingCount = 0,
                reasons = emptyList()
            )
            preferences.edit()
                .putLong(KEY_LAST_SCAN, System.currentTimeMillis())
                .putString(KEY_LAST_SUMMARY, "Android не предоставил доступ к некоторым файлам. Проверь разрешение в настройках.")
                .apply()
            Result.success()
        } catch (_: Exception) {
            ScanHistoryStore(applicationContext).record(
                source = "Общая память",
                status = "Ошибка · повтор",
                checkedCount = 0,
                findingCount = 0,
                reasons = emptyList()
            )
            Result.retry()
        }
    }

    private fun postFindings(
        findings: List<ThreatFinding>,
        preferences: android.content.SharedPreferences
    ) {
        if (findings.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Shield Protect · файлы",
                    NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = "Предупреждения о подозрительных APK в общем хранилище"
                }
            )
        }

        val alreadyNotified = preferences.getStringSet(KEY_NOTIFIED, emptySet())
            ?.toMutableSet() ?: mutableSetOf()
        val newFindings = findings.filter { finding ->
            val key = "${finding.packageName}:${finding.lastUpdateTime}:${finding.score}"
            key !in alreadyNotified
        }
        if (newFindings.isEmpty()) return

        val first = newFindings.first()
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
        val pending = PendingIntent.getActivity(
            applicationContext,
            NOTIFICATION_REQUEST_CODE,
            Intent(applicationContext, MainActivity::class.java),
            flags
        )

        val notification = Notification.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Shield Protect · нужна проверка APK")
            .setContentText("${first.label}: найдено рискованное сочетание признаков")
            .setStyle(Notification.BigTextStyle().bigText(
                newFindings.take(5).joinToString("\n") { finding ->
                    finding.label + ": " + finding.reasons.joinToString("; ")
                } + "\n\nЭто эвристические признаки, а не подтверждённое обнаружение вируса."
            ))
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build()

        manager.notify(NOTIFICATION_ID, notification)
        newFindings.forEach { finding ->
            alreadyNotified.add("${finding.packageName}:${finding.lastUpdateTime}:${finding.score}")
        }
        preferences.edit().putStringSet(KEY_NOTIFIED, alreadyNotified.toList().takeLast(MAX_KEYS).toSet()).apply()
    }

    companion object {
        const val PREFS_NAME = "shield_local_data"
        const val KEY_LAST_SCAN = "shared_storage_last_scan"
        const val KEY_LAST_SUMMARY = "shared_storage_last_summary"
        const val KEY_LAST_APKS = "shared_storage_last_apks"
        const val KEY_LAST_FINDINGS = "shared_storage_last_findings"
        const val KEY_LAST_FINDINGS_JSON = "shared_storage_findings_json"
        const val KEY_NOTIFIED = "shared_storage_notified"
        const val CHANNEL_ID = "shield_shared_storage_alerts"
        const val NOTIFICATION_ID = 4501
        private const val NOTIFICATION_REQUEST_CODE = 4502
        private const val MAX_KEYS = 100
    }
}
