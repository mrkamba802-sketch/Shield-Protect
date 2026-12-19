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
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

class ScheduledSecurityScanWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : Worker(appContext, workerParams) {

    override fun doWork(): Result {
        return try {
            val packageManager = applicationContext.packageManager
            val preferences = applicationContext.getSharedPreferences(
                PREFS_NAME,
                Context.MODE_PRIVATE
            )
            val apps = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
            val threatIntelStore = ThreatIntelStore(applicationContext.noBackupFilesDir)
            val hasThreatIntelIndicators = threatIntelStore.indicatorCount() > 0
            val findings = mutableListOf<ThreatFinding>()
            var checked = 0

            for (app in apps) {
                if ((app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue
                checked++

                val info = try {
                    packageManager.getPackageInfo(
                        app.packageName,
                        PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
                    )
                } catch (_: Exception) {
                    continue
                }

                val installedApk = app.sourceDir?.let { File(it) }
                val knownThreat = if (
                    hasThreatIntelIndicators &&
                    installedApk != null &&
                    installedApk.isFile &&
                    installedApk.length() in 1L..MAX_INSTALLED_APK_HASH_BYTES
                ) threatIntelStore.findIndicator(installedApk) else null

                ThreatEngine.assessInstalledApp(
                    packageManager,
                    app,
                    info,
                    PermissionMlModel.get(applicationContext),
                    knownThreat
                )?.let {
                    findings.add(it)
                }
            }

            findings.sortByDescending { it.score }
            val now = System.currentTimeMillis()

            val findingsJson = JSONArray()
            findings.take(30).forEach { finding ->
                findingsJson.put(JSONObject().apply {
                    put("label", finding.label)
                    put("package", finding.packageName)
                    put("score", finding.score)
                    put("reasons", finding.reasons.joinToString("; "))
                })
            }

            preferences.edit()
                .putLong(KEY_AUTO_LAST_SCAN, now)
                .putInt(KEY_AUTO_LAST_CHECKED, checked)
                .putInt(KEY_AUTO_LAST_FINDINGS, findings.size)
                .putString(KEY_AUTO_LAST_SUMMARY, "Проверено: $checked · серьёзных индикаторов: ${findings.size}")
                .putString(KEY_AUTO_FINDINGS_JSON, findingsJson.toString())
                .apply()

            ScanHistoryStore(applicationContext).record(
                source = "Плановая проверка приложений",
                status = "Завершено",
                checkedCount = checked,
                findingCount = findings.size,
                reasons = findings.flatMap { it.reasons }
            )
            runCatching {
            ThreatTrendStore(applicationContext.noBackupFilesDir).record(
                source = ThreatTrendSource.INSTALLED_APPS,
                timestamp = now,
                findings = findings.map { finding ->
                    val categories = ThreatReasonExplainer.categories(finding.reasons)
                        .sorted()
                        .joinToString("|")
                    ThreatTrendFinding(
                        id = ThreatTrendStore.fingerprint(
                            ThreatTrendSource.INSTALLED_APPS,
                            finding.packageName + "|" + categories
                        ),
                        severity = ThreatTrendStore.severityFor(finding.score)
                    )
                }
            )
            }
            postNewFindingsIfAllowed(findings, preferences)
            Result.success()
        } catch (_: SecurityException) {
            ScanHistoryStore(applicationContext).record(
                source = "Плановая проверка приложений",
                status = "Не выполнено",
                checkedCount = 0,
                findingCount = 0,
                reasons = emptyList()
            )
            Result.failure()
        } catch (_: Exception) {
            ScanHistoryStore(applicationContext).record(
                source = "Плановая проверка приложений",
                status = "Ошибка · повтор",
                checkedCount = 0,
                findingCount = 0,
                reasons = emptyList()
            )
            Result.retry()
        }
    }

    private fun postNewFindingsIfAllowed(
        findings: List<ThreatFinding>,
        preferences: android.content.SharedPreferences
    ) {
        if (findings.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val notificationManager =
            applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            notificationManager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Shield Protect · автоматические проверки",
                    NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = "Предупреждения о новых серьёзных индикаторах риска"
                }
            )
        }

        val alreadyNotified = preferences.getStringSet(KEY_AUTO_NOTIFIED, emptySet())
            ?.toMutableSet() ?: mutableSetOf()
        val newFindings = findings.filter { finding ->
            val key = "${finding.packageName}:${finding.lastUpdateTime}:${finding.score}"
            key !in alreadyNotified
        }
        if (newFindings.isEmpty()) return

        val first = newFindings.first()
        val intent = Intent(applicationContext, MainActivity::class.java)
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
        val pendingIntent = PendingIntent.getActivity(
            applicationContext,
            NOTIFICATION_REQUEST_CODE,
            intent,
            pendingFlags
        )

        val notification = Notification.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Shield Protect · нужна проверка")
            .setContentText("${first.label}: обнаружено несколько рискованных признаков")
            .setStyle(
                Notification.BigTextStyle().bigText(
                    newFindings.take(4).joinToString("\n") { finding ->
                        finding.label + ": " + finding.reasons.joinToString("; ")
                    } + "\n\nЭто эвристические признаки, а не подтверждённое обнаружение вируса."
                )
            )
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()

        notificationManager.notify(AUTO_SCAN_NOTIFICATION_ID, notification)
        newFindings.forEach { finding ->
            alreadyNotified.add("${finding.packageName}:${finding.lastUpdateTime}:${finding.score}")
        }
        preferences.edit().putStringSet(KEY_AUTO_NOTIFIED, alreadyNotified.toList().takeLast(MAX_NOTIFIED_KEYS).toSet()).apply()
    }

    companion object {
        private const val MAX_INSTALLED_APK_HASH_BYTES = 64L * 1024L * 1024L
        const val PREFS_NAME = "shield_local_data"
        const val KEY_AUTO_LAST_SCAN = "auto_scan_last"
        const val KEY_AUTO_LAST_CHECKED = "auto_scan_checked"
        const val KEY_AUTO_LAST_FINDINGS = "auto_scan_findings"
        const val KEY_AUTO_LAST_SUMMARY = "auto_scan_summary"
        const val KEY_AUTO_FINDINGS_JSON = "auto_scan_findings_json"
        const val KEY_AUTO_NOTIFIED = "auto_scan_notified"
        const val CHANNEL_ID = "shield_scheduled_alerts"
        const val AUTO_SCAN_NOTIFICATION_ID = 4401
        private const val NOTIFICATION_REQUEST_CODE = 4402
        private const val MAX_NOTIFIED_KEYS = 100
    }
}
