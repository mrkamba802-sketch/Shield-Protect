package com.shieldprotect.app

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager

data class ThreatFinding(
    val label: String,
    val packageName: String,
    val score: Int,
    val reasons: List<String>,
    val lastUpdateTime: Long
) {
    val isHighRisk: Boolean get() = score >= 8
}

/**
 * Combines explainable special-permission rules with a local, permission-only
 * logistic-regression model. ML output is an additional review signal, not a
 * confirmed malware verdict.
 */
object ThreatEngine {

    fun assessInstalledApp(
        packageManager: PackageManager,
        app: ApplicationInfo,
        info: PackageInfo,
        mlModel: PermissionMlModel? = null,
        knownThreat: ThreatIntelIndicator? = null,
        includeSystemApps: Boolean = false
    ): ThreatFinding? {
        if (!includeSystemApps && (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) return null

        val requested = info.requestedPermissions?.toSet() ?: emptySet()
        val services = info.services ?: emptyArray()
        val (ruleScore, ruleReasons) = assessSignals(
            requested = requested,
            services = services,
            debuggable = (app.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            testOnly = false,
            mlModel = mlModel
        )
        val reasons = ruleReasons.toMutableList()
        var score = ruleScore
        knownThreat?.let { indicator ->
            score = 100
            val family = indicator.signature.ifBlank { "семейство не указано" }
            reasons.add("SHA-256 найден в локальной базе MalwareBazaar: $family")
        }
        if (score < ALERT_SCORE) return null

        val label = try {
            packageManager.getApplicationLabel(app).toString()
        } catch (_: Exception) {
            app.packageName
        }

        return ThreatFinding(
            label = label,
            packageName = app.packageName,
            score = score,
            reasons = reasons,
            lastUpdateTime = info.lastUpdateTime
        )
    }

    fun assessApkArchive(
        packageManager: PackageManager,
        info: PackageInfo,
        fileName: String,
        fileLastModified: Long,
        mlModel: PermissionMlModel? = null,
        knownThreat: ThreatIntelIndicator? = null
    ): ThreatFinding? {
        val app = info.applicationInfo ?: return null
        val requested = info.requestedPermissions?.toSet() ?: emptySet()
        val services = info.services ?: emptyArray()
        val (ruleScore, ruleReasons) = assessSignals(
            requested = requested,
            services = services,
            debuggable = (app.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            testOnly = (app.flags and ApplicationInfo.FLAG_TEST_ONLY) != 0,
            mlModel = mlModel
        )
        val reasons = ruleReasons.toMutableList()
        var score = ruleScore
        knownThreat?.let { indicator ->
            score = 100
            val family = indicator.signature.ifBlank { "семейство не указано" }
            reasons.add("SHA-256 найден в локальной базе MalwareBazaar: $family")
        }
        if (score < ALERT_SCORE) return null

        val label = try {
            app.sourceDir = app.sourceDir ?: ""
            app.loadLabel(packageManager).toString()
        } catch (_: Exception) {
            fileName
        }

        return ThreatFinding(
            label = label,
            packageName = info.packageName ?: fileName,
            score = score,
            reasons = reasons,
            lastUpdateTime = fileLastModified
        )
    }

    private fun assessSignals(
        requested: Set<String>,
        services: Array<android.content.pm.ServiceInfo>,
        debuggable: Boolean,
        testOnly: Boolean,
        mlModel: PermissionMlModel?
    ): Pair<Int, List<String>> {
        val accessibility = services.any {
            it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        }
        val deviceAdmin = services.any {
            it.permission == "android.permission.BIND_DEVICE_ADMIN"
        }
        val overlay = "android.permission.SYSTEM_ALERT_WINDOW" in requested
        val canInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in requested
        val smsGroup = "android.permission.READ_SMS" in requested &&
            "android.permission.SEND_SMS" in requested

        val reasons = mutableListOf<String>()
        var score = 0

        if (accessibility && overlay && canInstallPackages) {
            reasons.add("Accessibility + overlay + возможность установки APK")
            score += 9
        }
        if (accessibility && smsGroup && canInstallPackages) {
            reasons.add("Доступ к SMS + Accessibility + установка APK")
            score += 9
        }
        if (deviceAdmin && overlay && canInstallPackages) {
            reasons.add("Права администратора + overlay + установка APK")
            score += 8
        }
        if (accessibility && deviceAdmin && canInstallPackages) {
            reasons.add("Сочетание специальных возможностей, администратора и установки APK")
            score += 8
        }

        if (debuggable && score > 0) {
            reasons.add("Дополнительный фактор: приложение собрано в режиме отладки")
            score += 1
        }
        if (testOnly && score > 0) {
            reasons.add("Дополнительный фактор: APK помечен как тестовый")
            score += 1
        }

        val prediction = mlModel?.predict(requested)
        if (prediction != null) {
            when {
                prediction.aboveThreshold -> {
                    reasons.add(
                        "Локальная ML-модель: оценка ${prediction.scorePercent}/100 " +
                            "по разрешениям APK (порог ${prediction.thresholdPercent}/100). " +
                            "Это сигнал для ручной проверки, не доказательство вредоносности."
                    )
                    score = maxOf(score, ALERT_SCORE)
                }
                score >= ALERT_SCORE -> {
                    reasons.add(
                        "Локальная ML-модель: ${prediction.scorePercent}/100, ниже порога предупреждения."
                    )
                }
            }
        }

        return score to reasons.distinct()
    }

    private const val ALERT_SCORE = 8
}
