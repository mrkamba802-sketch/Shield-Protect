package com.shieldprotect.app

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import kotlin.concurrent.thread

class MainActivity : Activity() {

    private lateinit var scanButton: Button
    private lateinit var apkButton: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var statusText: TextView
    private lateinit var totalAppsValue: TextView
    private lateinit var attentionAppsValue: TextView
    private lateinit var resultContainer: LinearLayout

    private val sensitivePermissions = linkedMapOf(
        "android.permission.READ_SMS" to "Чтение SMS",
        "android.permission.RECEIVE_SMS" to "Получение SMS",
        "android.permission.SEND_SMS" to "Отправка SMS",
        "android.permission.READ_CALL_LOG" to "Чтение журнала звонков",
        "android.permission.WRITE_CALL_LOG" to "Изменение журнала звонков",
        "android.permission.READ_CONTACTS" to "Чтение контактов",
        "android.permission.WRITE_CONTACTS" to "Изменение контактов",
        "android.permission.RECORD_AUDIO" to "Микрофон",
        "android.permission.CAMERA" to "Камера",
        "android.permission.ACCESS_FINE_LOCATION" to "Точная геолокация",
        "android.permission.ACCESS_COARSE_LOCATION" to "Приблизительная геолокация",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Геолокация в фоне",
        "android.permission.READ_PHONE_STATE" to "Состояние телефона",
        "android.permission.READ_EXTERNAL_STORAGE" to "Чтение общего хранилища",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Управление файлами",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Установка других APK",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Окна поверх других приложений"
    )

    private val trustedInstallers = setOf(
        "com.huawei.appmarket",
        "com.android.vending",
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.huawei.packageinstaller",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(5, 16, 31)
        window.navigationBarColor = Color.rgb(5, 16, 31)
        buildScreen()
    }

    private fun buildScreen() {
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(0xFF07172B.toInt())
            clipToPadding = false
        }

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(30))
        }
        scroll.addView(page)

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Значок Shield Protect"
        }
        header.addView(logo, LinearLayout.LayoutParams(dp(64), dp(64)))

        val titleColumn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(13), 0, 0, 0)
        }
        titleColumn.addView(text("Shield Protect", 23f, Color.WHITE, true))
        titleColumn.addView(text("Личный центр безопасности", 13f, 0xFFA8BCD3.toInt()))
        header.addView(titleColumn, LinearLayout.LayoutParams(0, -2, 1f))

        val versionTag = TextView(this).apply {
            text = "v1.1"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(0xFF82DCC0.toInt())
            setPadding(dp(10), dp(7), dp(10), dp(7))
            background = rounded(0xFF12352F.toInt(), 0xFF1F6859.toInt(), 30)
        }
        header.addView(versionTag)
        page.addView(header)

        page.addView(space(20))
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF0D3A68.toInt(), 0xFF102746.toInt(), 0xFF0D203A.toInt())
            ).apply {
                cornerRadius = dp(22).toFloat()
                setStroke(dp(1), 0xFF27669A.toInt())
            }
        }

        val heroTop = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        heroTop.addView(text("ЛОКАЛЬНЫЙ РЕЖИМ", 11f, 0xFF8EE6C7.toInt(), true),
            LinearLayout.LayoutParams(0, -2, 1f))
        heroTop.addView(text("🛡️", 26f, Color.WHITE))
        hero.addView(heroTop)
        hero.addView(space(12))
        hero.addView(text("Проверь безопасность устройства", 21f, Color.WHITE, true))
        hero.addView(space(7))
        hero.addView(text(
            "Найди приложения, которым стоит уделить внимание, и проверь APK перед установкой.",
            14f, 0xFFD0DFEF.toInt()
        ))
        hero.addView(space(15))
        val localPill = TextView(this).apply {
            text = "🔒  Данные анализа не отправляются в интернет"
            textSize = 12f
            setTextColor(0xFFBDEBDD.toInt())
            setPadding(dp(11), dp(9), dp(11), dp(9))
            background = rounded(0x332D8D79, 0x664AC7A8, 30)
        }
        hero.addView(localPill)
        page.addView(hero)

        page.addView(space(17))
        val stats = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val totalCard = statCard("ПРИЛОЖЕНИЙ", "—", "На устройстве")
        totalAppsValue = totalCard.second
        val attentionCard = statCard("ТРЕБУЮТ ПРОВЕРКИ", "—", "Не диагноз вируса")
        attentionAppsValue = attentionCard.second
        stats.addView(totalCard.first, LinearLayout.LayoutParams(0, -2, 1f).apply {
            rightMargin = dp(6)
        })
        stats.addView(attentionCard.first, LinearLayout.LayoutParams(0, -2, 1f).apply {
            leftMargin = dp(6)
        })
        page.addView(stats)

        page.addView(space(22))
        page.addView(text("Инструменты", 19f, Color.WHITE, true))
        page.addView(space(10))

        scanButton = actionButton("⌕   Проверить установленные приложения", true) {
            scanInstalledApps()
        }
        page.addView(scanButton, fullWidth())
        page.addView(space(9))

        apkButton = actionButton("▣   Проверить APK-файл", false) {
            chooseApk()
        }
        page.addView(apkButton, fullWidth())

        page.addView(space(14))
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            visibility = View.GONE
            progressTintList = android.content.res.ColorStateList.valueOf(0xFF43B8F4.toInt())
        }
        page.addView(progressBar, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(4)
        ))

        page.addView(space(12))
        val status = card()
        status.addView(text("СОСТОЯНИЕ ПРОВЕРКИ", 10f, 0xFF88A9C9.toInt(), true))
        status.addView(space(6))
        statusText = text("Проверка ещё не запускалась", 14f, Color.WHITE, true)
        status.addView(statusText)
        page.addView(status)

        page.addView(space(20))
        page.addView(text("Результаты", 19f, Color.WHITE, true))
        page.addView(space(9))
        resultContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        resultContainer.addView(messageCard(
            "Начни с проверки устройства",
            "Нажми «Проверить установленные приложения». Shield Protect оценит разрешения и источник установки. Результаты — подсказки для ручной проверки, а не утверждение, что приложение заражено."
        ))
        page.addView(resultContainer)

        page.addView(space(18))
        val privacy = card()
        privacy.addView(text("ПРИВАТНОСТЬ И ОГРАНИЧЕНИЯ", 10f, 0xFF8EE6C7.toInt(), true))
        privacy.addView(space(7))
        privacy.addView(text(
            "Приложение не запрашивает доступ к интернету. Анализ выполняется на телефоне. Android не разрешает обычным приложениям проверять закрытые данные других приложений, поэтому этот инструмент не заменяет системную защиту и не обещает обнаружить все угрозы.",
            12f, 0xFFB8C9DC.toInt()
        ))
        page.addView(privacy)

        setContentView(scroll)
    }

    private fun statCard(label: String, initial: String, footer: String): Pair<LinearLayout, TextView> {
        val box = card()
        box.addView(text(label, 9.5f, 0xFF8FAAC6.toInt(), true))
        box.addView(space(6))
        val value = text(initial, 25f, Color.WHITE, true)
        box.addView(value)
        box.addView(space(3))
        box.addView(text(footer, 11f, 0xFF9FB5CB.toInt()))
        return Pair(box, value)
    }

    private fun scanInstalledApps() {
        setBusy(true)
        statusText.text = "Проверяю установленные приложения…"

        thread(name = "shield-app-audit") {
            val findings = mutableListOf<AppFinding>()
            var total = 0

            try {
                val apps = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
                total = apps.size

                for (app in apps) {
                    if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) continue

                    val info = try {
                        packageManager.getPackageInfo(
                            app.packageName,
                            PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
                        )
                    } catch (_: Exception) {
                        continue
                    }

                    val finding = evaluateApp(info, app)
                    if (finding != null) findings.add(finding)
                }
            } catch (e: Exception) {
                runOnUiThread {
                    statusText.text = "Не удалось получить список приложений"
                    resultContainer.removeAllViews()
                    resultContainer.addView(messageCard(
                        "Ошибка доступа",
                        e.message ?: "Android не предоставил список приложений. Проверь разрешения и повтори попытку."
                    ))
                    setBusy(false)
                }
                return@thread
            }

            findings.sortByDescending { it.score }
            runOnUiThread {
                totalAppsValue.text = total.toString()
                attentionAppsValue.text = findings.size.toString()
                statusText.text = "Проверка завершена · просмотрено приложений: " + total
                resultContainer.removeAllViews()

                if (findings.isEmpty()) {
                    resultContainer.addView(messageCard(
                        "В этой проверке нет замечаний",
                        "Это не является гарантией отсутствия вредоносного ПО. Проверка оценивает только доступные сведения о приложениях."
                    ))
                } else {
                    resultContainer.addView(messageCard(
                        "Найдено пунктов для проверки: " + findings.size,
                        "Это не список подтверждённых вирусов. Проверь назначение каждого приложения и его разрешения."
                    ))
                    findings.take(25).forEach { finding ->
                        resultContainer.addView(appFindingCard(finding))
                    }
                    if (findings.size > 25) {
                        resultContainer.addView(messageCard(
                            "Остальные результаты",
                            "Ещё " + (findings.size - 25) + " приложений имеют признаки, которые стоит просмотреть."
                        ))
                    }
                }
                setBusy(false)
            }
        }
    }

    private fun evaluateApp(info: PackageInfo, app: ApplicationInfo): AppFinding? {
        val reasons = mutableListOf<String>()
        val requested = info.requestedPermissions?.toSet() ?: emptySet()
        val sensitive = requested.mapNotNull { sensitivePermissions[it] }.distinct()

        if (sensitive.isNotEmpty()) {
            reasons.add("Чувствительные разрешения: " + sensitive.joinToString(", "))
        }

        val services = info.services ?: emptyArray()
        if (services.any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }) {
            reasons.add("Содержит службу специальных возможностей")
        }
        if (services.any { it.permission == "android.permission.BIND_DEVICE_ADMIN" }) {
            reasons.add("Содержит службу администратора устройства")
        }
        if (app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            reasons.add("Приложение собрано в режиме отладки")
        }
        if (app.flags and ApplicationInfo.FLAG_TEST_ONLY != 0) {
            reasons.add("Приложение помечено как тестовое")
        }

        var installerName: String? = null
        try {
            val source = packageManager.getInstallSourceInfo(app.packageName)
            installerName = source.installingPackageName ?: source.initiatingPackageName
        } catch (_: Exception) {
            // Some system and restored packages do not expose an installer.
        }

        if (installerName.isNullOrBlank()) {
            reasons.add("Источник установки не определён")
        } else if (installerName !in trustedInstallers) {
            reasons.add("Установлено не из известного магазина")
        }

        if (reasons.isEmpty()) return null

        var score = 0
        if (sensitive.isNotEmpty()) score += 1 + (sensitive.size / 3)
        if (services.any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }) score += 3
        if (services.any { it.permission == "android.permission.BIND_DEVICE_ADMIN" }) score += 3
        if ("android.permission.REQUEST_INSTALL_PACKAGES" in requested) score += 2
        if ("android.permission.SYSTEM_ALERT_WINDOW" in requested) score += 2
        if (app.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) score += 2
        if (app.flags and ApplicationInfo.FLAG_TEST_ONLY != 0) score += 1
        if (installerName.isNullOrBlank() || installerName !in trustedInstallers) score += 1

        val label = try {
            packageManager.getApplicationLabel(app).toString()
        } catch (_: Exception) {
            app.packageName
        }
        return AppFinding(label, app.packageName, reasons, score)
    }

    private fun appFindingCard(finding: AppFinding): LinearLayout {
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val name = text(finding.label, 15f, Color.WHITE, true)
        header.addView(name, LinearLayout.LayoutParams(0, -2, 1f))
        val level = TextView(this).apply {
            text = if (finding.score >= 5) "ПРОВЕРИТЬ" else "ВНИМАНИЕ"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (finding.score >= 5) 0xFFFFC078.toInt() else 0xFF8CCBFF.toInt())
            setPadding(dp(8), dp(5), dp(8), dp(5))
            background = rounded(0xFF18324C.toInt(), 0xFF345D7C.toInt(), 20)
        }
        header.addView(level)
        box.addView(header)
        box.addView(space(5))
        box.addView(text(finding.packageName, 10.5f, 0xFF8EAAC5.toInt()))
        box.addView(space(8))
        finding.reasons.forEach { reason ->
            box.addView(text("•  " + reason, 12f, 0xFFD2DFEC.toInt()))
            box.addView(space(3))
        }
        box.addView(space(6))
        val open = smallButton("Открыть настройки приложения") {
            try {
                val intent = Intent(
                    android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + finding.packageName)
                )
                startActivity(intent)
            } catch (_: Exception) {
                statusText.text = "Не удалось открыть настройки приложения"
            }
        }
        box.addView(open, fullWidth())
        return box
    }

    private fun chooseApk() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/vnd.android.package-archive"
        }
        try {
            startActivityForResult(intent, REQUEST_APK)
        } catch (_: Exception) {
            val fallback = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            }
            startActivityForResult(fallback, REQUEST_APK)
        }
    }

    @Deprecated("Uses the platform document picker for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_APK && resultCode == RESULT_OK) {
            data?.data?.let(::inspectApk)
        }
    }

    private fun inspectApk(uri: Uri) {
        setBusy(true)
        statusText.text = "Анализирую выбранный APK…"

        thread(name = "shield-apk-audit") {
            var tempFile: File? = null
            try {
                tempFile = File.createTempFile("shield-audit-", ".apk", cacheDir)
                val input = contentResolver.openInputStream(uri)
                    ?: throw IllegalArgumentException("Не удалось открыть выбранный файл")
                input.use { source ->
                    FileOutputStream(tempFile).use { output ->
                        val buffer = ByteArray(32 * 1024)
                        var total = 0L
                        while (true) {
                            val count = source.read(buffer)
                            if (count < 0) break
                            total += count
                            require(total <= MAX_APK_BYTES) { "Файл больше 150 МБ. Выбери APK меньшего размера." }
                            output.write(buffer, 0, count)
                        }
                    }
                }

                val hash = sha256(tempFile)
                val parseFlags = PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_ACTIVITIES or
                    PackageManager.GET_RECEIVERS or
                    PackageManager.GET_PROVIDERS or
                    PackageManager.GET_SIGNING_CERTIFICATES

                val parsed = packageManager.getPackageArchiveInfo(tempFile.absolutePath, parseFlags)
                    ?: throw IllegalArgumentException("Файл не распознан как корректный APK")

                val appInfo = parsed.applicationInfo
                val label = if (appInfo != null) {
                    appInfo.sourceDir = tempFile.absolutePath
                    appInfo.publicSourceDir = tempFile.absolutePath
                    try { appInfo.loadLabel(packageManager).toString() } catch (_: Exception) {
                        parsed.packageName ?: "Без названия"
                    }
                } else parsed.packageName ?: "Без названия"

                val requested = parsed.requestedPermissions?.toSet() ?: emptySet()
                val sensitive = requested.mapNotNull { sensitivePermissions[it] }.distinct()
                val services = parsed.services ?: emptyArray()
                val hasAccessibility = services.any {
                    it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
                }
                val hasAdmin = services.any {
                    it.permission == "android.permission.BIND_DEVICE_ADMIN"
                }

                val signerDigests = try {
                    val signingInfo = parsed.signingInfo
                    val signatures = if (signingInfo == null) emptyArray()
                    else if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners
                    else signingInfo.signingCertificateHistory
                    signatures.map { signature ->
                        MessageDigest.getInstance("SHA-256")
                            .digest(signature.toByteArray())
                            .joinToString("") { byte -> "%02X".format(byte) }
                    }.distinct()
                } catch (_: Exception) {
                    emptyList()
                }

                val notes = mutableListOf<String>()
                if (sensitive.isNotEmpty()) notes.add("Чувствительные разрешения: " + sensitive.joinToString(", "))
                if (hasAccessibility) notes.add("Объявлена служба специальных возможностей")
                if (hasAdmin) notes.add("Объявлена служба администратора устройства")
                if ("android.permission.REQUEST_INSTALL_PACKAGES" in requested) {
                    notes.add("Может запрашивать установку других APK")
                }
                if ("android.permission.SYSTEM_ALERT_WINDOW" in requested) {
                    notes.add("Запрашивает отображение окон поверх других приложений")
                }
                if (appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                    notes.add("APK помечен как отладочный")
                }
                if (appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_TEST_ONLY) != 0) {
                    notes.add("APK помечен как тестовый")
                }
                if (signerDigests.isEmpty()) notes.add("Не удалось получить сертификат подписи APK")

                val report = ApkReport(
                    label = label,
                    packageName = parsed.packageName ?: "Неизвестный пакет",
                    version = parsed.versionName ?: "не указана",
                    sha256 = hash,
                    signers = signerDigests,
                    permissions = sensitive,
                    notes = notes
                )

                runOnUiThread {
                    statusText.text = "Анализ APK завершён"
                    resultContainer.removeAllViews()
                    resultContainer.addView(messageCard(
                        report.label,
                        "Пакет: " + report.packageName + "\nВерсия: " + report.version
                    ))
                    resultContainer.addView(messageCard("SHA-256 файла", report.sha256))
                    resultContainer.addView(messageCard(
                        "Сертификат подписи",
                        if (report.signers.isEmpty()) "Сведения о сертификате недоступны"
                        else report.signers.joinToString("\n\n")
                    ))
                    resultContainer.addView(messageCard(
                        "Что обнаружено",
                        if (report.notes.isEmpty()) {
                            "В выбранном APK не обнаружены признаки из списка базовой проверки. Это не гарантирует безопасность файла."
                        } else {
                            report.notes.joinToString("\n") { "•  " + it } +
                                "\n\nЭто индикаторы для ручной оценки, а не подтверждение вредоносности."
                        }
                    ))
                    setBusy(false)
                }
            } catch (e: Exception) {
                runOnUiThread {
                    statusText.text = "Анализ APK не завершён"
                    resultContainer.removeAllViews()
                    resultContainer.addView(messageCard(
                        "Не удалось проверить файл",
                        e.message ?: "Файл недоступен или имеет неподдерживаемый формат."
                    ))
                    setBusy(false)
                }
            } finally {
                tempFile?.delete()
            }
        }
    }

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(16 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { byte -> "%02X".format(byte) }
    }

    private fun setBusy(busy: Boolean) {
        scanButton.isEnabled = !busy
        apkButton.isEnabled = !busy
        scanButton.alpha = if (busy) 0.55f else 1f
        apkButton.alpha = if (busy) 0.55f else 1f
        progressBar.visibility = if (busy) View.VISIBLE else View.GONE
    }

    private fun actionButton(label: String, primary: Boolean, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            minHeight = dp(55)
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                if (primary) intArrayOf(0xFF087FC4.toInt(), 0xFF075A9D.toInt())
                else intArrayOf(0xFF183B5D.toInt(), 0xFF102A46.toInt())
            ).apply {
                cornerRadius = dp(15).toFloat()
                setStroke(dp(1), if (primary) 0xFF35A7E6.toInt() else 0xFF315574.toInt())
            }
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setOnClickListener { onClick() }
        }
    }

    private fun smallButton(label: String, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 11f
            setTextColor(0xFFBBDCF4.toInt())
            minHeight = dp(42)
            background = rounded(0xFF142E49.toInt(), 0xFF315574.toInt(), 12)
            setOnClickListener { onClick() }
        }
    }

    private fun messageCard(title: String, body: String): LinearLayout {
        val box = card()
        box.addView(text(title, 14f, Color.WHITE, true))
        box.addView(space(6))
        box.addView(text(body, 12f, 0xFFB8C9DC.toInt()))
        return box
    }

    private fun card(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(15), dp(14), dp(15), dp(14))
            background = rounded(0xFF0D223A.toInt(), 0xFF1E3D5A.toInt(), 17)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
    }

    private fun text(
        value: String,
        size: Float,
        color: Int,
        bold: Boolean = false
    ): TextView {
        return TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setLineSpacing(dp(2).toFloat(), 1f)
        }
    }

    private fun rounded(fill: Int, stroke: Int, radiusDp: Int): GradientDrawable {
        return GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(dp(1), stroke)
        }
    }

    private fun space(heightDp: Int): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(heightDp))
    }

    private fun fullWidth(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    private data class AppFinding(
        val label: String,
        val packageName: String,
        val reasons: List<String>,
        val score: Int
    )

    private data class ApkReport(
        val label: String,
        val packageName: String,
        val version: String,
        val sha256: String,
        val signers: List<String>,
        val permissions: List<String>,
        val notes: List<String>
    )

    companion object {
        private const val REQUEST_APK = 2041
        private const val MAX_APK_BYTES = 150L * 1024L * 1024L
    }
}
