package com.shieldprotect.app

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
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
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import kotlin.concurrent.thread

class MainActivity : Activity() {

    private lateinit var scanButton: Button
    private lateinit var apkButton: Button
    private lateinit var resultContainer: LinearLayout
    private lateinit var statusText: TextView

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
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Запрос установки APK",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Отображение поверх окон"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(6, 20, 38)
        window.navigationBarColor = Color.rgb(6, 20, 38)
        buildScreen()
    }

    private fun buildScreen() {
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(Color.rgb(6, 20, 38))
        }

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(28))
        }
        scroll.addView(page)

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        header.addView(logo, LinearLayout.LayoutParams(dp(76), dp(76)))

        val heading = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), 0, 0, 0)
        }
        heading.addView(text("Shield Protect", 25f, Color.WHITE, true))
        heading.addView(text("Локальная проверка безопасности", 13f, 0xFF9FB5CF.toInt()))
        header.addView(heading, LinearLayout.LayoutParams(0, -2, 1f))
        page.addView(header)

        page.addView(space(18))
        val privacyCard = card()
        privacyCard.addView(text("ВАШИ ДАННЫЕ ОСТАЮТСЯ НА УСТРОЙСТВЕ", 11f, 0xFF65D7B0.toInt(), true))
        privacyCard.addView(space(7))
        privacyCard.addView(text(
            "В этой версии нет сетевого разрешения. Выбранные APK анализируются локально, временная копия удаляется после проверки.",
            14f, 0xFFD4E1F0.toInt()
        ))
        page.addView(privacyCard)

        page.addView(space(18))
        page.addView(text("Проверка устройства", 19f, Color.WHITE, true))
        page.addView(space(9))

        scanButton = actionButton("Проверить установленные приложения", primary = true) {
            scanInstalledApps()
        }
        page.addView(scanButton, fullWidth())
        page.addView(space(10))

        apkButton = actionButton("Выбрать APK для проверки", primary = false) {
            chooseApk()
        }
        page.addView(apkButton, fullWidth())

        page.addView(space(16))
        val statusCard = card()
        statusCard.addView(text("СОСТОЯНИЕ", 11f, 0xFF83A9D1.toInt(), true))
        statusText = text("Проверка ещё не запускалась", 15f, Color.WHITE, true)
        statusCard.addView(space(6))
        statusCard.addView(statusText)
        page.addView(statusCard)

        page.addView(space(18))
        page.addView(text("Результаты", 19f, Color.WHITE, true))
        page.addView(space(8))
        resultContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        resultContainer.addView(messageCard(
            "Как это работает",
            "Сканер показывает приложения с чувствительными разрешениями и анализирует выбранный APK. Такие разрешения не доказывают, что приложение является вирусом."
        ))
        page.addView(resultContainer)

        page.addView(space(18))
        val limits = card()
        limits.addView(text("ВАЖНО ОГРАНИЧЕНИЕ ПЕРВОЙ ВЕРСИИ", 11f, 0xFFFFC078.toInt(), true))
        limits.addView(space(6))
        limits.addView(text(
            "Это базовый анализ разрешений и метаданных, а не полноценный антивирус. Здесь пока нет базы сигнатур вредоносных файлов, поведенческого мониторинга, проверки системных разделов и защиты в реальном времени. Не удаляйте приложения только по результату этой проверки.",
            13f, 0xFFB8C8DA.toInt()
        ))
        page.addView(limits)

        setContentView(scroll)
    }

    private fun scanInstalledApps() {
        setBusy(true)
        statusText.text = "Сканирование списка приложений…"

        thread(name = "installed-app-check") {
            val findings = mutableListOf<AppFinding>()
            var total = 0

            try {
                val apps: List<ApplicationInfo> =
                    packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
                total = apps.size

                for (app in apps) {
                    val packageInfo = try {
                        packageManager.getPackageInfo(app.packageName, PackageManager.GET_PERMISSIONS)
                    } catch (_: Exception) {
                        continue
                    }
                    val permissions = packageInfo.requestedPermissions ?: emptyArray()
                    val matches = permissions.mapNotNull { permission ->
                        sensitivePermissions[permission]
                    }.distinct()

                    if (matches.isNotEmpty()) {
                        val label = try {
                            packageManager.getApplicationLabel(app).toString()
                        } catch (_: Exception) {
                            app.packageName
                        }
                        findings += AppFinding(label, app.packageName, matches)
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    statusText.text = "Не удалось получить список приложений: " +
                        (e.message ?: "ошибка доступа")
                    setBusy(false)
                }
                return@thread
            }

            findings.sortByDescending { it.permissions.size }
            runOnUiThread {
                statusText.text = "Проверено приложений: " + total
                resultContainer.removeAllViews()
                resultContainer.addView(messageCard(
                    "Итог проверки",
                    "В списке найдено приложений с чувствительными разрешениями: " +
                        findings.size + ". Это не означает, что они вредоносные."
                ))

                if (findings.isEmpty()) {
                    resultContainer.addView(messageCard(
                        "Совпадений нет",
                        "Среди доступных приложений не найдено разрешений из списка этой базовой проверки."
                    ))
                } else {
                    findings.take(12).forEach { finding ->
                        val details = finding.permissions.joinToString(separator = " • ")
                        resultContainer.addView(messageCard(
                            finding.label,
                            details + "\n" + finding.packageName
                        ))
                    }
                    if (findings.size > 12) {
                        resultContainer.addView(messageCard(
                            "Остальные результаты",
                            "Ещё " + (findings.size - 12) +
                                " приложений имеют одно или несколько разрешений из списка."
                        ))
                    }
                }
                setBusy(false)
            }
        }
    }

    private fun chooseApk() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(intent, REQUEST_APK)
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
        statusText.text = "Анализ выбранного файла…"

        thread(name = "apk-file-check") {
            var tempFile: File? = null
            try {
                tempFile = File.createTempFile("shield-check-", ".apk", cacheDir)
                contentResolver.openInputStream(uri).use { input ->
                    requireNotNull(input) { "Не удалось открыть выбранный файл" }
                    FileOutputStream(tempFile).use { output -> input.copyTo(output) }
                }

                val hash = sha256(tempFile)
                val parsed = packageManager.getPackageArchiveInfo(
                    tempFile.absolutePath,
                    PackageManager.GET_PERMISSIONS
                )

                if (parsed == null) {
                    runOnUiThread {
                        statusText.text = "Файл не распознан как APK"
                        resultContainer.removeAllViews()
                        resultContainer.addView(messageCard(
                            "Не удалось прочитать APK",
                            "Выбери обычный Android APK-файл. Файл не был загружен в интернет."
                        ))
                        setBusy(false)
                    }
                } else {
                    val appInfo = parsed.applicationInfo
                    val appName = if (appInfo != null) {
                        appInfo.sourceDir = tempFile.absolutePath
                        appInfo.publicSourceDir = tempFile.absolutePath
                        try {
                            appInfo.loadLabel(packageManager).toString()
                        } catch (_: Exception) {
                            parsed.packageName ?: "Без названия"
                        }
                    } else {
                        parsed.packageName ?: "Без названия"
                    }
                    val permissions = parsed.requestedPermissions ?: emptyArray()
                    val matches = permissions.mapNotNull { permission ->
                        sensitivePermissions[permission]
                    }.distinct()
                    val packageName = parsed.packageName ?: "Неизвестный пакет"
                    val version = parsed.versionName ?: "не указана"

                    runOnUiThread {
                        statusText.text = "Анализ APK завершён"
                        resultContainer.removeAllViews()
                        resultContainer.addView(messageCard(
                            appName,
                            "Пакет: " + packageName + "\nВерсия: " + version +
                                "\n\nSHA-256:\n" + hash
                        ))
                        resultContainer.addView(messageCard(
                            "Чувствительные разрешения: " + matches.size,
                            if (matches.isEmpty()) {
                                "Разрешения из списка проверки не обнаружены. Это не доказывает безопасность файла."
                            } else {
                                matches.joinToString(separator = "\n") { "• " + it } +
                                    "\n\nЭти разрешения требуют проверки по назначению приложения, но сами по себе не доказывают вредоносность."
                            }
                        ))
                        setBusy(false)
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    statusText.text = "Не удалось завершить анализ"
                    resultContainer.removeAllViews()
                    resultContainer.addView(messageCard(
                        "Ошибка анализа",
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
        return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
    }

    private fun setBusy(busy: Boolean) {
        scanButton.isEnabled = !busy
        apkButton.isEnabled = !busy
        scanButton.alpha = if (busy) 0.55f else 1f
        apkButton.alpha = if (busy) 0.55f else 1f
    }

    private fun actionButton(label: String, primary: Boolean, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 15f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            minHeight = dp(54)
            background = rounded(
                if (primary) 0xFF087FC4.toInt() else 0xFF142B45.toInt(),
                0xFF2C83B8.toInt(),
                16
            )
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setOnClickListener { onClick() }
        }
    }

    private fun messageCard(title: String, body: String): LinearLayout {
        val box = card()
        box.addView(text(title, 15f, Color.WHITE, true))
        box.addView(space(6))
        box.addView(text(body, 13f, 0xFFB9C9DB.toInt()))
        return box
    }

    private fun card(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(15), dp(14), dp(15), dp(14))
            background = rounded(0xFF0D223A.toInt(), 0xFF1C3B59.toInt(), 16)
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
        val permissions: List<String>
    )

    companion object {
        private const val REQUEST_APK = 2041
    }
}
