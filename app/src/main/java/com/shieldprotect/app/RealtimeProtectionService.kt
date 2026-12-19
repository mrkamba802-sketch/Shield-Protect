package com.shieldprotect.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.DocumentsContract
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.Locale

/**
 * User-enabled monitor for a single folder explicitly selected through SAF.
 * It only inspects newly added APK files in that folder; it does not watch the
 * entire device or inspect private data belonging to other apps.
 */
class RealtimeProtectionService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    private var selectedTree: Uri? = null
    private var seeded = false
    private val seen = mutableMapOf<String, Long>()
    private var running = false

    private val pollTask = object : Runnable {
        override fun run() {
            if (!running) return
            inspectFolder()
            handler.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            running = false
            handler.removeCallbacks(pollTask)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val uriText = intent?.getStringExtra(EXTRA_TREE_URI)
            ?: getSharedPreferences(PREFS_NAME, MODE_PRIVATE).getString(KEY_MONITOR_URI, null)
        selectedTree = uriText?.let { Uri.parse(it) }

        if (selectedTree == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        startAsForeground()
        running = true
        handler.removeCallbacks(pollTask)
        handler.post(pollTask)
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        handler.removeCallbacks(pollTask)
        super.onDestroy()
    }

    private fun startAsForeground() {
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Shield Protect · защита включена")
            .setContentText("Отслеживаются новые APK в выбранной папке")
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setContentIntent(openAppPendingIntent())
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                FOREGROUND_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            @Suppress("DEPRECATION")
            startForeground(FOREGROUND_NOTIFICATION_ID, notification)
        }
    }

    private fun openAppPendingIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
        return PendingIntent.getActivity(this, 91, intent, flags)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Shield Protect · обнаружения",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Предупреждения о новых APK с выраженными рискованными признаками"
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun inspectFolder() {
        val tree = selectedTree ?: return
        try {
            val rootId = DocumentsContract.getTreeDocumentId(tree)
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, rootId)
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED,
                DocumentsContract.Document.COLUMN_MIME_TYPE
            )

            val changed = mutableListOf<MonitoredDocument>()
            contentResolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                while (cursor.moveToNext()) {
                    val docId = cursor.getStringOrNull(DocumentsContract.Document.COLUMN_DOCUMENT_ID) ?: continue
                    val name = cursor.getStringOrNull(DocumentsContract.Document.COLUMN_DISPLAY_NAME) ?: continue
                    val modified = cursor.getLongOrZero(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                    val mime = cursor.getStringOrNull(DocumentsContract.Document.COLUMN_MIME_TYPE) ?: ""

                    val previous = seen[docId]
                    if (previous == null) {
                        seen[docId] = modified
                        if (seeded && name.endsWith(".apk", ignoreCase = true)) {
                            changed.add(MonitoredDocument(docId, name, modified, mime))
                        }
                    } else if (modified > previous) {
                        seen[docId] = modified
                        if (name.endsWith(".apk", ignoreCase = true)) {
                            changed.add(MonitoredDocument(docId, name, modified, mime))
                        }
                    }
                }
            }

            if (!seeded) {
                seeded = true
                // The first pass establishes a baseline and does not alert on old downloads.
                return
            }

            changed.forEach { document ->
                val uri = DocumentsContract.buildDocumentUriUsingTree(tree, document.id)
                scanNewApk(uri, document.name)
            }
        } catch (_: Exception) {
            // Access may be revoked or a document provider may not support child queries.
            // Keep the foreground notification visible so the user knows monitoring is enabled,
            // but do not claim that files were checked.
        }
    }

    private fun scanNewApk(uri: Uri, displayName: String) {
        var temp: File? = null
        try {
            val tempFile = File.createTempFile("shield-realtime-", ".apk", cacheDir)
            temp = tempFile
            contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buffer = ByteArray(24 * 1024)
                    var copied = 0L
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        copied += count
                        if (copied > MAX_APK_BYTES) return
                        output.write(buffer, 0, count)
                    }
                }
            } ?: return

            val info = packageManager.getPackageArchiveInfo(
                tempFile.absolutePath,
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
            ) ?: return

            val requested = info.requestedPermissions?.toSet() ?: emptySet()
            val services = info.services ?: emptyArray()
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
            val debuggable = info.applicationInfo?.let {
                (it.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
            } ?: false
            val testOnly = info.applicationInfo?.let {
                (it.flags and android.content.pm.ApplicationInfo.FLAG_TEST_ONLY) != 0
            } ?: false

            var score = 0
            if (accessibility && overlay && canInstallPackages) score += 9
            if (accessibility && smsGroup && canInstallPackages) score += 8
            if (deviceAdmin && canInstallPackages && overlay) score += 7
            if (debuggable) score += 2
            if (testOnly) score += 1

            val mlPrediction = PermissionMlModel.get(this)?.predict(requested)
            if (mlPrediction?.aboveThreshold == true) {
                score = maxOf(score, ALERT_SCORE)
            }

            val hash = sha256(tempFile)
            val knownThreat = ThreatIntelStore(noBackupFilesDir).findIndicator(hash)
            if (knownThreat != null) score = 100

            if (score >= ALERT_SCORE) {
                val mlDetails = mlPrediction?.let {
                    "Оценка локальной ML-модели по разрешениям: ${it.scorePercent}/100 " +
                        "(порог ${it.thresholdPercent}/100). Этот балл не подтверждает наличие вируса. "
                } ?: "ML-модель не смогла оценить этот APK. "
                val threatDetails = knownThreat?.let {
                    "Совпадение с локальной базой MalwareBazaar: " +
                        it.signature.ifBlank { "семейство не указано" } + ". "
                }.orEmpty()
                val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
                val notification = Notification.Builder(this, CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.ic_dialog_alert)
                    .setContentTitle("Shield Protect · подозрительный APK")
                    .setContentText("$displayName: обнаружено несколько рискованных признаков")
                    .setStyle(Notification.BigTextStyle().bigText(
                        "Файл $displayName содержит рискованные признаки. " +
                            "Это не подтверждённое обнаружение вируса. " + threatDetails + mlDetails +
                            "Не устанавливай файл, пока не проверишь его источник и назначение."
                    ))
                    .setAutoCancel(true)
                    .setContentIntent(openAppPendingIntent())
                    .build()
                manager.notify((System.currentTimeMillis() % Int.MAX_VALUE).toInt(), notification)
            }
        } catch (_: Exception) {
            // A file that cannot be read is not treated as malware.
        } finally {
            temp?.delete()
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
        return digest.digest().joinToString("") { b -> "%02X".format(b) }
    }

    private fun Cursor.getStringOrNull(column: String): String? {
        val index = getColumnIndex(column)
        return if (index >= 0 && !isNull(index)) getString(index) else null
    }

    private fun Cursor.getLongOrZero(column: String): Long {
        val index = getColumnIndex(column)
        return if (index >= 0 && !isNull(index)) getLong(index) else 0L
    }

    private data class MonitoredDocument(
        val id: String,
        val name: String,
        val modified: Long,
        val mime: String
    )

    companion object {
        const val ACTION_START = "com.shieldprotect.action.START_MONITOR"
        const val ACTION_STOP = "com.shieldprotect.action.STOP_MONITOR"
        const val EXTRA_TREE_URI = "tree_uri"
        const val PREFS_NAME = "shield_local_data"
        const val KEY_MONITOR_URI = "monitor_tree_uri"
        const val CHANNEL_ID = "shield_monitor_alerts"
        private const val FOREGROUND_NOTIFICATION_ID = 4301
        private const val POLL_INTERVAL_MS = 8_000L
        private const val MAX_APK_BYTES = 150L * 1024L * 1024L
        private const val ALERT_SCORE = 8
    }
}
