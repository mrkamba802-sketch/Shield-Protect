package com.shieldprotect.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.widget.Toast

/**
 * Receives the result of an uninstall initiated by the user inside Shield Protect,
 * after the app PIN and a separate confirmation. Pending user action is reported
 * transparently and is never auto-launched or hidden.
 */
class PackageRemovalStatusReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val target = intent.getStringExtra(EXTRA_TARGET_PACKAGE)
            ?: intent.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME)
            ?: "приложение"
        val status = intent.getIntExtra(
            PackageInstaller.EXTRA_STATUS,
            PackageInstaller.STATUS_FAILURE
        )
        val detail = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()

        val message = when (status) {
            PackageInstaller.STATUS_SUCCESS ->
                "Shield Protect: приложение удалено — $target."
            PackageInstaller.STATUS_PENDING_USER_ACTION ->
                "Android требует дополнительного системного подтверждения для $target. Запрос не продолжен автоматически."
            else ->
                "Android не удалил $target (код $status)." +
                    if (detail.isBlank()) "" else " $detail"
        }

        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
        context.getSharedPreferences(
            AppLaunchLockPrefs.PREFS_NAME,
            Context.MODE_PRIVATE
        ).edit()
            .putString(KEY_LAST_RESULT, message)
            .putLong(KEY_LAST_RESULT_AT, System.currentTimeMillis())
            .apply()
    }

    companion object {
        const val ACTION_UNINSTALL_RESULT = "com.shieldprotect.app.action.UNINSTALL_RESULT"
        const val EXTRA_TARGET_PACKAGE = "target_package"
        private const val KEY_LAST_RESULT = "managed_uninstall_last_result"
        private const val KEY_LAST_RESULT_AT = "managed_uninstall_last_result_at"
    }
}
