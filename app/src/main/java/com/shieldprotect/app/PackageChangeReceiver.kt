package com.shieldprotect.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Schedules a local scan after an app is installed or updated, but only when
 * the user has enabled automatic scanning in Shield Protect.
 */
class PackageChangeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        DevicePolicyUninstallProtection.sync(context)
        when (intent?.action) {
            Intent.ACTION_PACKAGE_ADDED,
            Intent.ACTION_PACKAGE_REPLACED -> {
                val preferences = context.getSharedPreferences(
                    ScheduledSecurityScanWorker.PREFS_NAME,
                    Context.MODE_PRIVATE
                )
                if (preferences.getBoolean("auto_scan_enabled", false)) {
                    ScanScheduler.runNow(context)
                }
            }
        }
    }
}
