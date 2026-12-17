package com.shieldprotect.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Schedules a local scan after another application is installed or updated.
 * The receiver does not inspect the package or start a foreground service.
 */
class PackageChangeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_PACKAGE_ADDED,
            Intent.ACTION_PACKAGE_REPLACED -> ScanScheduler.runNow(context)
        }
    }
}
