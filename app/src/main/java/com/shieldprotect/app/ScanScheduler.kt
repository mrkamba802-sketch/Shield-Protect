package com.shieldprotect.app

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

object ScanScheduler {

    private const val PERIODIC_WORK_NAME = "shield-periodic-security-scan"
    private const val MANUAL_WORK_NAME = "shield-manual-security-scan"
    private const val STORAGE_PERIODIC_WORK_NAME = "shield-periodic-storage-scan"
    private const val STORAGE_MANUAL_WORK_NAME = "shield-manual-storage-scan"
    private const val PERIOD_HOURS = 6L
    private const val STORAGE_PERIOD_HOURS = 24L

    private fun constraints(): Constraints = Constraints.Builder()
        .setRequiredNetworkType(NetworkType.NOT_REQUIRED)
        .setRequiresBatteryNotLow(true)
        .build()

    fun enable(context: Context) {
        val workManager = WorkManager.getInstance(context.applicationContext)
        val appScan = PeriodicWorkRequestBuilder<ScheduledSecurityScanWorker>(
            PERIOD_HOURS,
            TimeUnit.HOURS
        ).setConstraints(constraints()).build()

        val storageScan = PeriodicWorkRequestBuilder<SharedStorageScanWorker>(
            STORAGE_PERIOD_HOURS,
            TimeUnit.HOURS
        ).setConstraints(constraints()).build()

        workManager.enqueueUniquePeriodicWork(
            PERIODIC_WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            appScan
        )
        workManager.enqueueUniquePeriodicWork(
            STORAGE_PERIODIC_WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            storageScan
        )
    }

    fun disable(context: Context) {
        WorkManager.getInstance(context.applicationContext).apply {
            cancelUniqueWork(PERIODIC_WORK_NAME)
            cancelUniqueWork(MANUAL_WORK_NAME)
            cancelUniqueWork(STORAGE_PERIODIC_WORK_NAME)
            cancelUniqueWork(STORAGE_MANUAL_WORK_NAME)
        }
    }

    fun runNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<ScheduledSecurityScanWorker>().build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            MANUAL_WORK_NAME,
            ExistingWorkPolicy.REPLACE,
            request
        )
    }

    fun scanSharedStorageNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<SharedStorageScanWorker>().build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            STORAGE_MANUAL_WORK_NAME,
            ExistingWorkPolicy.REPLACE,
            request
        )
    }
}
