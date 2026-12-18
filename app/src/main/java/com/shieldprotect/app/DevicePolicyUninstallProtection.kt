package com.shieldprotect.app

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context

/**
 * Admin receiver used when this app is enrolled as a Device Owner or Profile Owner.
 * Merely enabling it as a normal device administrator does not grant uninstall-block
 * authority; the DPM APIs below are guarded by the ownership checks.
 */
class ShieldDeviceAdminReceiver : DeviceAdminReceiver()

internal object DevicePolicyUninstallProtection {
    private const val KEY_POLICY_BLOCKED_PACKAGES = "device_policy_blocked_packages"



    data class ReleaseResult(
        val released: Boolean,
        val message: String
    )

    /**
     * User-initiated escape hatch, called only after Shield Protect's own PIN
     * and a separate confirmation dialog. Android documents clearDeviceOwnerApp
     * as test-only/deprecated; this is best-effort and must never wipe device data.
     */
    @Suppress("DEPRECATION")
    fun releaseDeviceOwnerForUninstall(context: Context): ReleaseResult {
        val manager = context.getSystemService(Context.DEVICE_POLICY_SERVICE)
            as? DevicePolicyManager
            ?: return ReleaseResult(false, "Служба управления устройством недоступна.")

        if (!manager.isDeviceOwnerApp(context.packageName)) {
            return ReleaseResult(false, "Shield Protect не зарегистрирован как Device Owner.")
        }

        val admin = ComponentName(context, ShieldDeviceAdminReceiver::class.java)
        val preferences = context.getSharedPreferences(
            AppLaunchLockPrefs.PREFS_NAME,
            Context.MODE_PRIVATE
        )
        val previouslyBlocked = preferences.getStringSet(
            KEY_POLICY_BLOCKED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()

        val failedTargets = mutableSetOf<String>()
        previouslyBlocked.forEach { target ->
            try {
                manager.setUninstallBlocked(admin, target, false)
            } catch (_: Exception) {
                failedTargets.add(target)
            }
        }

        if (failedTargets.isNotEmpty()) {
            preferences.edit()
                .putStringSet(KEY_POLICY_BLOCKED_PACKAGES, failedTargets)
                .apply()
            return ReleaseResult(
                false,
                "Не удалось снять системный запрет для всех выбранных приложений. " +
                    "Управление не отключено; попробуй позже или обратись к администратору устройства."
            )
        }

        try {
            // Deprecated by Android and documented for testing only. This does
            // not factory-reset the device; Android may retain some policies.
            manager.clearDeviceOwnerApp(context.packageName)
        } catch (error: Exception) {
            return ReleaseResult(
                false,
                "Android не разрешил освободить устройство: " +
                    (error.message ?: error.javaClass.simpleName)
            )
        }

        val released = !manager.isDeviceOwnerApp(context.packageName)
        if (released) {
            preferences.edit().remove(KEY_POLICY_BLOCKED_PACKAGES).apply()
            return ReleaseResult(
                true,
                "Роль Device Owner снята. Можно перейти к системному удалению Shield Protect."
            )
        }

        return ReleaseResult(
            false,
            "Android не подтвердил снятие Device Owner. Shield Protect остался установлен и управляет устройством."
        )
    }

    data class SyncResult(
        val isDeviceOwner: Boolean,
        val isProfileOwner: Boolean,
        val appliedCount: Int,
        val failedCount: Int
    ) {
        val isManaged: Boolean
            get() = isDeviceOwner || isProfileOwner
    }

    fun sync(context: Context): SyncResult {
        val manager = context.getSystemService(Context.DEVICE_POLICY_SERVICE)
            as? DevicePolicyManager
            ?: return SyncResult(false, false, 0, 0)

        val deviceOwner = manager.isDeviceOwnerApp(context.packageName)
        val profileOwner = manager.isProfileOwnerApp(context.packageName)
        if (!deviceOwner && !profileOwner) {
            // Accessibility overlays remain only a best-effort fallback on ordinary devices.
            return SyncResult(false, false, 0, 0)
        }

        val admin = ComponentName(context, ShieldDeviceAdminReceiver::class.java)
        val preferences = context.getSharedPreferences(
            AppLaunchLockPrefs.PREFS_NAME,
            Context.MODE_PRIVATE
        )
        val desired = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()
        val previouslyBlocked = preferences.getStringSet(
            KEY_POLICY_BLOCKED_PACKAGES,
            emptySet()
        )?.toMutableSet() ?: mutableSetOf()

        var applied = 0
        var failed = 0

        // Remove only policies previously managed by Shield Protect and no longer selected.
        (previouslyBlocked - desired).forEach { target ->
            try {
                manager.setUninstallBlocked(admin, target, false)
                previouslyBlocked.remove(target)
            } catch (_: Exception) {
                failed++
            }
        }

        desired.forEach { target ->
            try {
                manager.setUninstallBlocked(admin, target, true)
                previouslyBlocked.add(target)
                applied++
            } catch (_: Exception) {
                failed++
            }
        }

        preferences.edit()
            .putStringSet(KEY_POLICY_BLOCKED_PACKAGES, previouslyBlocked.toSet())
            .apply()

        return SyncResult(deviceOwner, profileOwner, applied, failed)
    }
}
