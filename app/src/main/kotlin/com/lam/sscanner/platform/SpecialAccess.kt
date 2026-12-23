package com.lam.sscanner.platform

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import android.view.accessibility.AccessibilityManager
import androidx.core.app.NotificationManagerCompat
import com.lam.sscanner.data.repo.AccessSnapshot
import com.lam.sscanner.data.repo.Power

/**
 * Reads which apps hold the special powers scammers want. Uses only public Android calls and the permissions LaM-SScanner
 * already has; anything Android refuses to say falls back to the apps that ask for the power.
 */
class SpecialAccess(private val ctx: Context) {

    fun read(apps: List<InstalledApp>): AccessSnapshot = AccessSnapshot(
        accessibility = Power(runCatching { accessibilityOn() }.getOrNull(), declaring("android.accessibilityservice.AccessibilityService")),
        deviceAdmin = Power(runCatching { adminsOn() }.getOrNull(), declaringReceiver(android.app.admin.DeviceAdminReceiver.ACTION_DEVICE_ADMIN_ENABLED)),
        notifications = Power(runCatching { NotificationManagerCompat.getEnabledListenerPackages(ctx).toSet() }.getOrNull(),
            declaring("android.service.notification.NotificationListenerService")),
        defaultSms = runCatching { Telephony.Sms.getDefaultSmsPackage(ctx) }.getOrNull(),
        overlay = byAppOp(apps, AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, "android.permission.SYSTEM_ALERT_WINDOW"),
        installOthers = byAppOp(apps, "android:request_install_packages", "android.permission.REQUEST_INSTALL_PACKAGES"),
    )

    private fun accessibilityOn(): Set<String> {
        val am = ctx.getSystemService(AccessibilityManager::class.java)
        val fromManager = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
        val fromSettings = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
            .split(':').mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
        return (fromManager + fromSettings).toSet()
    }

    private fun adminsOn(): Set<String> =
        ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName }.toSet()

    @Suppress("DEPRECATION")
    private fun declaring(action: String): Set<String> = runCatching {
        ctx.packageManager.queryIntentServices(Intent(action), 0).mapNotNull { it.serviceInfo?.packageName }.toSet()
    }.getOrDefault(emptySet())

    @Suppress("DEPRECATION")
    private fun declaringReceiver(action: String): Set<String> = runCatching {
        ctx.packageManager.queryBroadcastReceivers(Intent(action), 0).mapNotNull { it.activityInfo?.packageName }.toSet()
    }.getOrDefault(emptySet())

    /**
     * Apps whose app-op is switched on. If Android won't answer for any app, granted is null and the apps that request
     * [permission] are listed instead.
     */
    private fun byAppOp(apps: List<InstalledApp>, op: String, permission: String): Power {
        val asks = apps.filter { permission in it.requestedPermissions }
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        var answered = 0
        val on = asks.filter { a -> a.uid >= 0 && run {
            val mode = runCatching {
                if (Build.VERSION.SDK_INT >= 29) ops.unsafeCheckOpNoThrow(op, a.uid, a.packageName)
                else @Suppress("DEPRECATION") ops.checkOpNoThrow(op, a.uid, a.packageName)
            }.getOrNull()
            if (mode != null) answered++
            mode == AppOpsManager.MODE_ALLOWED }
        }.map { it.packageName }.toSet()
        return Power(if (asks.isNotEmpty() && answered == 0) null else on, asks.map { it.packageName }.toSet())
    }
}
