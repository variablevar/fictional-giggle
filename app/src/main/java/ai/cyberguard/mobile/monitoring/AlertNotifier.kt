package ai.cyberguard.mobile.monitoring

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import ai.cyberguard.mobile.data.SecurityDao
import ai.cyberguard.mobile.data.SmartAlertEntity
import ai.cyberguard.mobile.data.SmartAlertSeverity
import java.util.Calendar

/** Operator alert preferences, persisted in plain SharedPreferences. */
class NotificationSettings(context: Context) {
    private val prefs = context.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)

    val alertsEnabled: Boolean get() = prefs.getBoolean(KEY_ENABLED, true)
    val soundEnabled: Boolean get() = prefs.getBoolean(KEY_SOUND, true)
    val vibrationEnabled: Boolean get() = prefs.getBoolean(KEY_VIBRATION, true)
    val quietHoursEnabled: Boolean get() = prefs.getBoolean(KEY_QUIET_ENABLED, true)
    val quietStartMinutes: Int get() = prefs.getInt(KEY_QUIET_START, 22 * 60)
    val quietEndMinutes: Int get() = prefs.getInt(KEY_QUIET_END, 7 * 60)
    val cooldownMillis: Long get() = prefs.getLong(KEY_COOLDOWN, AlertNotificationPolicy.DEFAULT_COOLDOWN_MILLIS)

    fun setAlertsEnabled(value: Boolean) = prefs.edit().putBoolean(KEY_ENABLED, value).apply()
    fun setSoundEnabled(value: Boolean) = prefs.edit().putBoolean(KEY_SOUND, value).apply()
    fun setVibrationEnabled(value: Boolean) = prefs.edit().putBoolean(KEY_VIBRATION, value).apply()
    fun setQuietHoursEnabled(value: Boolean) = prefs.edit().putBoolean(KEY_QUIET_ENABLED, value).apply()
    fun setQuietStartMinutes(value: Int) = prefs.edit().putInt(KEY_QUIET_START, value.coerceIn(0, 1_439)).apply()
    fun setQuietEndMinutes(value: Int) = prefs.edit().putInt(KEY_QUIET_END, value.coerceIn(0, 1_439)).apply()
    fun setCooldownMinutes(value: Long) = prefs.edit().putLong(KEY_COOLDOWN, value.coerceIn(15L, 1_440L) * 60_000L).apply()

    fun lastNotifiedAt(ruleId: String): Long? =
        prefs.getLong(KEY_LAST_PREFIX + ruleId, 0L).takeIf { it > 0L }

    fun recordNotified(ruleId: String, at: Long) =
        prefs.edit().putLong(KEY_LAST_PREFIX + ruleId, at).apply()

    companion object {
        private const val KEY_ENABLED = "notif_alerts_enabled"
        private const val KEY_SOUND = "notif_sound"
        private const val KEY_VIBRATION = "notif_vibration"
        private const val KEY_QUIET_ENABLED = "notif_quiet_enabled"
        private const val KEY_QUIET_START = "notif_quiet_start"
        private const val KEY_QUIET_END = "notif_quiet_end"
        private const val KEY_COOLDOWN = "notif_cooldown_millis"
        private const val KEY_LAST_PREFIX = "notif_last_"
    }
}

/**
 * Delivers eligible smart alerts as local notifications. The alert inbox
 * (smart_alerts table) is the durable record: a suppressed or undeliverable
 * notification never deletes or hides the alert. Tap opens the app on the
 * Security alerts screen.
 */
object AlertNotifier {
    const val EXTRA_SMART_ALERT_ID = "ai.cyberguard.mobile.extra.SMART_ALERT_ID"
    private const val CHANNEL_HIGH = "alerts_high"
    private const val CHANNEL_AUDIBLE_VIBRATE = "alerts_audible_vibrate"
    private const val CHANNEL_AUDIBLE = "alerts_audible"
    private const val CHANNEL_VIBRATE = "alerts_vibrate"
    private const val CHANNEL_SILENT = "alerts_silent"

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(NotificationChannel(CHANNEL_HIGH, "Urgent security alerts", NotificationManager.IMPORTANCE_HIGH))
        manager.createNotificationChannel(NotificationChannel(CHANNEL_AUDIBLE_VIBRATE, "Security alerts (sound and vibration)", NotificationManager.IMPORTANCE_DEFAULT).apply { enableVibration(true) })
        manager.createNotificationChannel(NotificationChannel(CHANNEL_AUDIBLE, "Security alerts (sound)", NotificationManager.IMPORTANCE_DEFAULT).apply { enableVibration(false) })
        manager.createNotificationChannel(NotificationChannel(CHANNEL_VIBRATE, "Security alerts (vibration)", NotificationManager.IMPORTANCE_DEFAULT).apply { setSound(null, null); enableVibration(true) })
        manager.createNotificationChannel(NotificationChannel(CHANNEL_SILENT, "Security alerts (silent)", NotificationManager.IMPORTANCE_LOW).apply { setSound(null, null); enableVibration(false) })
    }

    private fun ordinaryChannel(settings: NotificationSettings): String = when {
        settings.soundEnabled && settings.vibrationEnabled -> CHANNEL_AUDIBLE_VIBRATE
        settings.soundEnabled -> CHANNEL_AUDIBLE
        settings.vibrationEnabled -> CHANNEL_VIBRATE
        else -> CHANNEL_SILENT
    }

    /** @return alert IDs that were actually delivered as notifications. */
    fun notifyAlerts(context: Context, alerts: List<SmartAlertEntity>): List<Long> {
        if (alerts.isEmpty()) return emptyList()
        ensureChannels(context)
        val settings = NotificationSettings(context)
        val manager = context.getSystemService(NotificationManager::class.java) ?: return emptyList()
        val now = System.currentTimeMillis()
        val calendar = Calendar.getInstance()
        val minutesOfDay = calendar.get(Calendar.HOUR_OF_DAY) * 60 + calendar.get(Calendar.MINUTE)
        val delivered = mutableListOf<Long>()

        alerts.forEach { alert ->
            val high = alert.severity == SmartAlertSeverity.HIGH
            val decision = AlertNotificationPolicy.decide(
                highPriority = high,
                minutesOfDay = minutesOfDay,
                quietHoursEnabled = settings.quietHoursEnabled,
                quietStartMinutes = settings.quietStartMinutes,
                quietEndMinutes = settings.quietEndMinutes,
                lastNotifiedAtMillis = settings.lastNotifiedAt(alert.ruleId),
                cooldownMillis = settings.cooldownMillis,
                nowMillis = now,
                masterEnabled = settings.alertsEnabled
            )
            if (decision != NotificationDecision.NOTIFY) return@forEach
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return@forEach

            val (title, text) = AlertText.forCategory(alert.category, alert.endpointIp)
            val channel = if (high) CHANNEL_HIGH else ordinaryChannel(settings)
            val openIntent = PendingIntent.getActivity(
                context, alert.id.toInt(),
                context.packageManager.getLaunchIntentForPackage(context.packageName)
                    ?.apply {
                        putExtra(EXTRA_SMART_ALERT_ID, alert.id)
                        addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    }
                    ?: Intent(),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            manager.notify(
                alert.id.toInt(),
                NotificationCompat.Builder(context, channel)
                    .setSmallIcon(android.R.drawable.stat_notify_error)
                    .setContentTitle(title)
                    .setContentText(text)
                    // Assessment content stays behind the lock screen; only the
                    // generic alert indication is visible when the device is locked.
                    .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(text + "\nEvidence: " + alert.evidenceReference))
                    .setContentIntent(openIntent)
                    .setAutoCancel(true)
                    .build()
            )
            settings.recordNotified(alert.ruleId, now)
            delivered += alert.id
        }
        return delivered
    }
}

/** One shared alert path used by manual scans, background scans, and IDS imports. */
object AlertPipeline {
    suspend fun processCompletedScan(context: Context, dao: SecurityDao, sessionId: Long) {
        val changes = dao.assetChangesForSession(sessionId)
        dao.addSmartAlerts(ai.cyberguard.mobile.security.SmartAlertRuleEngine.evaluateChanges(changes))
        deliverUnnotified(context, dao, dao.session(sessionId)?.siteId ?: ai.cyberguard.mobile.data.SiteProfileIds.LEGACY)
        // Retention runs after a completed check so the database stays bounded;
        // the prune and its audit record commit atomically.
        val now = System.currentTimeMillis()
        val cutoff = ai.cyberguard.mobile.security.EvidenceRetentionPolicy.cutoffEpochMillis(now)
        dao.pruneExpiredEvidenceWithAudit(cutoff) { observations, mdns, ssdp, alerts ->
            ai.cyberguard.mobile.security.AuditEventFactory.evidenceRetentionApplied(observations, mdns, ssdp, alerts, cutoff, now)
        }
    }

    suspend fun processImportedFindings(
        context: Context,
        dao: SecurityDao,
        findings: List<ai.cyberguard.mobile.data.FindingEntity>,
        siteId: Long
    ) {
        dao.addSmartAlerts(ai.cyberguard.mobile.security.SmartAlertRuleEngine.highSeverityIds(findings))
        deliverUnnotified(context, dao, siteId)
    }

    private suspend fun deliverUnnotified(context: Context, dao: SecurityDao, siteId: Long) {
        val unnotified = dao.smartAlertsNowForSite(siteId).filter { !it.acknowledged && it.notifiedAt == null }
        val delivered = AlertNotifier.notifyAlerts(context, unnotified)
        val now = System.currentTimeMillis()
        delivered.forEach { dao.markSmartAlertNotified(it, now) }
    }
}
