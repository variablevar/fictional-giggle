package ai.cyberguard.mobile.monitoring

import ai.cyberguard.mobile.data.SmartAlertCategory
import ai.cyberguard.mobile.data.SmartAlertSeverity

enum class NotificationDecision { NOTIFY, SUPPRESS_QUIET_HOURS, SUPPRESS_COOLDOWN, SUPPRESS_DISABLED }

/** Pure eligibility rules for alert delivery. The inbox keeps every alert regardless. */
object AlertNotificationPolicy {
    const val DEFAULT_COOLDOWN_MILLIS = 60L * 60_000L

    /**
     * @param minutesOfDay current local time in minutes (0..1439)
     * @param lastNotifiedAtMillis last delivery for the same rule, null when never
     */
    fun decide(
        highPriority: Boolean,
        minutesOfDay: Int,
        quietHoursEnabled: Boolean,
        quietStartMinutes: Int,
        quietEndMinutes: Int,
        lastNotifiedAtMillis: Long?,
        cooldownMillis: Long,
        nowMillis: Long,
        masterEnabled: Boolean
    ): NotificationDecision {
        if (!masterEnabled) return NotificationDecision.SUPPRESS_DISABLED
        if (quietHoursEnabled && !highPriority && inQuietHours(minutesOfDay, quietStartMinutes, quietEndMinutes)) {
            return NotificationDecision.SUPPRESS_QUIET_HOURS
        }
        if (lastNotifiedAtMillis != null && nowMillis - lastNotifiedAtMillis < cooldownMillis) {
            return NotificationDecision.SUPPRESS_COOLDOWN
        }
        return NotificationDecision.NOTIFY
    }

    /** Handles overnight windows, e.g. 22:00–07:00. */
    fun inQuietHours(minutesOfDay: Int, start: Int, end: Int): Boolean =
        if (start <= end) minutesOfDay in start until end
        else minutesOfDay >= start || minutesOfDay < end
}

/** Maps an alert's durable evidence reference to its exact in-app evidence route. */
object AlertEvidenceNavigation {
    fun destination(evidenceReference: String): String? {
        val id = evidenceReference.substringAfter(':', "").toLongOrNull() ?: return null
        return when {
            evidenceReference.startsWith("finding:") -> "finding/" + id
            evidenceReference.startsWith("asset_change:") -> "asset_change/" + id
            else -> null
        }
    }
}

/** Plain-English wording per alert category. Evidence references stay attached. */
object AlertText {
    fun forCategory(category: SmartAlertCategory, endpointIp: String?): Pair<String, String> = when (category) {
        SmartAlertCategory.NEW_ENDPOINT ->
            "A new device joined your network" to
                ((endpointIp?.let { "$it answered checks for the first time. " } ?: "") + "If you don't recognise it, name it or check what it is.")
        SmartAlertCategory.ENDPOINT_NOT_OBSERVED ->
            "A known device didn't answer this check" to
                ((endpointIp ?: "A device") + " may be switched off or unreachable. This is not proof it has gone.")
        SmartAlertCategory.SERVICE_CHANGE ->
            "A device's services changed" to
                ((endpointIp ?: "A device") + " now answers differently. Worth a look if you didn't change anything.")
        SmartAlertCategory.HIGH_SEVERITY_IDS_EVENT ->
            "A high-priority security alert needs review" to
                "An imported sensor record flagged something significant. Check the evidence before acting."
        SmartAlertCategory.MONITORING_FAILURE ->
            "Monitoring couldn't complete a check" to
                "CyberGuard will retry. If this repeats, open the app and check the network connection."
        SmartAlertCategory.REVIEW_REQUIRED ->
            "A network change needs your review" to
                "Open CyberGuard to see what changed and whether you expected it."
    }
}
