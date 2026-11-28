package ai.cyberguard.mobile.monitoring

import org.junit.Assert.assertEquals
import org.junit.Test

class AlertNotificationPolicyTest {
    private val quietStart = 22 * 60
    private val quietEnd = 7 * 60

    @Test fun ordinaryAlertDuringTheDayNotifies() {
        assertEquals(
            NotificationDecision.NOTIFY,
            AlertNotificationPolicy.decide(
                highPriority = false, minutesOfDay = 12 * 60,
                quietHoursEnabled = true, quietStartMinutes = quietStart, quietEndMinutes = quietEnd,
                lastNotifiedAtMillis = null, cooldownMillis = 3_600_000L, nowMillis = 100_000_000L,
                masterEnabled = true
            )
        )
    }

    @Test fun quietHoursSuppressOrdinaryButNotHighPriority() {
        val atNight = AlertNotificationPolicy.decide(false, 23 * 60, true, quietStart, quietEnd, null, 3_600_000L, 0L, true)
        val atNightHigh = AlertNotificationPolicy.decide(true, 23 * 60, true, quietStart, quietEnd, null, 3_600_000L, 0L, true)
        assertEquals(NotificationDecision.SUPPRESS_QUIET_HOURS, atNight)
        assertEquals(NotificationDecision.NOTIFY, atNightHigh)
    }

    @Test fun quietHoursWrapAroundMidnight() {
        assertEquals(true, AlertNotificationPolicy.inQuietHours(2 * 60, quietStart, quietEnd))
        assertEquals(true, AlertNotificationPolicy.inQuietHours(23 * 60, quietStart, quietEnd))
        assertEquals(false, AlertNotificationPolicy.inQuietHours(12 * 60, quietStart, quietEnd))
        assertEquals(true, AlertNotificationPolicy.inQuietHours(23 * 60, quietStart, quietEnd))
        assertEquals(false, AlertNotificationPolicy.inQuietHours(quietEnd, quietStart, quietEnd))
    }

    @Test fun cooldownSuppressesRepeatsRegardlessOfPriority() {
        val decision = AlertNotificationPolicy.decide(
            highPriority = true, minutesOfDay = 12 * 60,
            quietHoursEnabled = false, quietStartMinutes = quietStart, quietEndMinutes = quietEnd,
            lastNotifiedAtMillis = 1_000_000L, cooldownMillis = 3_600_000L, nowMillis = 1_000_000L + 1000L,
            masterEnabled = true
        )
        assertEquals(NotificationDecision.SUPPRESS_COOLDOWN, decision)
    }

    @Test fun evidenceReferenceRoutesToTheExactStoredRecord() {
        assertEquals("finding/17", AlertEvidenceNavigation.destination("finding:17"))
        assertEquals("asset_change/29", AlertEvidenceNavigation.destination("asset_change:29"))
        assertEquals(null, AlertEvidenceNavigation.destination("unrecognised:29"))
        assertEquals(null, AlertEvidenceNavigation.destination("finding:not-a-number"))
    }

    @Test fun masterSwitchSilencesEverything() {
        assertEquals(
            NotificationDecision.SUPPRESS_DISABLED,
            AlertNotificationPolicy.decide(true, 12 * 60, false, quietStart, quietEnd, null, 0L, 0L, masterEnabled = false)
        )
    }
}
