package ai.cyberguard.mobile.monitoring

import ai.cyberguard.mobile.data.AuditEventCategory

enum class ConnectivityTransport { WIFI, CELLULAR, OTHER, NONE }

data class ConnectivitySnapshot(
    val connected: Boolean,
    val transport: ConnectivityTransport,
    val internetValidated: Boolean
)

/**
 * Decides which connectivity transitions are worth recording.
 * Pure so the hysteresis and deduplication rules are unit-testable.
 *
 * The handset's own connectivity is evidence about this device only; it never
 * proves a router or ISP-wide outage.
 */
object ConnectivityTransitionPolicy {
    /** Repeated transitions inside this window are treated as flap and not recorded. */
    const val flapWindowMillis = 10_000L

    /**
     * @return the audit categories to record for this transition, in order.
     * The first observed snapshot is a baseline and records nothing.
     */
    fun transitions(
        previous: ConnectivitySnapshot?,
        current: ConnectivitySnapshot,
        now: Long,
        lastRecordedEventAt: Long
    ): List<AuditEventCategory> {
        if (previous == null || previous == current) return emptyList()
        if (now - lastRecordedEventAt < flapWindowMillis) return emptyList()

        val events = mutableListOf<AuditEventCategory>()
        if (previous.connected && !current.connected) {
            events += AuditEventCategory.CONNECTIVITY_LOST
            return events
        }
        if (!previous.connected && current.connected) {
            events += AuditEventCategory.CONNECTIVITY_RESTORED
        }
        if (current.connected && previous.connected &&
            previous.transport != current.transport && current.transport != ConnectivityTransport.NONE
        ) {
            events += AuditEventCategory.TRANSPORT_CHANGED
        }
        if (previous.connected && current.connected && previous.internetValidated && !current.internetValidated) {
            events += AuditEventCategory.INTERNET_REACHABILITY_LOST
        }
        if (previous.connected && current.connected && !previous.internetValidated && current.internetValidated) {
            events += AuditEventCategory.INTERNET_REACHABILITY_RESTORED
        }
        return events
    }
}
