package ai.cyberguard.mobile.monitoring

import ai.cyberguard.mobile.data.AuditEventCategory

enum class ConnectivityTransport { WIFI, CELLULAR, OTHER, NONE }

data class ConnectivitySnapshot(
    val connected: Boolean,
    val transport: ConnectivityTransport,
    val internetValidated: Boolean
)

/**
 * Deterministic connectivity state machine.
 *
 * Raw ConnectivityManager observations never become audit events directly.
 * A differing observation is a pending candidate that must remain stable for
 * [confirmationMillis] before it becomes the committed state; only committed
 * transitions produce events. A candidate is cancelled when a newer
 * observation supersedes it or the raw state returns to the committed state,
 * so Wi-Fi↔cellular handoffs inside the confirmation window never invent a
 * disconnected interval.
 *
 * Pure Kotlin with an explicit `now` parameter (monotonic milliseconds) so
 * every rule is unit-testable without Android or real time.
 */
class ConnectivityStateMachine(
    private val confirmationMillis: Long = DEFAULT_CONFIRMATION_MILLIS
) {
    companion object {
        const val DEFAULT_CONFIRMATION_MILLIS = 3_000L
    }

    data class TransitionEvent(
        val category: AuditEventCategory,
        val from: ConnectivitySnapshot,
        val to: ConnectivitySnapshot
    )

    data class Step(
        val events: List<TransitionEvent>,
        /** Non-null when a pending candidate must be confirmed after this delay. */
        val scheduleConfirmationInMillis: Long?,
        val committed: ConnectivitySnapshot?
    )

    private var committed: ConnectivitySnapshot? = null
    private var pending: ConnectivitySnapshot? = null
    private var pendingDeadline: Long = 0L

    val currentCommitted: ConnectivitySnapshot? get() = committed
    val hasPending: Boolean get() = pending != null

    /** Restores a previously persisted committed state after process restart. */
    fun restore(committedState: ConnectivitySnapshot?) {
        committed = committedState
        pending = null
    }

    /** Rolls a confirmed commit back, e.g. when persisting its events failed. */
    fun forceCommitted(state: ConnectivitySnapshot?) {
        committed = state
        pending = null
    }

    fun onObservation(raw: ConnectivitySnapshot, now: Long): Step {
        val base = committed
        if (base == null) {
            committed = raw
            return Step(emptyList(), null, raw)
        }
        if (raw == base) {
            pending = null
            return Step(emptyList(), null, base)
        }
        if (raw != pending) {
            pending = raw
            pendingDeadline = now + confirmationMillis
        }
        return Step(emptyList(), (pendingDeadline - now).coerceAtLeast(0L), base)
    }

    /** Called by the scheduler when the pending candidate's deadline expires. */
    fun onConfirmationTimeout(now: Long): Step {
        val candidate = pending ?: return Step(emptyList(), null, committed)
        if (now < pendingDeadline) return Step(emptyList(), pendingDeadline - now, committed)
        val from = committed
        committed = candidate
        pending = null
        return Step(if (from == null) emptyList() else eventsBetween(from, candidate), null, candidate)
    }

    private fun eventsBetween(from: ConnectivitySnapshot, to: ConnectivitySnapshot): List<TransitionEvent> {
        val events = mutableListOf<TransitionEvent>()
        if (from.connected && !to.connected) {
            events += TransitionEvent(AuditEventCategory.CONNECTIVITY_LOST, from, to)
            return events
        }
        if (!from.connected && to.connected) {
            events += TransitionEvent(AuditEventCategory.CONNECTIVITY_RESTORED, from, to)
        }
        if (from.connected && to.connected && from.transport != to.transport &&
            to.transport != ConnectivityTransport.NONE
        ) {
            events += TransitionEvent(AuditEventCategory.TRANSPORT_CHANGED, from, to)
        }
        if (from.connected && to.connected && from.internetValidated && !to.internetValidated) {
            events += TransitionEvent(AuditEventCategory.INTERNET_REACHABILITY_LOST, from, to)
        }
        if (from.connected && to.connected && !from.internetValidated && to.internetValidated) {
            events += TransitionEvent(AuditEventCategory.INTERNET_REACHABILITY_RESTORED, from, to)
        }
        return events
    }
}
