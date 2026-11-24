package ai.cyberguard.mobile.monitoring

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import ai.cyberguard.mobile.data.SecurityDao
import ai.cyberguard.mobile.security.AuditEventFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

interface ConnectivityAuditSink {
    suspend fun record(
        event: ConnectivityStateMachine.TransitionEvent,
        summary: String,
        details: String,
        idempotencyKey: String,
        wallNow: Long
    )
}

class RoomConnectivityAuditSink(private val dao: SecurityDao) : ConnectivityAuditSink {
    override suspend fun record(
        event: ConnectivityStateMachine.TransitionEvent,
        summary: String,
        details: String,
        idempotencyKey: String,
        wallNow: Long
    ) {
        dao.addChainedAuditEvent(
            AuditEventFactory.connectivity(event.category, summary, details, wallNow, idempotencyKey)
        )
    }
}

/**
 * Serial, mutex-guarded pipeline around [ConnectivityStateMachine].
 *
 * - Raw snapshots are debounced by the machine; confirmation is driven by a
 *   cancellable coroutine delay, never by waiting for another callback.
 * - Audit inserts complete before the committed-state checkpoint is written,
 *   so a process death between insert and checkpoint replays the identical
 *   idempotency key and Room's IGNORE makes the replay a no-op — no duplicate
 *   audit events after restart.
 * - On insert failure the machine is rolled back to the pre-transition state
 *   and the failure is surfaced in the monitoring status; the transition is
 *   retried when the next observation arrives.
 */
class ConnectivityEventRecorder(
    context: Context,
    private val sink: ConnectivityAuditSink,
    prefsName: String = "cg_local_events",
    private val clock: () -> Long = { SystemClock.elapsedRealtime() },
    confirmationMillis: Long = ConnectivityStateMachine.DEFAULT_CONFIRMATION_MILLIS
) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences = appContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    private val machine = ConnectivityStateMachine(confirmationMillis)
    private val lock = Mutex()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var confirmationJob: Job? = null

    init {
        machine.restore(readCommitted(prefs))
    }

    val committedSnapshot: ConnectivitySnapshot? get() = machine.currentCommitted

    suspend fun onSnapshot(raw: ConnectivitySnapshot) = lock.withLock {
        schedule(machine.onObservation(raw, clock()))
    }

    private fun schedule(step: ConnectivityStateMachine.Step) {
        confirmationJob?.cancel()
        confirmationJob = step.scheduleConfirmationInMillis?.let { delayMillis ->
            scope.launch {
                delay(delayMillis)
                lock.withLock {
                    val confirmed = machine.onConfirmationTimeout(clock())
                    if (confirmed.events.isNotEmpty()) record(confirmed)
                    schedule(confirmed)
                }
            }
        }
    }

    private suspend fun record(step: ConnectivityStateMachine.Step) {
        val sequence = prefs.getLong(KEY_SEQUENCE, 0L)
        val wallNow = System.currentTimeMillis()
        try {
            step.events.forEachIndexed { index, event ->
                val (summary, details) = describe(event)
                sink.record(event, summary, details, "connectivity:" + (sequence + index), wallNow)
            }
            prefs.edit()
                .putLong(KEY_SEQUENCE, sequence + step.events.size)
                .putString(KEY_COMMITTED, encode(step.committed))
                .putString(KEY_LAST_SUMMARY, describe(step.events.last()).first)
                .apply()
        } catch (error: Exception) {
            machine.forceCommitted(step.events.first().from)
            prefs.edit().putString(
                KEY_RECORD_FAILURE,
                "Connectivity event could not be recorded: " + (error.message ?: error.javaClass.simpleName).take(200)
            ).apply()
        }
    }

    val lastRecordFailure: String? get() = prefs.getString(KEY_RECORD_FAILURE, null)

    private fun describe(event: ConnectivityStateMachine.TransitionEvent): Pair<String, String> = when (event.category) {
        ai.cyberguard.mobile.data.AuditEventCategory.CONNECTIVITY_LOST ->
            "Network disconnected on this device" to
                "The handset lost its default network. Device-level evidence only; not proof of a router or ISP outage."
        ai.cyberguard.mobile.data.AuditEventCategory.CONNECTIVITY_RESTORED ->
            "Network connectivity restored on this device (" + event.to.transport.name.lowercase() + ")" to
                "The handset regained a default network after a recorded disconnection."
        ai.cyberguard.mobile.data.AuditEventCategory.TRANSPORT_CHANGED ->
            (if (event.to.transport == ConnectivityTransport.CELLULAR) "Mobile-data fallback: transport changed to cellular" else "Network transport changed to " + event.to.transport.name.lowercase()) to
                "Transport changed from " + event.from.transport.name.lowercase() + " to " + event.to.transport.name.lowercase() + " while remaining connected."
        ai.cyberguard.mobile.data.AuditEventCategory.INTERNET_REACHABILITY_LOST ->
            "Internet reachability degraded on this device" to
                "Android system validation reported no validated internet on the default network. One handset's signal is not an ISP-wide outage."
        ai.cyberguard.mobile.data.AuditEventCategory.INTERNET_REACHABILITY_RESTORED ->
            "Internet reachability restored on this device" to
                "Android system validation reports a validated internet connection again."
        else -> "Connectivity observation" to "Unsupported connectivity category " + event.category.name
    }

    companion object {
        private const val KEY_SEQUENCE = "conn_sequence"
        private const val KEY_COMMITTED = "conn_committed"
        private const val KEY_LAST_SUMMARY = "conn_last_summary"
        private const val KEY_RECORD_FAILURE = "conn_record_failure"

        fun encode(snapshot: ConnectivitySnapshot?): String =
            if (snapshot == null) "" else listOf(snapshot.connected, snapshot.transport.name, snapshot.internetValidated).joinToString("|")

        fun decode(value: String?): ConnectivitySnapshot? {
            if (value.isNullOrBlank()) return null
            val parts = value.split("|")
            if (parts.size != 3) return null
            return ConnectivitySnapshot(
                connected = parts[0].toBooleanStrictOrNull() ?: return null,
                transport = runCatching { ConnectivityTransport.valueOf(parts[1]) }.getOrNull() ?: return null,
                internetValidated = parts[2].toBooleanStrictOrNull() ?: return null
            )
        }

        fun readCommitted(prefs: SharedPreferences): ConnectivitySnapshot? =
            decode(prefs.getString(KEY_COMMITTED, null))
    }
}
