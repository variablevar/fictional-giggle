package ai.cyberguard.mobile.monitoring

import android.content.Context

enum class MonitoringMode { NONE, SCHEDULED, DEDICATED }
enum class MonitoringEngineState { STOPPED, STARTING, ACTIVE, DEGRADED, PAUSED, NETWORK_UNAVAILABLE, ERROR }

data class MonitoringStatus(
    val mode: MonitoringMode = MonitoringMode.NONE,
    val engineState: MonitoringEngineState = MonitoringEngineState.STOPPED,
    val lastAttemptAt: Long = 0L,
    val lastSuccessAt: Long = 0L,
    val lastFailure: String? = null,
    val lastConnectivityEvent: String? = null
) {
    /** User intent: some monitoring mode is enabled. */
    val enabled: Boolean get() = mode != MonitoringMode.NONE
}

/** Pure monitoring status transitions, unit-testable without Android. */
object MonitoringStatusReducer {
    fun enabled(): MonitoringEngineState = MonitoringEngineState.STARTING
    fun disabled(): MonitoringEngineState = MonitoringEngineState.STOPPED

    fun checkSucceeded(): MonitoringEngineState = MonitoringEngineState.ACTIVE

    fun checkFailed(attemptsExhausted: Boolean): MonitoringEngineState =
        if (attemptsExhausted) MonitoringEngineState.ERROR else MonitoringEngineState.DEGRADED

    fun networkUnavailable(current: MonitoringEngineState, enabled: Boolean): MonitoringEngineState =
        if (enabled) MonitoringEngineState.NETWORK_UNAVAILABLE else current

    fun networkRestored(current: MonitoringEngineState, lastSuccessAt: Long): MonitoringEngineState =
        if (current == MonitoringEngineState.NETWORK_UNAVAILABLE || current == MonitoringEngineState.PAUSED) {
            if (lastSuccessAt > 0L) MonitoringEngineState.ACTIVE else MonitoringEngineState.STARTING
        } else current

    fun dedicatedPausedOnNetworkLoss(current: MonitoringEngineState): MonitoringEngineState =
        if (current == MonitoringEngineState.ACTIVE || current == MonitoringEngineState.STARTING ||
            current == MonitoringEngineState.DEGRADED
        ) MonitoringEngineState.PAUSED else current
}

/** SharedPreferences-backed monitoring status, readable by worker, service and UI. */
class MonitoringStatusStore(context: Context) {
    private val prefs = context.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)

    val mode: MonitoringMode
        get() = runCatching { MonitoringMode.valueOf(prefs.getString(KEY_MODE, MonitoringMode.NONE.name) ?: MonitoringMode.NONE.name) }.getOrDefault(MonitoringMode.NONE)
    val engineState: MonitoringEngineState
        get() = runCatching { MonitoringEngineState.valueOf(prefs.getString(KEY_ENGINE, MonitoringEngineState.STOPPED.name) ?: MonitoringEngineState.STOPPED.name) }.getOrDefault(MonitoringEngineState.STOPPED)
    val enabled: Boolean get() = mode != MonitoringMode.NONE
    val lastAttemptAt: Long get() = prefs.getLong(KEY_LAST_ATTEMPT, 0L)
    val lastSuccessAt: Long get() = prefs.getLong(KEY_LAST_SUCCESS, 0L)
    val lastFailure: String? get() = prefs.getString(KEY_LAST_FAILURE, null)
    val lastConnectivityEvent: String? get() = prefs.getString(KEY_LAST_CONNECTIVITY, null)

    fun setMode(value: MonitoringMode) {
        prefs.edit().putString(KEY_MODE, value.name).apply()
    }

    fun setEngineState(value: MonitoringEngineState) {
        prefs.edit().putString(KEY_ENGINE, value.name).apply()
    }

    fun recordAttempt(now: Long) {
        prefs.edit().putLong(KEY_LAST_ATTEMPT, now).apply()
    }

    fun recordSuccess(now: Long) {
        prefs.edit().putLong(KEY_LAST_SUCCESS, now).remove(KEY_LAST_FAILURE).apply()
    }

    fun recordFailure(message: String) {
        prefs.edit().putString(KEY_LAST_FAILURE, message.take(200)).apply()
    }

    fun snapshot() = MonitoringStatus(mode, engineState, lastAttemptAt, lastSuccessAt, lastFailure, lastConnectivityEvent)

    companion object {
        private const val KEY_MODE = "monitoring_mode"
        private const val KEY_ENGINE = "monitoring_engine_state"
        private const val KEY_LAST_ATTEMPT = "monitoring_last_attempt_at"
        private const val KEY_LAST_SUCCESS = "monitoring_last_success_at"
        private const val KEY_LAST_FAILURE = "monitoring_last_failure"
        private const val KEY_LAST_CONNECTIVITY = "conn_last_summary"
        /** Legacy key from the first scheduled-monitoring release. */
        const val LEGACY_KEY_ENABLED = "monitoring_enabled"
    }
}
