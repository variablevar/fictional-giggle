package ai.cyberguard.mobile.monitoring

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import ai.cyberguard.mobile.data.SecurityDatabase
import ai.cyberguard.mobile.security.NetworkDiscovery
import ai.cyberguard.mobile.security.NetworkScopeValidator
import kotlinx.coroutines.CancellationException
import java.util.concurrent.TimeUnit

enum class MonitoringAttemptDecision { RETRY, FAILURE }

data class MonitoringStatus(
    val enabled: Boolean,
    val lastSuccessAt: Long,
    val lastFailure: String?,
    val lastConnectivityEvent: String? = null
)

/** Retry policy for scheduled monitoring. Pure so the decision is unit-testable. */
object MonitoringAttemptPolicy {
    const val maxAttempts = 3
    fun decide(runAttemptCount: Int): MonitoringAttemptDecision =
        if (runAttemptCount + 1 >= maxAttempts) MonitoringAttemptDecision.FAILURE else MonitoringAttemptDecision.RETRY
}

/** SharedPreferences-backed monitoring status, readable by both the worker and the UI. */
class MonitoringStatusStore(context: Context) {
    private val prefs = context.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)

    val enabled: Boolean get() = prefs.getBoolean(KEY_ENABLED, false)
    val lastSuccessAt: Long get() = prefs.getLong(KEY_LAST_SUCCESS, 0L)
    val lastFailure: String? get() = prefs.getString(KEY_LAST_FAILURE, null)
    val lastConnectivityEvent: String? get() = prefs.getString(KEY_LAST_CONNECTIVITY, null)

    fun setEnabled(value: Boolean) {
        prefs.edit().putBoolean(KEY_ENABLED, value).apply()
    }

    fun recordSuccess(now: Long) {
        prefs.edit().putLong(KEY_LAST_SUCCESS, now).remove(KEY_LAST_FAILURE).apply()
    }

    fun recordFailure(message: String) {
        prefs.edit().putString(KEY_LAST_FAILURE, message.take(200)).apply()
    }

    fun snapshot() = MonitoringStatus(enabled, lastSuccessAt, lastFailure, lastConnectivityEvent)

    companion object {
        const val KEY_ENABLED = "monitoring_enabled"
        const val KEY_LAST_SUCCESS = "monitoring_last_success_at"
        const val KEY_LAST_FAILURE = "monitoring_last_failure"
        const val KEY_LAST_CONNECTIVITY = "conn_last_summary"
    }
}

/**
 * Best-effort scheduler; Android may defer work. It is not continuous monitoring.
 * Cancellation is propagated, never converted into a retry.
 */
class MonitoringWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val statusStore = MonitoringStatusStore(applicationContext)
        if (!statusStore.enabled) {
            // Legacy schedules predating the explicit monitoring toggle must self-terminate.
            cancel(applicationContext)
            return Result.success()
        }
        val scope = applicationContext.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE).getString("approved_scope", null)
        if (scope == null || !NetworkScopeValidator.isApprovedScope(scope)) {
            statusStore.recordFailure("No valid approved scope; monitoring check skipped.")
            return Result.failure()
        }
        return try {
            NetworkDiscovery(SecurityDatabase.get(applicationContext).securityDao()).scan(scope)
            statusStore.recordSuccess(System.currentTimeMillis())
            Result.success()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            return when (MonitoringAttemptPolicy.decide(runAttemptCount)) {
                MonitoringAttemptDecision.RETRY -> Result.retry()
                MonitoringAttemptDecision.FAILURE -> {
                    statusStore.recordFailure("Monitoring check failed after " + MonitoringAttemptPolicy.maxAttempts + " attempts: " + (error.message ?: error.javaClass.simpleName))
                    Result.failure()
                }
            }
        }
    }

    companion object {
        private const val workName = "cyberguard-monitor"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<MonitoringWorker>(15, TimeUnit.MINUTES)
                .setConstraints(androidx.work.Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(workName, ExistingPeriodicWorkPolicy.UPDATE, request)
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(workName)
        }
    }
}
