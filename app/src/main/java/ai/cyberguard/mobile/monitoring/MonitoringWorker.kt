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

/** Retry policy for scheduled monitoring. Pure so the decision is unit-testable. */
object MonitoringAttemptPolicy {
    const val maxAttempts = 3
    fun decide(runAttemptCount: Int): MonitoringAttemptDecision =
        if (runAttemptCount + 1 >= maxAttempts) MonitoringAttemptDecision.FAILURE else MonitoringAttemptDecision.RETRY
}

/**
 * Mode A — best-effort scheduled monitoring; Android may defer work.
 * It is not continuous monitoring. Cancellation is propagated, never converted
 * into a retry. Only runs while the user intent is SCHEDULED mode; legacy
 * schedules and jobs superseded by dedicated mode self-terminate.
 */
class MonitoringWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val statusStore = MonitoringStatusStore(applicationContext)
        migrateLegacyEnabledFlag(statusStore)
        if (statusStore.mode != MonitoringMode.SCHEDULED) {
            cancel(applicationContext)
            return Result.success()
        }
        val scope = applicationContext.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE).getString("approved_scope", null)
        if (scope == null || !NetworkScopeValidator.isApprovedScope(scope)) {
            statusStore.recordFailure("No valid approved scope; monitoring check skipped.")
            statusStore.setEngineState(MonitoringEngineState.ERROR)
            return Result.failure()
        }
        statusStore.recordAttempt(System.currentTimeMillis())
        return try {
            val result = NetworkDiscovery(SecurityDatabase.get(applicationContext).securityDao(), siteId = MonitoringSiteBinding(applicationContext).boundSiteId()).scan(scope)
            AlertPipeline.processCompletedScan(applicationContext, SecurityDatabase.get(applicationContext).securityDao(), result.sessionId)
            val now = System.currentTimeMillis()
            statusStore.recordSuccess(now)
            statusStore.setEngineState(MonitoringStatusReducer.checkSucceeded())
            Result.success()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            return when (MonitoringAttemptPolicy.decide(runAttemptCount)) {
                MonitoringAttemptDecision.RETRY -> {
                    statusStore.setEngineState(MonitoringStatusReducer.checkFailed(attemptsExhausted = false))
                    Result.retry()
                }
                MonitoringAttemptDecision.FAILURE -> {
                    statusStore.recordFailure("Monitoring check failed after " + MonitoringAttemptPolicy.maxAttempts + " attempts: " + (error.message ?: error.javaClass.simpleName))
                    statusStore.setEngineState(MonitoringStatusReducer.checkFailed(attemptsExhausted = true))
                    Result.failure()
                }
            }
        }
    }

    private fun migrateLegacyEnabledFlag(statusStore: MonitoringStatusStore) {
        val prefs = applicationContext.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)
        if (prefs.contains(MonitoringStatusStore.LEGACY_KEY_ENABLED)) {
            if (statusStore.mode == MonitoringMode.NONE && prefs.getBoolean(MonitoringStatusStore.LEGACY_KEY_ENABLED, false)) {
                statusStore.setMode(MonitoringMode.SCHEDULED)
                statusStore.setEngineState(MonitoringEngineState.STARTING)
            }
            prefs.edit().remove(MonitoringStatusStore.LEGACY_KEY_ENABLED).apply()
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
