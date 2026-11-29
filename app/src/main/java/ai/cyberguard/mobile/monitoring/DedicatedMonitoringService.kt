package ai.cyberguard.mobile.monitoring

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import androidx.core.app.NotificationCompat
import ai.cyberguard.mobile.MainActivity
import ai.cyberguard.mobile.data.SecurityDatabase
import ai.cyberguard.mobile.security.NetworkDiscovery
import ai.cyberguard.mobile.security.NetworkScopeValidator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Mode B — explicitly enabled dedicated monitoring session.
 *
 * A compliant foreground service (dataSync): persistent low-importance
 * notification with a Stop action, no wakelocks, no hidden execution tricks.
 * Full-scope scans reuse [NetworkDiscovery] and [ai.cyberguard.mobile.security.DiscoveryScanCoordinator],
 * so a dedicated scan can never overlap a scheduled or manual scan — an
 * overlapping attempt is skipped, never queued. While the committed
 * connectivity state is offline the service reports PAUSED and performs no
 * network work. It does not guarantee uninterrupted 24/7 execution: Android
 * may still kill the process under memory pressure.
 */
class DedicatedMonitoringService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var monitorJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopMonitoring()
                return START_NOT_STICKY
            }
            else -> {
                val intervalMinutes = (intent?.getLongExtra(EXTRA_INTERVAL_MINUTES, DEFAULT_INTERVAL_MINUTES)
                    ?: DEFAULT_INTERVAL_MINUTES).coerceIn(MIN_INTERVAL_MINUTES, MAX_INTERVAL_MINUTES)
                startMonitoring(intervalOverrideMillis ?: intervalMinutes * 60_000L)
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        monitorJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startMonitoring(intervalMillis: Long) {
        createChannel()
        startForeground(NOTIFICATION_ID, buildNotification("Starting dedicated monitoring…"))
        if (monitorJob?.isActive == true) return
        val statusStore = MonitoringStatusStore(applicationContext)
        statusStore.setMode(MonitoringMode.DEDICATED)
        statusStore.setEngineState(MonitoringStatusReducer.enabled())
        monitorJob = serviceScope.launch {
            while (isActive) {
                try {
                    val committed = ConnectivityEventRecorder.readCommitted(
                        applicationContext.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)
                    )
                    if (committed != null && !committed.connected) {
                        statusStore.setEngineState(MonitoringStatusReducer.dedicatedPausedOnNetworkLoss(statusStore.engineState))
                        updateNotification("Paused — no network on this device")
                        delay(NETWORK_RECHECK_MILLIS)
                        continue
                    }
                    statusStore.recordAttempt(System.currentTimeMillis())
                    try {
                        scanRunner(applicationContext)?.let { sessionId ->
                            AlertPipeline.processCompletedScan(
                                applicationContext,
                                SecurityDatabase.get(applicationContext).securityDao(),
                                sessionId
                            )
                        }
                        val now = System.currentTimeMillis()
                        statusStore.recordSuccess(now)
                        statusStore.setEngineState(MonitoringStatusReducer.checkSucceeded())
                        updateNotification("Active — last check " + timeText(now))
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        statusStore.recordFailure("Dedicated check failed: " + (error.message ?: error.javaClass.simpleName))
                        statusStore.setEngineState(MonitoringStatusReducer.checkFailed(attemptsExhausted = false))
                        updateNotification("Degraded — retrying at next interval")
                    }
                    delay(intervalMillis)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                }
            }
        }
    }

    private fun stopMonitoring() {
        monitorJob?.cancel()
        monitorJob = null
        val statusStore = MonitoringStatusStore(applicationContext)
        statusStore.setMode(MonitoringMode.NONE)
        statusStore.setEngineState(MonitoringStatusReducer.disabled())
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun buildNotification(text: String): Notification {
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, DedicatedMonitoringService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("CyberGuard dedicated monitoring")
            .setContentText(text)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(openIntent)
            .addAction(0, "Stop monitoring", stopIntent)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java)
            ?.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun createChannel() {
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Dedicated monitoring", NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun timeText(now: Long): String =
        java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(now))

    companion object {
        const val ACTION_START = "ai.cyberguard.mobile.monitoring.action.START"
        const val ACTION_STOP = "ai.cyberguard.mobile.monitoring.action.STOP"
        const val EXTRA_INTERVAL_MINUTES = "interval_minutes"
        const val DEFAULT_INTERVAL_MINUTES = 15L
        const val MIN_INTERVAL_MINUTES = 15L
        const val MAX_INTERVAL_MINUTES = 60L
        private const val NETWORK_RECHECK_MILLIS = 60_000L
        private const val NOTIFICATION_ID = 4101
        const val CHANNEL_ID = "dedicated_monitoring"

        /** Test hook: replaces the production scan. */
        internal var scanRunner: suspend (Context) -> Long? = { context ->
            val scope = context.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE).getString("approved_scope", null)
            if (scope != null && NetworkScopeValidator.isApprovedScope(scope)) {
                NetworkDiscovery(SecurityDatabase.get(context).securityDao(), siteId = MonitoringSiteBinding(context).boundSiteId()).scan(scope).sessionId
            } else {
                null
            }
        }

        /** Test hook: shortens the scan interval in instrumentation tests. */
        internal var intervalOverrideMillis: Long? = null

        fun startIntent(context: Context, intervalMinutes: Long): Intent =
            Intent(context, DedicatedMonitoringService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_INTERVAL_MINUTES, intervalMinutes)

        fun stopIntent(context: Context): Intent =
            Intent(context, DedicatedMonitoringService::class.java).setAction(ACTION_STOP)
    }
}
