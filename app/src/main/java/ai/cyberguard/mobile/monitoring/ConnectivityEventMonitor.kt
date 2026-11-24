package ai.cyberguard.mobile.monitoring

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import ai.cyberguard.mobile.data.SecurityDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

/**
 * Observes this handset's default network and feeds a single conflated channel,
 * preserving callback order. All debouncing, transition decisions and audit
 * persistence live in [ConnectivityEventRecorder] / [ConnectivityStateMachine].
 *
 * Runs only while the app process is alive; it does not claim uninterrupted
 * observation, and handset evidence never proves a router or ISP-wide outage.
 */
object ConnectivityEventMonitor {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val snapshots = Channel<ConnectivitySnapshot>(Channel.CONFLATED)
    private var pipeline: Job? = null
    private var registeredCallback: ConnectivityManager.NetworkCallback? = null

    internal var recorderFactory: (Context) -> ConnectivityEventRecorder = { context ->
        ConnectivityEventRecorder(context, RoomConnectivityAuditSink(SecurityDatabase.get(context).securityDao()))
    }

    @Volatile var running = false
        private set

    @Synchronized fun start(context: Context) {
        if (running) return
        val app = context.applicationContext
        val manager = app.getSystemService(ConnectivityManager::class.java) ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                snapshots.trySend(snapshotOf(connected = true, networkCapabilities))
            }

            override fun onLost(network: Network) {
                snapshots.trySend(ConnectivitySnapshot(connected = false, transport = ConnectivityTransport.NONE, internetValidated = false))
            }
        }
        manager.registerDefaultNetworkCallback(callback)
        registeredCallback = callback
        val recorder = recorderFactory(app)
        pipeline = scope.launch {
            for (snapshot in snapshots) recorder.onSnapshot(snapshot)
        }
        running = true
    }

    @Synchronized fun stop(context: Context) {
        pipeline?.cancel()
        pipeline = null
        registeredCallback?.let {
            runCatching {
                context.applicationContext.getSystemService(ConnectivityManager::class.java)
                    ?.unregisterNetworkCallback(it)
            }
        }
        registeredCallback = null
        running = false
    }

    private fun snapshotOf(connected: Boolean, capabilities: NetworkCapabilities) = ConnectivitySnapshot(
        connected = connected,
        transport = when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> ConnectivityTransport.WIFI
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> ConnectivityTransport.CELLULAR
            else -> ConnectivityTransport.OTHER
        },
        internetValidated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    )
}
