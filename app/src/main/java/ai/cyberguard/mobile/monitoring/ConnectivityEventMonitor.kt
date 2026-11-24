package ai.cyberguard.mobile.monitoring

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import ai.cyberguard.mobile.data.AuditEventCategory
import ai.cyberguard.mobile.data.SecurityDatabase
import ai.cyberguard.mobile.security.AuditEventFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Observes this handset's default network and records meaningful transitions
 * into the audit ledger. Runs only while the app process is alive; it does not
 * claim uninterrupted observation, and handset evidence never proves a router
 * or ISP-wide outage.
 */
object ConnectivityEventMonitor {
    @Volatile private var started = false
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun start(context: Context) {
        if (started) return
        synchronized(this) {
            if (started) return
            started = true
        }
        val app = context.applicationContext
        val manager = app.getSystemService(ConnectivityManager::class.java) ?: return
        manager.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                processSnapshot(app, snapshotOf(connected = true, networkCapabilities))
            }

            override fun onLost(network: Network) {
                processSnapshot(app, ConnectivitySnapshot(connected = false, transport = ConnectivityTransport.NONE, internetValidated = false))
            }
        })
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

    internal fun processSnapshot(context: Context, current: ConnectivitySnapshot) {
        val prefs = context.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)
        val previous = if (!prefs.contains(KEY_CONNECTED)) null else ConnectivitySnapshot(
            connected = prefs.getBoolean(KEY_CONNECTED, false),
            transport = ConnectivityTransport.valueOf(prefs.getString(KEY_TRANSPORT, ConnectivityTransport.NONE.name) ?: ConnectivityTransport.NONE.name),
            internetValidated = prefs.getBoolean(KEY_VALIDATED, false)
        )
        val now = System.currentTimeMillis()
        val lastEventAt = prefs.getLong(KEY_LAST_EVENT_AT, 0L)
        val events = ConnectivityTransitionPolicy.transitions(previous, current, now, lastEventAt)

        prefs.edit()
            .putBoolean(KEY_CONNECTED, current.connected)
            .putString(KEY_TRANSPORT, current.transport.name)
            .putBoolean(KEY_VALIDATED, current.internetValidated)
            .apply()
        if (events.isEmpty()) return

        prefs.edit().putLong(KEY_LAST_EVENT_AT, now).apply()
        val dao = SecurityDatabase.get(context).securityDao()
        events.forEach { category ->
            val (summary, details) = describe(category, previous, current)
            scope.launch {
                dao.addChainedAuditEvent(AuditEventFactory.connectivity(category, summary, details, now))
                prefs.edit().putString(KEY_LAST_SUMMARY, summary).apply()
            }
        }
    }

    private fun describe(
        category: AuditEventCategory,
        previous: ConnectivitySnapshot?,
        current: ConnectivitySnapshot
    ): Pair<String, String> = when (category) {
        AuditEventCategory.CONNECTIVITY_LOST ->
            "Network disconnected on this device" to
                "The handset lost its default network. Device-level evidence only; not proof of a router or ISP outage."
        AuditEventCategory.CONNECTIVITY_RESTORED ->
            "Network connectivity restored on this device (" + current.transport.name.lowercase() + ")" to
                "The handset regained a default network after a recorded disconnection."
        AuditEventCategory.TRANSPORT_CHANGED ->
            (if (current.transport == ConnectivityTransport.CELLULAR) "Mobile-data fallback: transport changed to cellular" else "Network transport changed to " + current.transport.name.lowercase()) to
                "Transport changed from " + (previous?.transport?.name?.lowercase() ?: "unknown") + " to " + current.transport.name.lowercase() + " while remaining connected."
        AuditEventCategory.INTERNET_REACHABILITY_LOST ->
            "Internet reachability degraded on this device" to
                "Android system validation reported no validated internet on the default network. One handset's signal is not an ISP-wide outage."
        AuditEventCategory.INTERNET_REACHABILITY_RESTORED ->
            "Internet reachability restored on this device" to
                "Android system validation reports a validated internet connection again."
        else -> "Connectivity observation" to "Unsupported connectivity category " + category.name
    }

    private const val KEY_CONNECTED = "conn_connected"
    private const val KEY_TRANSPORT = "conn_transport"
    private const val KEY_VALIDATED = "conn_validated"
    private const val KEY_LAST_EVENT_AT = "conn_last_event_at"
    private const val KEY_LAST_SUMMARY = "conn_last_summary"
}
