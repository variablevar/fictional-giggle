package ai.cyberguard.mobile.monitoring

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

data class MdnsAdvertisement(
    val name: String,
    val serviceType: String,
    val host: String?,
    val port: Int,
    val observedAt: Long
)

/** Pure result handling for mDNS advertisements; self-reported device data, never instructions. */
object MdnsResultProcessor {
    val serviceTypes = listOf(
        "_http._tcp.", "_https._tcp.", "_workstation._tcp.", "_ipp._tcp.", "_printer._tcp.",
        "_airplay._tcp.", "_raop._tcp.", "_smb._tcp.", "_ssh._tcp.", "_googlecast._tcp."
    )

    fun dedupe(results: List<MdnsAdvertisement>): List<MdnsAdvertisement> =
        results.distinctBy { it.name + "|" + it.serviceType + "|" + it.host }

    fun advertisedNameToHostname(name: String): String =
        name.replace(Regex("\\s*\\(\\d+\\)\\s*$"), "").trim().take(64)
}

/**
 * Time-bounded mDNS/DNS-SD discovery via the public NsdManager API.
 * Advertisements are self-reported by devices and are stored with that
 * provenance; they never prove identity or security state. Listeners and the
 * multicast lock are always released, including on cancellation.
 */
class MdnsDiscovery(context: Context) {
    private val appContext = context.applicationContext

    @Suppress("DEPRECATION")
    suspend fun discover(timeoutMillis: Long = 5_000L, maxResolutions: Int = 10): List<MdnsAdvertisement> =
        withContext(Dispatchers.IO) {
            val manager = appContext.getSystemService(NsdManager::class.java) ?: return@withContext emptyList()
            val wifi = appContext.getSystemService(WifiManager::class.java)
            val multicastLock = wifi?.createMulticastLock("cyberguard_mdns")?.apply {
                setReferenceCounted(true)
                acquire()
            }
            val found = Channel<NsdServiceInfo>(Channel.UNLIMITED)
            val listeners = mutableListOf<NsdManager.DiscoveryListener>()
            try {
                MdnsResultProcessor.serviceTypes.forEach { type ->
                    val listener = object : NsdManager.DiscoveryListener {
                        override fun onDiscoveryStarted(regType: String) {}
                        override fun onServiceFound(service: NsdServiceInfo) {
                            found.trySend(service)
                        }
                        override fun onServiceLost(service: NsdServiceInfo) {}
                        override fun onDiscoveryStopped(serviceType: String) {}
                        override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
                        override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
                    }
                    runCatching { manager.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener) }
                        .onSuccess { listeners += listener }
                }
                val results = mutableListOf<MdnsAdvertisement>()
                val deadline = System.currentTimeMillis() + timeoutMillis
                var resolutions = 0
                while (System.currentTimeMillis() < deadline && resolutions < maxResolutions) {
                    val remaining = deadline - System.currentTimeMillis()
                    val service = withTimeoutOrNull(remaining.coerceAtLeast(1L)) { found.receive() } ?: break
                    resolutions++
                    resolveOne(manager, service)?.let(results::add)
                }
                MdnsResultProcessor.dedupe(results)
            } finally {
                listeners.forEach { runCatching { manager.stopServiceDiscovery(it) } }
                multicastLock?.let { lock -> runCatching { if (lock.isHeld) lock.release() } }
                found.close()
            }
        }

    @Suppress("DEPRECATION")
    private suspend fun resolveOne(manager: NsdManager, service: NsdServiceInfo): MdnsAdvertisement? =
        withTimeoutOrNull(2_000L) {
            suspendCancellableCoroutine { continuation ->
                manager.resolveService(service, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                        if (continuation.isActive) continuation.resume(null)
                    }

                    override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                        if (continuation.isActive) {
                            continuation.resume(
                                MdnsAdvertisement(
                                    name = serviceInfo.serviceName,
                                    serviceType = serviceInfo.serviceType,
                                    host = serviceInfo.host?.hostAddress,
                                    port = serviceInfo.port,
                                    observedAt = System.currentTimeMillis()
                                )
                            )
                        }
                    }
                })
            }
        }
}
