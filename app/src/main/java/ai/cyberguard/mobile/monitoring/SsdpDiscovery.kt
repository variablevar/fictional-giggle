package ai.cyberguard.mobile.monitoring

import android.content.Context
import android.net.wifi.WifiManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

data class SsdpAdvertisement(
    val host: String,
    val st: String,
    val server: String?,
    val location: String?,
    val usn: String?,
    val observedAt: Long
)

/** Pure parsing of SSDP M-SEARCH responses; self-reported device data, never instructions. */
object SsdpResponseParser {
    fun parse(payload: String, host: String, observedAt: Long): SsdpAdvertisement? {
        val lines = payload.replace("\r\n", "\n").lines().map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.firstOrNull()?.startsWith("HTTP/1.1 200") != true) return null
        val headers = lines.drop(1).mapNotNull { line ->
            val separator = line.indexOf(':')
            if (separator <= 0) null
            else line.substring(0, separator).trim().uppercase() to line.substring(separator + 1).trim()
        }.toMap()
        val st = headers["ST"]?.take(128) ?: return null
        return SsdpAdvertisement(
            host = host,
            st = st,
            server = headers["SERVER"]?.take(128),
            location = headers["LOCATION"]?.take(200),
            usn = headers["USN"]?.take(200),
            observedAt = observedAt
        )
    }

    fun dedupe(results: List<SsdpAdvertisement>): List<SsdpAdvertisement> =
        results.distinctBy { it.host + "|" + it.st + "|" + (it.usn ?: "") }
}

/**
 * Time-bounded SSDP M-SEARCH over UDP multicast. Responses are self-reported
 * by devices (UPnP) and stored with that provenance; they never prove identity
 * or security state, and LOCATION URLs are retained as text only — CyberGuard
 * never fetches them. The multicast lock and socket are always released,
 * including on cancellation; failures return what was gathered, never throw.
 */
class SsdpDiscovery(context: Context) {
    private val appContext = context.applicationContext

    suspend fun discover(timeoutMillis: Long = 3_000L, maxResponses: Int = 20): List<SsdpAdvertisement> =
        withContext(Dispatchers.IO) {
            val wifi = appContext.getSystemService(WifiManager::class.java)
            val multicastLock = wifi?.createMulticastLock("cyberguard_ssdp")?.apply {
                setReferenceCounted(true)
                acquire()
            }
            var socket: DatagramSocket? = null
            try {
                val created = DatagramSocket(null)
                socket = created
                created.reuseAddress = true
                created.bind(InetSocketAddress(0))
                created.broadcast = true
                created.soTimeout = 500
                val request = (
                    "M-SEARCH * HTTP/1.1\r\n" +
                        "HOST: 239.255.255.250:1900\r\n" +
                        "MAN: \"ssdp:discover\"\r\n" +
                        "MX: 2\r\n" +
                        "ST: ssdp:all\r\n" +
                        "\r\n"
                    ).toByteArray(Charsets.US_ASCII)
                created.send(DatagramPacket(request, request.size, InetAddress.getByName("239.255.255.250"), 1900))
                val results = mutableListOf<SsdpAdvertisement>()
                val deadline = System.currentTimeMillis() + timeoutMillis
                while (System.currentTimeMillis() < deadline && results.size < maxResponses) {
                    val buffer = ByteArray(2048)
                    val packet = DatagramPacket(buffer, buffer.size)
                    val received = runCatching { created.receive(packet) }.isSuccess
                    if (!received) continue
                    val host = packet.address?.hostAddress ?: continue
                    val payload = String(packet.data, packet.offset, packet.length, Charsets.US_ASCII)
                    SsdpResponseParser.parse(payload, host, System.currentTimeMillis())?.let(results::add)
                }
                SsdpResponseParser.dedupe(results)
            } catch (error: Exception) {
                emptyList()
            } finally {
                runCatching { socket?.close() }
                multicastLock?.let { lock -> runCatching { if (lock.isHeld) lock.release() } }
            }
        }
}
