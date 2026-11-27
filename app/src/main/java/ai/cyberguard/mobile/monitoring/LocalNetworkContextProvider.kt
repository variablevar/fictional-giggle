package ai.cyberguard.mobile.monitoring

import android.content.Context
import android.net.wifi.WifiManager
import ai.cyberguard.mobile.security.NetworkContextEnrichment

data class LocalNetworkContext(
    val ipAddress: String?,
    val gateway: String?,
    val prefixLength: Int?,
    val dnsServers: List<String>,
    val ssid: String?,
    val bssid: String?,
    val linkSpeedMbps: Int?,
    val suggestedScope: String?
)

/**
 * Reads the handset's own Wi-Fi configuration via WifiManager/DhcpInfo.
 * This is evidence about this device's attachment only; it never enumerates
 * other LAN clients.
 */
class LocalNetworkContextProvider(context: Context) {
    private val wifiManager = context.applicationContext.getSystemService(WifiManager::class.java)

    fun current(): LocalNetworkContext {
        val dhcp = runCatching { wifiManager?.dhcpInfo }.getOrNull()
        val info = runCatching { wifiManager?.connectionInfo }.getOrNull()
        val prefix = dhcp?.let { NetworkContextEnrichment.prefixFromNetmask(it.netmask) }
        val ip = dhcp?.ipAddress?.takeIf { it != 0 }?.let(::intToIp)
        val ssid = info?.ssid?.removePrefix("\"")?.removeSuffix("\"")?.takeIf { it != "<unknown ssid>" }
        return LocalNetworkContext(
            ipAddress = ip,
            gateway = dhcp?.gateway?.takeIf { it != 0 }?.let(::intToIp),
            prefixLength = prefix,
            dnsServers = listOfNotNull(
                dhcp?.dns1?.takeIf { it != 0 }?.let(::intToIp),
                dhcp?.dns2?.takeIf { it != 0 }?.let(::intToIp)
            ),
            ssid = ssid,
            bssid = info?.bssid?.takeIf { it != "02:00:00:00:00:00" },
            linkSpeedMbps = info?.linkSpeed?.takeIf { it > 0 },
            suggestedScope = NetworkContextEnrichment.suggestScope(ip, prefix)
        )
    }

    private fun intToIp(value: Int): String =
        listOf(value and 0xFF, (value shr 8) and 0xFF, (value shr 16) and 0xFF, (value shr 24) and 0xFF)
            .joinToString(".")
}
