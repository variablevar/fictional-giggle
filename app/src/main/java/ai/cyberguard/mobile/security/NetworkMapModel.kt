package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity

data class NetworkMapNode(
    val assetId: Long?,
    val ipAddress: String,
    /** Operator-given name, else mDNS hostname, else an honest placeholder — never a fabricated vendor or OS. */
    val label: String,
    val trusted: Boolean,
    val observedInLatestCheck: Boolean
)

data class NetworkMapModel(
    val handsetIp: String?,
    val gateway: String?,
    val ssid: String?,
    val latestScope: String?,
    val nodes: List<NetworkMapNode>,
    val explanation: String
)

/**
 * Builds the network map from CyberGuard's own records only: the handset's
 * Wi-Fi attachment and the active site's recorded assets. It is a logical
 * view of recorded evidence, never a measured topology — unrooted Android
 * cannot observe how devices interconnect.
 */
object NetworkMapBuilder {
    const val EXPLANATION =
        "Logical view built from CyberGuard's own records for the active site. It is not a measured network topology: this unrooted device cannot observe how endpoints interconnect, only what answered its approved checks."

    fun build(
        handsetIp: String?,
        gateway: String?,
        ssid: String?,
        latestScope: String?,
        assets: List<AssetEntity>,
        observedIps: Set<String>
    ): NetworkMapModel = NetworkMapModel(
        handsetIp = handsetIp,
        gateway = gateway,
        ssid = ssid,
        latestScope = latestScope,
        nodes = assets
            .map { asset ->
                NetworkMapNode(
                    assetId = asset.id,
                    ipAddress = asset.ipAddress,
                    label = asset.userName ?: asset.hostname ?: "Unnamed endpoint",
                    trusted = asset.trusted,
                    observedInLatestCheck = asset.ipAddress in observedIps
                )
            }
            .sortedBy { node -> node.ipAddress.split('.').mapNotNull { it.toIntOrNull() }.fold(0L) { acc, octet -> (acc shl 8) or octet.toLong() } },
        explanation = EXPLANATION
    )
}
