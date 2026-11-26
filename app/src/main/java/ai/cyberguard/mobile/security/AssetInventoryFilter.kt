package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.AssetStatus

/** Inventory list filters. "Online" is evidence from the latest completed check; all records are retained. */
object AssetInventoryFilter {
    const val ONLINE = "Online"

    fun apply(filter: String, assets: List<AssetEntity>, onlineIps: Set<String>): List<AssetEntity> = when (filter) {
        ONLINE -> assets.filter { it.ipAddress in onlineIps }
        "Trusted" -> assets.filter { it.trusted }
        "Review" -> assets.filter { !it.trusted }
        "Recent" -> assets.filter { it.status == AssetStatus.REACHABLE }
        "Not observed" -> assets.filter { it.status == AssetStatus.NOT_OBSERVED }
        else -> assets
    }
}
