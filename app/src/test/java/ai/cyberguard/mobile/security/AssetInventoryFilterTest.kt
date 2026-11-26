package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.AssetStatus
import org.junit.Assert.assertEquals
import org.junit.Test

class AssetInventoryFilterTest {
    private fun asset(id: Long, ip: String, status: AssetStatus = AssetStatus.REACHABLE, trusted: Boolean = false) =
        AssetEntity(id = id, ipAddress = ip, firstSeen = 1L, lastSeen = 2L, status = status, discoveryMethod = "test", trusted = trusted)

    private val inventory = listOf(
        asset(1L, "192.168.1.10", trusted = true),
        asset(2L, "192.168.1.20"),
        asset(3L, "192.168.1.30", status = AssetStatus.NOT_OBSERVED)
    )

    @Test fun onlineFilterShowsOnlyEndpointsFromLatestCompletedCheck() {
        val filtered = AssetInventoryFilter.apply(AssetInventoryFilter.ONLINE, inventory, setOf("192.168.1.20"))
        assertEquals(listOf(2L), filtered.map { it.id })
    }

    @Test fun allFilterRetainsFullHistoryIncludingNotObserved() {
        assertEquals(3, AssetInventoryFilter.apply("All", inventory, emptySet()).size)
    }

    @Test fun otherFiltersKeepExistingBehaviour() {
        assertEquals(listOf(1L), AssetInventoryFilter.apply("Trusted", inventory, emptySet()).map { it.id })
        assertEquals(listOf(2L, 3L), AssetInventoryFilter.apply("Review", inventory, emptySet()).map { it.id })
        assertEquals(listOf(3L), AssetInventoryFilter.apply("Not observed", inventory, emptySet()).map { it.id })
    }
}
