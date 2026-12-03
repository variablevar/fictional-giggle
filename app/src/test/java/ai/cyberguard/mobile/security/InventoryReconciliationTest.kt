package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.AssetStatus
import ai.cyberguard.mobile.data.ImportedInventoryEntity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InventoryReconciliationTest {
    private fun asset(ip: String) = AssetEntity(
        ipAddress = ip, firstSeen = 1, lastSeen = 2, status = AssetStatus.REACHABLE, discoveryMethod = "test"
    )

    private fun row(ip: String) = ImportedInventoryEntity(
        batchId = "b1", provider = "Router DHCP leases", sourceRow = 1, ipAddress = ip, importedAt = 1
    )

    @Test fun exactIpEqualitySplitsIntoThreeSets() {
        val result = InventoryReconciliationBuilder.build(
            rows = listOf(row("192.168.1.10"), row("192.168.1.20"), row("192.168.1.30")),
            assets = listOf(asset("192.168.1.10"), asset("192.168.1.40"))
        )
        assertEquals(listOf("192.168.1.10"), result.matches.map { it.row.ipAddress })
        assertEquals(listOf("192.168.1.20", "192.168.1.30"), result.providerOnly.map { it.ipAddress })
        assertEquals(listOf("192.168.1.40"), result.handsetOnly.map { it.ipAddress })
        assertEquals("192.168.1.10", result.matches.single().handsetAsset.ipAddress)
    }

    @Test fun emptyInputsProduceEmptySets() {
        val result = InventoryReconciliationBuilder.build(emptyList(), emptyList())
        assertTrue(result.matches.isEmpty())
        assertTrue(result.providerOnly.isEmpty())
        assertTrue(result.handsetOnly.isEmpty())
    }

    @Test fun comparisonNeverAltersInputRecords() {
        val rows = listOf(row("10.0.0.2"))
        val assets = listOf(asset("10.0.0.2"))
        InventoryReconciliationBuilder.build(rows, assets)
        assertEquals("10.0.0.2", rows.single().ipAddress)
        assertEquals("10.0.0.2", assets.single().ipAddress)
    }
}
