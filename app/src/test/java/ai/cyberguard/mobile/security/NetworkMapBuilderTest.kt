package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.AssetStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkMapBuilderTest {
    private fun asset(id: Long, ip: String, userName: String? = null, hostname: String? = null, trusted: Boolean = false) =
        AssetEntity(id = id, ipAddress = ip, hostname = hostname, firstSeen = 1, lastSeen = 2, status = AssetStatus.REACHABLE, userName = userName, trusted = trusted, discoveryMethod = "test")

    @Test fun nodesComeOnlyFromRecordedAssetsAndSortNumerically() {
        val model = NetworkMapBuilder.build(
            handsetIp = "192.168.1.5", gateway = "192.168.1.1", ssid = "PubWiFi",
            latestScope = "192.168.1.0/24",
            assets = listOf(asset(2, "192.168.1.20"), asset(1, "192.168.1.3"), asset(3, "192.168.1.110")),
            observedIps = setOf("192.168.1.20")
        )
        assertEquals(listOf("192.168.1.3", "192.168.1.20", "192.168.1.110"), model.nodes.map { it.ipAddress })
        assertTrue(model.nodes[1].observedInLatestCheck)
        assertFalse(model.nodes[0].observedInLatestCheck)
    }

    @Test fun labelsPreferOperatorNameThenHostnameThenHonestPlaceholder() {
        val model = NetworkMapBuilder.build(
            null, null, null, null,
            assets = listOf(
                asset(1, "10.0.0.2", userName = "Till printer", hostname = "hp-laser", trusted = true),
                asset(2, "10.0.0.3", hostname = "hp-laser"),
                asset(3, "10.0.0.4")
            ),
            observedIps = emptySet()
        )
        assertEquals("Till printer", model.nodes[0].label)
        assertEquals("hp-laser", model.nodes[1].label)
        assertEquals("Unnamed endpoint", model.nodes[2].label)
        assertTrue(model.nodes[0].trusted)
    }

    @Test fun unknownHandsetContextStaysUnknownAndExplanationIsHonest() {
        val model = NetworkMapBuilder.build(null, null, null, null, emptyList(), emptySet())
        assertNull(model.handsetIp)
        assertNull(model.gateway)
        assertNull(model.ssid)
        assertNull(model.latestScope)
        assertTrue(model.explanation.contains("not a measured network topology"))
    }
}
