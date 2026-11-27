package ai.cyberguard.mobile.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkContextEnrichmentTest {
    private val arpSample = """
        IP address       HW type     Flags       HW address            Mask     Device
        192.168.1.1      0x1         0x2         dc:a6:32:11:22:33     *        wlan0
        192.168.1.42     0x1         0x2         F4:F5:D8:AA:BB:CC     *        wlan0
        192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
        192.168.1.100    0x1         0x2         not-a-mac             *        wlan0
    """.trimIndent()

    @Test fun arpParserKeepsOnlyCompleteValidEntries() {
        val entries = ArpTable.parse(arpSample)
        assertEquals(2, entries.size)
        assertEquals("DC:A6:32:11:22:33", entries["192.168.1.1"])
        assertEquals("F4:F5:D8:AA:BB:CC", entries["192.168.1.42"])
        assertNull(entries["192.168.1.99"])
        assertNull(entries["192.168.1.100"])
    }

    @Test fun ouiLookupReturnsRegisteredVendorOnly() {
        assertEquals("Google", OuiVendor.lookup("F4:F5:D8:AA:BB:CC"))
        assertEquals("Raspberry Pi", OuiVendor.lookup("dc:a6:32:11:22:33"))
        assertNull(OuiVendor.lookup("00:11:22:33:44:55"))
        assertNull(OuiVendor.lookup("garbage"))
    }

    @Test fun randomisedAndLocallyAdministeredMacsGetNoVendorLabel() {
        // Second hex digit 2/6/A/E => locally administered bit set.
        assertTrue(OuiVendor.isLocallyAdministered("02:11:22:33:44:55"))
        assertTrue(OuiVendor.isLocallyAdministered("DA:A6:32:11:22:33"))
        assertTrue(!OuiVendor.isLocallyAdministered("DC:A6:32:11:22:33"))
        assertNull(OuiVendor.lookup("DA:A6:32:11:22:33"))
    }

    @Test fun arpParserRejectsInvalidIpsAndMulticastMacs() {
        val malformed = """
            IP address       HW type     Flags       HW address            Mask     Device
            999.168.1.1      0x1         0x2         dc:a6:32:11:22:33     *        wlan0
            224.0.0.1        0x1         0x2         01:00:5E:00:00:FB     *        wlan0
            192.168.1.5      0x1         0x2         01:00:5E:00:00:01     *        wlan0
        """.trimIndent()
        assertTrue(ArpTable.parse(malformed).isEmpty())
    }

    @Test fun scopeSuggestionMatchesOwnSubnet() {
        assertEquals("192.168.1.0/24", NetworkContextEnrichment.suggestScope("192.168.1.166", 24))
        assertEquals("10.0.0.0/24", NetworkContextEnrichment.suggestScope("10.0.0.77", 24))
        assertNull(NetworkContextEnrichment.suggestScope("8.8.8.8", 24))
        assertNull(NetworkContextEnrichment.suggestScope("192.168.1.166", 8))
        assertNull(NetworkContextEnrichment.suggestScope(null, 24))
    }

    @Test fun prefixFromNetmask() {
        assertEquals(24, NetworkContextEnrichment.prefixFromNetmask(0xFFFFFF00.toInt()))
        assertNull(NetworkContextEnrichment.prefixFromNetmask(0xFF000000.toInt()))
    }

    @Test fun enrichmentFillsOnlyMissingEvidence() {
        val arp = mapOf("192.168.1.42" to "F4:F5:D8:AA:BB:CC")
        val (mac, vendor) = NetworkContextEnrichment.enrichAsset("192.168.1.42", null, null, arp)
        assertEquals("F4:F5:D8:AA:BB:CC", mac)
        assertEquals("Vendor (OUI): Google", vendor)

        val (keptMac, keptVendor) = NetworkContextEnrichment.enrichAsset("192.168.1.42", "00:11:22:33:44:55", "existing", arp)
        assertEquals("00:11:22:33:44:55", keptMac)
        assertEquals("existing", keptVendor)

        val (noMac, noVendor) = NetworkContextEnrichment.enrichAsset("192.168.1.77", null, null, arp)
        assertNull(noMac)
        assertNull(noVendor)
    }
}
