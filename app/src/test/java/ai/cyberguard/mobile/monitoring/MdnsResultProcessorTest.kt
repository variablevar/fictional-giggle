package ai.cyberguard.mobile.monitoring

import org.junit.Assert.assertEquals
import org.junit.Test

class MdnsResultProcessorTest {
    private fun ad(name: String, type: String = "_http._tcp.", host: String? = "192.168.1.10", port: Int = 80) =
        MdnsAdvertisement(name, type, host, port, observedAt = 1L)

    @Test fun dedupeRemovesRepeatedAdvertisements() {
        val results = listOf(ad("Printer"), ad("Printer"), ad("NAS", host = "192.168.1.20"))
        assertEquals(2, MdnsResultProcessor.dedupe(results).size)
    }

    @Test fun dedupeKeepsDistinctHostsForSameName() {
        val results = listOf(ad("Speaker", host = "192.168.1.10"), ad("Speaker", host = "192.168.1.11"))
        assertEquals(2, MdnsResultProcessor.dedupe(results).size)
    }

    @Test fun hostnameCleaningRemovesDuplicateSuffixesAndBoundsLength() {
        assertEquals("Living Room Speaker", MdnsResultProcessor.advertisedNameToHostname("Living Room Speaker (2)"))
        assertEquals("NAS", MdnsResultProcessor.advertisedNameToHostname("  NAS  "))
        assertEquals(64, MdnsResultProcessor.advertisedNameToHostname("x".repeat(200)).length)
    }
}
