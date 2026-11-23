package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.DiscoveryObservationEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiscoveryCoverageDiagnosticsTest {
    private fun session(completed: Boolean = true) = DiscoverySessionEntity(
        id = 5, scope = "192.168.1.0/29", startedAt = 10, completedAt = if (completed) 110 else null,
        status = if (completed) DiscoveryStatus.COMPLETED else DiscoveryStatus.CANCELLED,
        checkedHosts = 6, reachableHosts = 2, scanPolicy = "tcp:22,80",
        observationsComplete = completed, discoveryMethod = "Approved bounded TCP check"
    )
    private fun observation(ip: String, port: Int, positive: Boolean, attempted: Boolean = true) =
        DiscoveryObservationEntity(sessionId = 5, ipAddress = ip, port = port, positivelyObserved = positive, attempted = attempted, observedAt = 20)

    @Test fun coverageSeparatesCheckedHostsFromPositiveEndpointsAndPorts() {
        val report = DiscoveryCoverageDiagnostics.report(session(), listOf(
            observation("192.168.1.2", 22, true),
            observation("192.168.1.2", 80, false),
            observation("192.168.1.3", 22, false),
            observation("192.168.1.3", 80, true)
        ))
        assertEquals(2, report.hostsChecked)
        assertEquals(setOf("192.168.1.2", "192.168.1.3"), report.positivelyObservedEndpoints)
        assertEquals(mapOf(22 to 1, 80 to 1), report.positiveResponsesByPort)
        assertEquals(8, report.skippedOrUnattemptedChecks)
    }

    @Test fun incompleteSessionIsNotComparableToAnotherScanner() {
        val report = DiscoveryCoverageDiagnostics.report(session(completed = false), emptyList())
        val comparison = DiscoveryCoverageDiagnostics.compareWithRoboShadow(report, listOf("192.168.1.2"))
        assertFalse(comparison.comparable)
        assertTrue(comparison.explanation.contains("incomparable"))
    }

    @Test fun scannerComparisonDeduplicatesAndNormalisesCurrentIps() {
        val report = DiscoveryCoverageDiagnostics.report(session(), listOf(
            observation("192.168.1.2", 22, true),
            observation("192.168.1.3", 80, true)
        ))
        val comparison = DiscoveryCoverageDiagnostics.compareWithRoboShadow(
            report, listOf("192.168.1.2", "192.168.1.002", "192.168.1.4", "not-an-ip")
        )
        assertTrue(comparison.comparable)
        assertEquals(setOf("192.168.1.2"), comparison.seenByBoth)
        assertEquals(setOf("192.168.1.4"), comparison.onlyRoboShadow)
        assertEquals(setOf("192.168.1.3"), comparison.onlyCyberGuard)
    }

    @Test fun exportContainsOnlyDistinctCurrentEndpointObservations() {
        val report = DiscoveryCoverageDiagnostics.report(session(), listOf(
            observation("192.168.1.2", 22, true),
            observation("192.168.1.2", 80, true)
        ))
        val csv = report.exportCsv()
        assertEquals(2, csv.lineSequence().filter { it.isNotBlank() }.count())
        assertTrue(csv.contains("192.168.1.2"))
    }
}
