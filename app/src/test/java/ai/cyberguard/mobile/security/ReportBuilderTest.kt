package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssessmentSessionEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportBuilderTest {
    @Test fun reportIncludesApprovedScopeAndRecordedCoverage() {
        val report = ReportBuilder.build(
            businessName = "Crown Inn",
            assets = emptyList(),
            findings = emptyList(),
            incidents = emptyList(),
            assessment = AssessmentSessionEntity(
                id = 8L,
                businessName = "Crown Inn",
                scope = "192.168.50.0/24",
                approvedAt = 1L,
                discoverySessionId = 12L,
                status = "DISCOVERY_COMPLETED"
            ),
            discovery = DiscoverySessionEntity(
                id = 12L,
                scope = "192.168.50.0/24",
                startedAt = 1L,
                status = DiscoveryStatus.COMPLETED,
                candidateAddresses = 254,
                hostsActuallyChecked = 254,
                attemptedTcpProbes = 1_016,
                positiveTcpObservations = 3
            )
        )

        assertTrue(report.contains("Approved range: 192.168.50.0/24"))
        assertTrue(report.contains("Linked discovery session: #12"))
        assertTrue(report.contains("Approved TCP probes attempted: 1016"))
        assertTrue(report.contains("Positive TCP observations: 3"))
        assertTrue(report.contains("No local findings or incident summaries are currently recorded. This is not proof that the network is safe."))
        assertTrue(report.contains("FOLLOW-UP CHECKLIST"))
        assertTrue(report.contains("across assessment history"))
        assertTrue(report.contains("one local client/site profile"))
        assertTrue(report.contains("bounded, authorised TCP reachability"))
    }

    @Test fun reportIdentifierIsDeterministicForTheSameRecordedAssessment() {
        val assessment = AssessmentSessionEntity(
            id = 8L,
            businessName = "Crown Inn",
            scope = "192.168.50.0/24",
            approvedAt = 1L,
            discoverySessionId = 12L,
            status = "DISCOVERY_COMPLETED"
        )
        val first = ReportBuilder.identifier(assessment, null)
        val second = ReportBuilder.identifier(assessment, null)

        assertEquals(first, second)
        assertTrue(first.matches(Regex("CG-[0-9A-F]{12}")))
    }

    @Test fun reportWarnsWhenApprovedRangeExceedsBoundedCandidateSet() {
        val report = ReportBuilder.build(
            businessName = "Crown Inn",
            assets = emptyList(),
            findings = emptyList(),
            incidents = emptyList(),
            discovery = DiscoverySessionEntity(
                scope = "10.0.0.0/16",
                startedAt = 1L,
                candidateAddresses = 254
            )
        )

        assertTrue(report.contains("Coverage warning: the approved range is larger than the 254-address enumeration limit"))
    }
}
