package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetChangeCategory
import ai.cyberguard.mobile.data.AssetChangeEntity
import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.AssetStatus
import ai.cyberguard.mobile.data.DiscoveryObservationEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus
import ai.cyberguard.mobile.data.FindingEntity
import ai.cyberguard.mobile.data.FindingSeverity
import ai.cyberguard.mobile.data.FindingType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiscoveryResultsAssemblerTest {
    private fun session(
        id: Long = 7L,
        status: DiscoveryStatus = DiscoveryStatus.COMPLETED,
        complete: Boolean = true
    ) = DiscoverySessionEntity(
        id = id, scope = "192.168.1.0/24", startedAt = 100L, completedAt = 200L,
        status = status, observationsComplete = complete, candidateAddresses = 254,
        hostsActuallyChecked = 254, attemptedTcpProbes = 1016, positiveTcpObservations = 3,
        scanPolicy = "tcp:22,80,443,445", discoveryMethod = "Approved bounded TCP check"
    )

    private fun observation(ip: String, port: Int, positive: Boolean, sessionId: Long = 7L) =
        DiscoveryObservationEntity(sessionId = sessionId, ipAddress = ip, port = port,
            positivelyObserved = positive, attempted = true, observedAt = 150L)

    private fun asset(id: Long, ip: String, trusted: Boolean) = AssetEntity(
        id = id, ipAddress = ip, firstSeen = 1L, lastSeen = 2L,
        status = AssetStatus.REACHABLE, discoveryMethod = "test", trusted = trusted
    )

    @Test fun positiveEndpointsAreListedWithNamedServices() {
        val results = DiscoveryResultsAssembler.build(
            session(),
            listOf(
                observation("192.168.1.10", 443, true),
                observation("192.168.1.10", 80, true),
                observation("192.168.1.11", 22, false)
            ),
            changes = emptyList(),
            assets = listOf(asset(5L, "192.168.1.10", trusted = true)),
            unresolvedFindings = emptyList()
        )

        assertEquals(1, results.endpoints.size)
        val endpoint = results.endpoints.single()
        assertEquals("192.168.1.10", endpoint.ipAddress)
        assertEquals(listOf("http", "https"), endpoint.serviceNames)
        assertEquals(5L, endpoint.assetId)
        assertEquals(OwnershipReviewState.REVIEWED_TRUSTED, endpoint.ownership)
        assertEquals(SecurityAttentionState.NO_CURRENT_FLAGGED_FINDINGS, endpoint.attention)
        assertFalse(endpoint.newlyObserved)
        assertTrue(results.coverageComplete)
    }

    @Test fun untrustedAssetRequiresReviewAndNewObservationIsFlagged() {
        val change = AssetChangeEntity(
            currentSessionId = 7L, baselineSessionId = 3L, ipAddress = "192.168.1.20",
            category = AssetChangeCategory.NEW_OBSERVATION, detectedAt = 200L, explanation = "fixture"
        )
        val results = DiscoveryResultsAssembler.build(
            session(),
            listOf(observation("192.168.1.20", 445, true)),
            changes = listOf(change),
            assets = listOf(asset(9L, "192.168.1.20", trusted = false)),
            unresolvedFindings = emptyList()
        )

        val endpoint = results.endpoints.single()
        assertEquals(OwnershipReviewState.REVIEW_REQUIRED, endpoint.ownership)
        assertTrue(endpoint.newlyObserved)
        assertEquals(1, results.newlyObservedCount)
        assertEquals(1, results.changeCount)
    }

    @Test fun highSeverityFindingForcesActionRequired() {
        val finding = FindingEntity(
            type = FindingType.SECURITY_ALERT, severity = FindingSeverity.HIGH,
            title = "fixture", detail = "fixture", assetIp = "192.168.1.30", createdAt = 1L
        )
        val results = DiscoveryResultsAssembler.build(
            session(),
            listOf(observation("192.168.1.30", 443, true)),
            changes = emptyList(),
            assets = listOf(asset(3L, "192.168.1.30", trusted = true)),
            unresolvedFindings = listOf(finding)
        )

        assertEquals(SecurityAttentionState.ACTION_REQUIRED, results.endpoints.single().attention)
    }

    @Test fun incompleteSessionYieldsInsufficientEvidenceAndHonestLimitation() {
        val results = DiscoveryResultsAssembler.build(
            session(status = DiscoveryStatus.FAILED, complete = false),
            listOf(observation("192.168.1.40", 443, true)),
            changes = emptyList(),
            assets = emptyList(),
            unresolvedFindings = emptyList()
        )

        assertFalse(results.coverageComplete)
        assertEquals(SecurityAttentionState.INSUFFICIENT_EVIDENCE, results.endpoints.single().attention)
        assertEquals(OwnershipReviewState.UNKNOWN, results.endpoints.single().ownership)
        assertTrue(results.limitation.contains("partial"))
    }

    @Test fun truncatedEnumerationIsDeclaredWhenRangeExceedsCandidateCap() {
        val wideSession = session().copy(
            scope = "192.168.0.0/16", candidateAddresses = 254, hostsActuallyChecked = 254
        )
        val truncated = DiscoveryResultsAssembler.build(
            wideSession, emptyList(), emptyList(), emptyList(), emptyList()
        )
        assertEquals(65534L, truncated.authorisedRangeAddresses)
        assertTrue(truncated.enumerationTruncated)

        val full = DiscoveryResultsAssembler.build(
            session(), emptyList(), emptyList(), emptyList(), emptyList()
        )
        assertEquals(254L, full.authorisedRangeAddresses)
        assertFalse(full.enumerationTruncated)
    }
}
