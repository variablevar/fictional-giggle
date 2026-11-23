package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetChangeCategory
import ai.cyberguard.mobile.data.DiscoveryObservationEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AssetChangeDetectorTest {
    private fun snapshot(
        id: Long,
        scope: String = "192.168.1.0/30",
        policy: String = "tcp:22,80",
        complete: Boolean = true,
        status: DiscoveryStatus = DiscoveryStatus.COMPLETED,
        observations: List<Pair<String, Int>> = emptyList()
    ): DiscoverySnapshot {
        val session = DiscoverySessionEntity(
            id = id, scope = scope, startedAt = id, completedAt = if (status == DiscoveryStatus.COMPLETED) id + 1 else null,
            status = status, scanPolicy = policy, observationsComplete = complete,
            discoveryMethod = "Approved bounded TCP check"
        )
        return DiscoverySnapshot(session, observations.mapIndexed { index, (ip, port) ->
            DiscoveryObservationEntity(id = index.toLong() + 1, sessionId = id, ipAddress = ip, port = port,
                positivelyObserved = true, attempted = true, observedAt = id)
        })
    }

    @Test fun firstSuccessfulScanHasNoComparisonChanges() {
        val only = snapshot(1, observations = listOf("192.168.1.2" to 80))
        assertTrue(AssetChangeDetector.detect(only, only).isEmpty())
    }

    @Test fun newlyObservedEndpointIsDetected() {
        val changes = AssetChangeDetector.detect(snapshot(1), snapshot(2, observations = listOf("192.168.1.2" to 80)))
        assertTrue(changes.any { it.category == AssetChangeCategory.NEW_OBSERVATION && it.ipAddress == "192.168.1.2" })
    }

    @Test fun previouslyObservedEndpointNotSeenIsDetectedOnce() {
        val changes = AssetChangeDetector.detect(snapshot(1, observations = listOf("192.168.1.2" to 22, "192.168.1.2" to 80)), snapshot(2))
        assertEquals(1, changes.count { it.category == AssetChangeCategory.ENDPOINT_NOT_OBSERVED })
    }

    @Test fun newlyRespondingApprovedPortIsDetected() {
        val changes = AssetChangeDetector.detect(snapshot(1, observations = listOf("192.168.1.2" to 22)), snapshot(2, observations = listOf("192.168.1.2" to 22, "192.168.1.2" to 80)))
        assertTrue(changes.any { it.category == AssetChangeCategory.SERVICE_OBSERVED && it.port == 80 })
    }

    @Test fun previouslyRespondingPortNotObservedIsDetected() {
        val changes = AssetChangeDetector.detect(snapshot(1, observations = listOf("192.168.1.2" to 22, "192.168.1.2" to 80)), snapshot(2, observations = listOf("192.168.1.2" to 22)))
        assertTrue(changes.any { it.category == AssetChangeCategory.SERVICE_NOT_OBSERVED && it.port == 80 })
    }

    @Test fun endpointReobservedUsesHistoryNotIdentityInference() {
        val changes = AssetChangeDetector.detect(snapshot(2), snapshot(3, observations = listOf("192.168.1.2" to 80)), previouslyObservedEndpoints = setOf("192.168.1.2"))
        assertTrue(changes.any { it.category == AssetChangeCategory.ENDPOINT_REOBSERVED })
    }

    @Test fun identicalSnapshotsProduceNoChanges() {
        val baseline = snapshot(1, observations = listOf("192.168.1.2" to 80))
        assertTrue(AssetChangeDetector.detect(baseline, snapshot(2, observations = listOf("192.168.1.2" to 80))).isEmpty())
    }

    @Test fun duplicateObservationsDoNotDuplicateChanges() {
        val changes = AssetChangeDetector.detect(snapshot(1), snapshot(2, observations = listOf("192.168.1.2" to 80, "192.168.1.2" to 80)))
        assertEquals(1, changes.count { it.category == AssetChangeCategory.NEW_OBSERVATION })
        assertEquals(1, changes.count { it.category == AssetChangeCategory.SERVICE_OBSERVED })
    }

    @Test fun failedScansAreIncomparable() {
        val failed = snapshot(2, status = DiscoveryStatus.FAILED)
        assertTrue(AssetChangeDetector.detect(snapshot(1, observations = listOf("192.168.1.2" to 80)), failed).isEmpty())
    }

    @Test fun incompleteScansAreIncomparable() {
        assertTrue(AssetChangeDetector.detect(snapshot(1, observations = listOf("192.168.1.2" to 80)), snapshot(2, complete = false)).isEmpty())
    }

    @Test fun differentSubnetsAreIncomparable() {
        assertTrue(AssetChangeDetector.detect(snapshot(1), snapshot(2, scope = "10.0.0.0/30")).isEmpty())
    }

    @Test fun differentPortSetsAreIncomparable() {
        assertTrue(AssetChangeDetector.detect(snapshot(1), snapshot(2, policy = "tcp:443")).isEmpty())
    }

    @Test fun outputRetainsSourceSessionReferencesAndFactualLimitation() {
        val changes = AssetChangeDetector.detect(snapshot(10, observations = listOf("192.168.1.2" to 80)), snapshot(11))
        val change = changes.first { it.category == AssetChangeCategory.ENDPOINT_NOT_OBSERVED }
        assertEquals(10L, change.baselineSessionId)
        assertEquals(11L, change.currentSessionId)
        assertTrue(change.explanation.contains("does not prove"))
    }
}
