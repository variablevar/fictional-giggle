package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*
import org.junit.Assert.*
import org.junit.Test

class SecurityPostureEvaluatorTest {
    private fun input(
        now: Long = 1_000_000L,
        scope: String = "",
        sessions: List<DiscoverySessionEntity> = emptyList(),
        assets: List<AssetEntity> = emptyList(),
        findings: List<FindingEntity> = emptyList(),
        attestations: List<SecurityControlAttestationEntity> = emptyList()
    ) = PostureInput(now, scope, assets, sessions, emptyList(), findings, emptyList(), null, attestations)

    private fun completedSession(at: Long = 900_000L) = DiscoverySessionEntity(
        id = 1, scope = "192.168.1.0/24", startedAt = at - 10, completedAt = at,
        status = DiscoveryStatus.COMPLETED, observationsComplete = true,
        scanPolicy = "tcp:22,80", discoveryMethod = "Approved bounded TCP check"
    )

    @Test fun allUnknownControlsProduceInsufficientEvidence() {
        val assessment = SecurityPostureEvaluator.evaluate(input())
        assertNull(assessment.assessedScore)
        assertTrue(assessment.coveragePercent < 50)
    }

    @Test fun passControlsReceiveEligibleCreditWhenCoverageIsSufficient() {
        val attestations = listOf("E1","E2","E3","E4","E5","E6").map {
            SecurityControlAttestationEntity(it, AttestationAnswer.YES, 1, 2_000_000, updatedAt = 1)
        }
        val assessment = SecurityPostureEvaluator.evaluate(input(scope = "192.168.1.0/24", sessions = listOf(completedSession()), attestations = attestations))
        assertNotNull(assessment.assessedScore)
        assertTrue(assessment.assessedScore!! > 0)
    }

    @Test fun staleDiscoveryCannotRemainCurrentPass() {
        val assessment = SecurityPostureEvaluator.evaluate(input(now = 9_000_000_000L, sessions = listOf(completedSession())))
        val fresh = assessment.controls.first { it.id == "B2" }
        assertEquals(PostureStatus.NEEDS_ATTENTION, fresh.status)
    }

    @Test fun expiredPositiveAttestationBecomesUnknownAndSelfReported() {
        val assessment = SecurityPostureEvaluator.evaluate(input(attestations = listOf(
            SecurityControlAttestationEntity("E1", AttestationAnswer.YES, 1, 2, updatedAt = 1)
        )))
        val control = assessment.controls.first { it.id == "E1" }
        assertEquals(PostureStatus.UNKNOWN, control.status)
        assertEquals(PostureEvidenceKind.SELF_REPORTED, control.evidence.single().kind)
    }

    @Test fun noFindingsWithoutMonitoringEvidenceDoesNotPass() {
        val assessment = SecurityPostureEvaluator.evaluate(input(findings = emptyList()))
        assertEquals(PostureStatus.UNKNOWN, assessment.controls.first { it.id == "C1" }.status)
    }

    @Test fun unreviewedAssetsNeedAttention() {
        val asset = AssetEntity(ipAddress = "192.168.1.2", firstSeen = 1, lastSeen = 1, status = AssetStatus.REACHABLE, discoveryMethod = "test")
        val assessment = SecurityPostureEvaluator.evaluate(input(assets = listOf(asset)))
        assertEquals(PostureStatus.NEEDS_ATTENTION, assessment.controls.first { it.id == "A3" }.status)
    }

    @Test fun unjustifiedNotApplicableIsUnknown() {
        val assessment = SecurityPostureEvaluator.evaluate(input(attestations = listOf(
            SecurityControlAttestationEntity("E1", AttestationAnswer.NOT_APPLICABLE, 1, null, "", 1)
        )))
        assertEquals(PostureStatus.UNKNOWN, assessment.controls.first { it.id == "E1" }.status)
    }

    @Test fun recommendationsAreDeterministicallyOrdered() {
        val first = SecurityPostureEvaluator.evaluate(input())
        val second = SecurityPostureEvaluator.evaluate(input())
        assertEquals(first.recommendations, second.recommendations)
    }
}
