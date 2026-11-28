package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*
import org.junit.Assert.*
import org.junit.Test

class SecurityAnalysisTest {
    @Test fun privateScopeValidationRejectsPublicAndOversizedScopes() {
        assertTrue(NetworkScopeValidator.isApprovedScope("192.168.10.0/24"))
        assertTrue(NetworkScopeValidator.isApprovedScope("10.10.0.0/16"))
        assertTrue(NetworkScopeValidator.isApprovedScope("172.16.10.0/24"))
        assertFalse(NetworkScopeValidator.isApprovedScope("8.8.8.0/24"))
        assertFalse(NetworkScopeValidator.isApprovedScope("192.168.1.0/8"))
        assertEquals(254, NetworkScopeValidator.hosts("192.168.10.0/24").size)
    }

    @Test fun parserNormalisesAndDeduplicatesEventIdentity() {
        val line = """{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert","src_ip":"10.0.0.2","dest_ip":"10.0.0.3","alert":{"signature_id":42,"signature":"Test rule","severity":2}}"""
        val first = EventParser.parse(line)!!
        val duplicate = EventParser.parse(line)!!
        assertEquals(first.dedupeKey, duplicate.dedupeKey)
        assertEquals(FindingSeverity.HIGH, first.severity)
        assertNull(EventParser.parse("""{"event_type":"flow"}"""))
    }

    @Test fun missingObservationRequiresTwoEquivalentScopeChecksAndDoesNotRepeat() {
        val asset = AssetEntity(ipAddress = "192.168.1.10", firstSeen = 1, lastSeen = 1, status = AssetStatus.REACHABLE, discoveryMethod = "test", lastDiscoveryScope = "192.168.1.0/24")
        assertTrue(AssetObservationPolicy.eligibleForMissing(asset, "192.168.1.0/24"))
        assertFalse(AssetObservationPolicy.eligibleForMissing(asset, "192.168.2.0/24"))
        val once = AssetObservationPolicy.afterMiss(asset)
        assertEquals(1, once.missingObservations)
        assertFalse(AssetObservationPolicy.isNewMissingCandidate(once))
        val twice = AssetObservationPolicy.afterMiss(once)
        assertEquals(2, twice.missingObservations)
        assertTrue(AssetObservationPolicy.isNewMissingCandidate(twice))
        val third = AssetObservationPolicy.afterMiss(twice)
        assertFalse(AssetObservationPolicy.isNewMissingCandidate(third))
    }

    @Test fun parserPreservesTransportEvidence() {
        val line = """{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert","src_ip":"10.0.0.2","src_port":1234,"dest_ip":"10.0.0.3","dest_port":443,"proto":"TCP","alert":{"signature_id":42,"signature":"Test rule","severity":2}}"""
        val event = EventParser.parse(line)!!
        assertEquals(1234, event.sourcePort)
        assertEquals(443, event.destinationPort)
        assertEquals("TCP", event.protocol)
        assertEquals(2, event.originalPriority)
    }

    @Test fun severityMappingIsExplicit() {
        assertEquals(FindingSeverity.CRITICAL, EventParser.severity(1))
        assertEquals(FindingSeverity.HIGH, EventParser.severity(2))
        assertEquals(FindingSeverity.MEDIUM, EventParser.severity(3))
        assertEquals(FindingSeverity.LOW, EventParser.severity(4))
    }

    @Test fun correlatorKeepsEvidenceAndAvoidsMalwareClaim() {
        val event = SecurityEventEntity(id = 1, dedupeKey = "a", sourceTimestamp = "time", signatureId = "99", signature = "Suspicious DNS", severity = FindingSeverity.MEDIUM, sourceIp = "10.0.0.1", destinationIp = "10.0.0.2", rawReference = "fixture")
        val incident = IncidentCorrelator.toIncident(listOf(event))
        assertEquals(1, incident.eventCount)
        assertTrue(incident.interpretation.contains("not a confirmed compromise"))
        assertTrue(incident.evidence.contains("1"))
    }

    @Test fun correlatorKeepsIncidentInsideTheEvidenceSite() {
        val event = SecurityEventEntity(id = 1, siteId = 7, dedupeKey = "a", sourceTimestamp = "time", signatureId = "99", signature = "Suspicious DNS", severity = FindingSeverity.MEDIUM, sourceIp = "10.0.0.1", destinationIp = "10.0.0.2", rawReference = "fixture")
        assertEquals(7, IncidentCorrelator.toIncident(listOf(event)).siteId)
        val existing = IncidentEntity(id = 3, siteId = 4, correlationKey = "k", severity = FindingSeverity.LOW, title = "t", eventCount = 1, firstSeen = 1, lastSeen = 1, evidence = "1", interpretation = "i", confidence = "c", recommendedAction = "r")
        val updated = IncidentCorrelator.fromEvents(listOf(event), existing)
        assertEquals(4, updated.siteId)
    }

    @Test fun reportIncludesLimitationsAndInventorySummary() {
        val report = ReportBuilder.build("Example Ltd", emptyList(), emptyList(), emptyList())
        assertTrue(report.contains("Example Ltd"))
        assertTrue(report.contains("Inventory: 0"))
        assertTrue(report.contains("Limitations:"))
    }

    @Test fun hostCapacityReflectsFullAuthorisedRangeBeyondEnumerationCap() {
        assertEquals(254L, NetworkScopeValidator.hostCapacity("192.168.1.0/24"))
        assertEquals(65534L, NetworkScopeValidator.hostCapacity("192.168.0.0/16"))
        assertEquals(2L, NetworkScopeValidator.hostCapacity("10.0.0.0/30"))
    }
}