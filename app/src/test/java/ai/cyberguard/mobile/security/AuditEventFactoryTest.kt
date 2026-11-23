package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AuditEventCategory
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus
import ai.cyberguard.mobile.data.AuditOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditEventFactoryTest {
    @Test
    fun operatorRetryWithSameActionIdUsesStableIdempotencyKey() {
        val actionId = "retryable-command"
        val first = AuditEventFactory.operator(
            AuditEventCategory.ALERT_ACKNOWLEDGED,
            "Acknowledged security alert",
            "smart_alert:7",
            actionId = actionId,
            now = 100L
        )
        val retry = AuditEventFactory.operator(
            AuditEventCategory.ALERT_ACKNOWLEDGED,
            "Acknowledged security alert",
            "smart_alert:7",
            actionId = actionId,
            now = 101L
        )

        assertEquals(first.idempotencyKey, retry.idempotencyKey)
        assertNotEquals(first.eventId, retry.eventId)
    }

    @Test
    fun distinctCommandsInSameMillisecondRemainDistinct() {
        val first = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED,
            "Marked endpoint trusted",
            "asset:5",
            actionId = "command-a",
            now = 100L
        )
        val second = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED,
            "Marked endpoint trusted",
            "asset:5",
            actionId = "command-b",
            now = 100L
        )

        assertNotEquals(first.idempotencyKey, second.idempotencyKey)
    }

    @Test
    fun discoveryCompletionUsesSessionScopedIdempotency() {
        val session = DiscoverySessionEntity(
            id = 42L,
            scope = "192.168.1.0/24",
            startedAt = 10L,
            completedAt = 20L,
            status = DiscoveryStatus.COMPLETED
        )

        val event = AuditEventFactory.discovery(
            AuditEventCategory.DISCOVERY_COMPLETED,
            session,
            AuditOutcome.SUCCESS,
            "Discovery completed"
        )

        assertEquals("discovery:42:DISCOVERY_COMPLETED", event.idempotencyKey)
        assertEquals(42L, event.discoverySessionId)
        assertEquals("discovery_session:42", event.evidenceReference)
    }

    @Test
    fun idsImportCarriesStableSourceDedupeIdentity() {
        val event = ai.cyberguard.mobile.data.SecurityEventEntity(
            dedupeKey = "sensor:alert:123",
            sourceTimestamp = "2026-11-16T00:00:00Z",
            signatureId = "123",
            signature = "Test signature",
            severity = ai.cyberguard.mobile.data.FindingSeverity.HIGH,
            sourceIp = "192.168.1.10",
            destinationIp = "192.168.1.20",
            rawReference = "fixture"
        )

        val audit = AuditEventFactory.idsImported(event, now = 100L)

        assertEquals(AuditEventCategory.IDS_EVENT_IMPORTED, audit.category)
        assertEquals("ids:sensor:alert:123", audit.idempotencyKey)
        assertTrue(audit.sourceRecordId == null)
    }

    @Test
    fun hashIsDeterministicAndLinksToPreviousEvent() {
        val event = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED,
            "Marked endpoint trusted",
            "asset:5",
            actionId = "chain-fixture",
            now = 100L
        )

        val unchained = AuditEventFactory.hash(event, null)
        assertEquals(unchained, AuditEventFactory.hash(event, null))
        assertNotEquals(unchained, AuditEventFactory.hash(event, "abc123"))
        assertEquals(64, unchained.length)
    }
}
