package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AuditActorType
import ai.cyberguard.mobile.data.AuditEventCategory
import ai.cyberguard.mobile.data.AuditEvidenceQuality
import org.junit.Assert.assertEquals
import org.junit.Test

class AuditEventFactoryTest {
    @Test fun scopeApprovalRecordsTheExactDeclaredScope() {
        val event = AuditEventFactory.scopeApproved(
            scope = "192.168.20.0/24",
            actionId = "scope-approval-fixture",
            now = 42L
        )

        assertEquals(AuditEventCategory.SCOPE_APPROVED, event.category)
        assertEquals(AuditActorType.OPERATOR_LOCAL, event.actorType)
        assertEquals(AuditEvidenceQuality.DECLARED, event.evidenceQuality)
        assertEquals("network_scope:192.168.20.0/24", event.evidenceReference)
        assertEquals("operator:scope-approval-fixture", event.idempotencyKey)
    }

    @Test fun structuredExportUsesASeparateAccurateAuditAction() {
        val event = AuditEventFactory.structuredExportPreparedForSharing(null, now = 42L)
        assertEquals(AuditEventCategory.REPORT_EXPORTED, event.category)
        assertEquals("Prepared local JSONL export for operator sharing", event.action)
        assertEquals("export:current_inventory", event.evidenceReference)
    }
}
