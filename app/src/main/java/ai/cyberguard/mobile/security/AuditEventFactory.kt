package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*
import java.security.MessageDigest
import java.util.UUID

object AuditEventFactory {
    fun discovery(
        category: AuditEventCategory,
        session: DiscoverySessionEntity,
        outcome: AuditOutcome,
        summary: String,
        details: String = ""
    ) = SecurityAuditEventEntity(
        eventId = UUID.randomUUID().toString(),
        idempotencyKey = "discovery:" + session.id + ":" + category.name,
        category = category,
        severity = if (outcome == AuditOutcome.FAILURE) AuditSeverity.MEDIUM else AuditSeverity.INFO,
        eventTime = session.completedAt ?: session.startedAt,
        recordedAt = System.currentTimeMillis(),
        sourceType = "NetworkDiscovery",
        sourceRecordId = session.id.toString(),
        discoverySessionId = session.id,
        actorType = AuditActorType.SYSTEM,
        action = category.name,
        outcome = outcome,
        summary = summary.take(500),
        details = details.take(1500),
        evidenceReference = "discovery_session:" + session.id,
        evidenceQuality = AuditEvidenceQuality.OBSERVED
    )

    /**
     * actionId identifies one operator command.  A retry must pass the same value;
     * independently initiated commands use distinct UUIDs even in the same millisecond.
     */
    fun operator(
        category: AuditEventCategory,
        action: String,
        target: String,
        previous: String? = null,
        current: String? = null,
        actionId: String = UUID.randomUUID().toString(),
        now: Long = System.currentTimeMillis()
    ) = SecurityAuditEventEntity(
        eventId = UUID.randomUUID().toString(),
        idempotencyKey = "operator:" + actionId,
        category = category, severity = AuditSeverity.INFO,
        eventTime = now, recordedAt = now,
        sourceType = "CyberGuard UI", sourceRecordId = target,
        actorType = AuditActorType.OPERATOR_LOCAL, action = action, outcome = AuditOutcome.SUCCESS,
        summary = action + " " + target, details = listOfNotNull(previous?.let { "previous=" + it }, current?.let { "new=" + it }).joinToString(";").take(1500),
        evidenceQuality = AuditEvidenceQuality.DECLARED
    )

    fun idsImported(
        event: SecurityEventEntity,
        now: Long = System.currentTimeMillis()
    ) = SecurityAuditEventEntity(
        eventId = UUID.randomUUID().toString(),
        idempotencyKey = "ids:" + event.dedupeKey,
        category = AuditEventCategory.IDS_EVENT_IMPORTED,
        severity = when (event.severity) {
            FindingSeverity.CRITICAL -> AuditSeverity.CRITICAL
            FindingSeverity.HIGH -> AuditSeverity.HIGH
            FindingSeverity.MEDIUM -> AuditSeverity.MEDIUM
            FindingSeverity.LOW -> AuditSeverity.LOW
            FindingSeverity.INFO -> AuditSeverity.INFO
        },
        eventTime = now,
        recordedAt = now,
        sourceType = "Imported EVE",
        actorType = AuditActorType.IMPORTED_SOURCE,
        action = "Imported IDS event",
        outcome = AuditOutcome.SUCCESS,
        summary = "Imported IDS alert " + event.signatureId,
        correlationId = event.dedupeKey,
        evidenceQuality = AuditEvidenceQuality.REPORTED
    )

    fun hash(event: SecurityAuditEventEntity, previousHash: String?): String {
        val canonical = listOf(event.eventId, event.schemaVersion, event.category, event.severity,
            event.eventTime, event.sourceType, event.sourceRecordId, event.action, event.outcome,
            event.summary, event.evidenceReference, previousHash ?: "").joinToString("|")
        return MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }
}
