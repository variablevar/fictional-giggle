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

    fun reportPreparedForSharing(assessment: AssessmentSessionEntity?, now: Long = System.currentTimeMillis()) =
        operator(
            category = AuditEventCategory.REPORT_EXPORTED,
            action = "Prepared local report for operator sharing",
            target = assessment?.let { "assessment:" + it.id } ?: "report:current_inventory",
            current = assessment?.scope,
            now = now
        ).copy(
            correlationId = assessment?.let { "assessment:" + it.id },
            evidenceReference = assessment?.let { "assessment:" + it.id } ?: "report:current_inventory"
        )

    fun structuredExportPreparedForSharing(assessment: AssessmentSessionEntity?, format: String = "JSONL", now: Long = System.currentTimeMillis()) =
        operator(
            category = AuditEventCategory.REPORT_EXPORTED,
            action = "Prepared local " + format + " export for operator sharing",
            target = assessment?.let { "assessment:" + it.id } ?: "export:current_inventory",
            current = assessment?.scope,
            now = now
        ).copy(
            correlationId = assessment?.let { "assessment:" + it.id },
            evidenceReference = assessment?.let { "assessment:" + it.id } ?: "export:current_inventory"
        )

    fun inventoryImported(batchId: String, provider: String, count: Int, now: Long = System.currentTimeMillis()) =
        operator(
            category = AuditEventCategory.INVENTORY_IMPORTED,
            action = "Imported provider-declared inventory",
            target = "inventory_batch:" + batchId,
            current = "provider=" + provider + "; rows=" + count,
            actionId = "inventory:" + batchId,
            now = now
        ).copy(correlationId = "inventory_batch:" + batchId, evidenceReference = "inventory_batch:" + batchId)

    fun scopeApproved(scope: String, actionId: String = UUID.randomUUID().toString(), now: Long = System.currentTimeMillis()) =
        operator(
            category = AuditEventCategory.SCOPE_APPROVED,
            action = "Approved discovery scope",
            target = "network_scope:" + scope,
            current = scope,
            actionId = actionId,
            now = now
        ).copy(evidenceReference = "network_scope:" + scope)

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

    /**
     * Records a handset connectivity transition observed via ConnectivityManager.
     * Handset evidence never proves a router or ISP-wide outage.
     */
    fun connectivity(
        category: AuditEventCategory,
        summary: String,
        details: String,
        now: Long = System.currentTimeMillis(),
        idempotencyKey: String = "connectivity:" + category.name + ":" + now
    ) = SecurityAuditEventEntity(
        eventId = UUID.randomUUID().toString(),
        idempotencyKey = idempotencyKey,
        category = category,
        severity = when (category) {
            AuditEventCategory.CONNECTIVITY_LOST, AuditEventCategory.INTERNET_REACHABILITY_LOST -> AuditSeverity.MEDIUM
            AuditEventCategory.MONITORING_CHECK_FAILED -> AuditSeverity.MEDIUM
            else -> AuditSeverity.INFO
        },
        eventTime = now, recordedAt = now,
        sourceType = "ConnectivityManager",
        actorType = AuditActorType.SYSTEM,
        action = category.name,
        outcome = when (category) {
            AuditEventCategory.CONNECTIVITY_RESTORED, AuditEventCategory.INTERNET_REACHABILITY_RESTORED -> AuditOutcome.SUCCESS
            AuditEventCategory.CONNECTIVITY_LOST, AuditEventCategory.INTERNET_REACHABILITY_LOST,
            AuditEventCategory.MONITORING_CHECK_FAILED -> AuditOutcome.FAILURE
            else -> AuditOutcome.UNKNOWN
        },
        summary = summary.take(500),
        details = details.take(1500),
        evidenceQuality = AuditEvidenceQuality.OBSERVED
    )

    /** Records one retention pass; the prune and this event commit or roll back together. */
    fun evidenceRetentionApplied(
        prunedObservations: Int,
        prunedMdns: Int,
        prunedSsdp: Int,
        prunedAlerts: Int,
        cutoff: Long,
        now: Long = System.currentTimeMillis()
    ) = SecurityAuditEventEntity(
        eventId = UUID.randomUUID().toString(),
        idempotencyKey = "retention:" + UUID.randomUUID().toString(),
        category = AuditEventCategory.EVIDENCE_RETENTION_APPLIED,
        severity = AuditSeverity.INFO,
        eventTime = now, recordedAt = now,
        sourceType = "EvidenceRetention",
        actorType = AuditActorType.SYSTEM,
        action = "Applied evidence retention",
        outcome = AuditOutcome.SUCCESS,
        summary = ("Expired " + prunedObservations + " probe observation(s), " + prunedMdns +
            " mDNS record(s), " + prunedSsdp + " SSDP record(s), " + prunedAlerts + " acknowledged alert(s) beyond the retention window").take(500),
        details = "cutoff=" + cutoff,
        evidenceQuality = AuditEvidenceQuality.OBSERVED
    )

    fun hash(event: SecurityAuditEventEntity, previousHash: String?): String {
        val canonical = listOf(event.eventId, event.schemaVersion, event.category, event.severity,
            event.eventTime, event.sourceType, event.sourceRecordId, event.action, event.outcome,
            event.summary, event.evidenceReference, previousHash ?: "").joinToString("|")
        return MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }
}
