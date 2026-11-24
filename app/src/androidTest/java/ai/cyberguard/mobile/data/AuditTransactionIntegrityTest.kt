package ai.cyberguard.mobile.data

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ai.cyberguard.mobile.security.AuditEventFactory
import ai.cyberguard.mobile.security.NetworkDiscovery
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AuditTransactionIntegrityTest {
    private lateinit var database: SecurityDatabase
    private lateinit var dao: SecurityDao

    @Before fun setUp() {
        // Instrumented tests share the app process; a previously scheduled
        // monitoring job could otherwise start a real scan mid-test.
        androidx.work.WorkManager.getInstance(
            InstrumentationRegistry.getInstrumentation().targetContext
        ).cancelAllWork()
        database = Room.inMemoryDatabaseBuilder(
            InstrumentionContext.context, SecurityDatabase::class.java
        ).allowMainThreadQueries().build()
        dao = database.securityDao()
    }

    @After fun tearDown() = database.close()

    @Test fun trustChangeCommitsWithAuditAndRepeatIsNoOp() = runBlocking {
        val assetId = dao.saveAsset(asset())
        val audit = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED, "Marked endpoint trusted", "asset:$assetId",
            actionId = "trust-1", now = 100L
        )
        assertEquals(AuditedMutationResult.APPLIED, dao.labelAssetWithAudit(assetId, true, null, audit))
        assertTrue(dao.assetById(assetId)!!.trusted)
        assertEquals(1, dao.auditEventList().size)

        assertEquals(AuditedMutationResult.NO_CHANGE, dao.labelAssetWithAudit(assetId, true, null, audit))
        assertEquals(1, dao.auditEventList().size)
    }

    @Test fun auditConflictRollsBackTrustChange() = runBlocking {
        val assetId = dao.saveAsset(asset())
        val audit = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED, "Marked endpoint trusted", "asset:$assetId",
            actionId = "conflict", now = 100L
        )
        dao.addAuditEvent(audit)
        var threw = false
        try {
            dao.labelAssetWithAudit(assetId, true, null, audit)
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
        assertFalse(dao.assetById(assetId)!!.trusted)
        assertEquals(1, dao.auditEventList().size)
    }

    @Test fun missingAssetCannotCreateTrustAudit() = runBlocking {
        val audit = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED, "Marked endpoint trusted", "asset:999",
            actionId = "missing-asset", now = 100L
        )
        assertEquals(AuditedMutationResult.MISSING, dao.labelAssetWithAudit(999L, true, null, audit))
        assertTrue(dao.auditEventList().isEmpty())
    }

    @Test fun alertAcknowledgementRequiresRealTransition() = runBlocking {
        dao.addSmartAlerts(listOf(alert()))
        val alertId = dao.smartAlertsNow().single().id
        val audit = AuditEventFactory.operator(
            AuditEventCategory.ALERT_ACKNOWLEDGED, "Acknowledged security alert", "smart_alert:$alertId",
            actionId = "ack-1", now = 100L
        )
        assertEquals(AuditedMutationResult.APPLIED, dao.acknowledgeSmartAlertWithAudit(alertId, audit))
        assertTrue(dao.smartAlert(alertId)!!.acknowledged)
        assertEquals(AuditedMutationResult.NO_CHANGE, dao.acknowledgeSmartAlertWithAudit(alertId, audit))
        assertEquals(1, dao.auditEventList().size)
        assertEquals(AuditedMutationResult.MISSING, dao.acknowledgeSmartAlertWithAudit(999L, audit))
    }

    @Test fun incidentStatusHistoryAndAuditCommitAsOneTransition() = runBlocking {
        val incidentId = dao.saveIncident(incident())
        val audit = AuditEventFactory.operator(
            AuditEventCategory.INCIDENT_STATUS_CHANGED, "Changed incident status", "incident:$incidentId",
            actionId = "incident-1", now = 100L
        )
        assertEquals(
            AuditedMutationResult.APPLIED,
            dao.updateIncidentWithAudit(incidentId, IncidentStatus.INVESTIGATING, "Reviewing", 100L, audit)
        )
        assertEquals(IncidentStatus.INVESTIGATING, dao.incident(incidentId)!!.status)
        assertEquals(1, dao.incidentHistoryNow(incidentId).size)
        assertEquals(1, dao.auditEventList().size)
        assertEquals(
            AuditedMutationResult.NO_CHANGE,
            dao.updateIncidentWithAudit(incidentId, IncidentStatus.INVESTIGATING, "Replay", 101L, audit)
        )
        assertEquals(1, dao.incidentHistoryNow(incidentId).size)
    }

    @Test fun idsEventAndAuditAreAtomicAndDuplicateIsIgnored() = runBlocking {
        val event = idsEvent()
        val finding = FindingEntity(
            type = FindingType.SECURITY_ALERT,
            severity = FindingSeverity.HIGH,
            title = "Fixture",
            detail = "Test",
            assetIp = "192.168.1.2",
            evidence = event.dedupeKey,
            createdAt = 100L
        )
        val audit = AuditEventFactory.idsImported(event, 100L)
        assertTrue(dao.addAcceptedIdsEventWithAudit(event, finding, audit) > 0)
        assertEquals(1, dao.eventList().size)
        assertEquals(1, dao.allFindingCount())
        assertEquals(1, dao.auditEventList().size)
        assertEquals(-1L, dao.addAcceptedIdsEventWithAudit(event, finding, audit))
        assertEquals(1, dao.auditEventList().size)
    }

    @Test fun chainedAuditEventsLinkToTheirPredecessor() = runBlocking {
        val first = AuditEventFactory.operator(
            AuditEventCategory.DEVICE_TRUST_CHANGED, "Marked endpoint trusted", "asset:1",
            actionId = "chain-1", now = 100L
        )
        val second = AuditEventFactory.operator(
            AuditEventCategory.ALERT_ACKNOWLEDGED, "Acknowledged security alert", "smart_alert:1",
            actionId = "chain-2", now = 101L
        )
        assertTrue(dao.addChainedAuditEvent(first) > 0)
        assertTrue(dao.addChainedAuditEvent(second) > 0)

        val stored = dao.auditEventList()
        assertEquals(2, stored.size)
        assertEquals(null, stored[0].previousHash)
        assertTrue(!stored[0].eventHash.isNullOrBlank())
        assertEquals(stored[0].eventHash, stored[1].previousHash)
        assertEquals(stored[1].eventHash, AuditEventFactory.hash(stored[1], stored[1].previousHash))
    }

    @Test fun completedDiscoveryAuditsStartedAndCompletedInChainOrder() = runBlocking {
        val result = NetworkDiscovery(dao, probe = { _, _ -> true }).scan("192.168.1.0/30")
        assertTrue(result.sessionId > 0)

        val events = dao.auditEventList()
        assertEquals(
            listOf(AuditEventCategory.DISCOVERY_STARTED, AuditEventCategory.DISCOVERY_COMPLETED),
            events.map { it.category }
        )
        events.forEachIndexed { index, event ->
            assertEquals(result.sessionId, event.discoverySessionId)
            if (index == 0) assertEquals(null, event.previousHash)
            else assertEquals(events[index - 1].eventHash, event.previousHash)
            assertEquals(event.eventHash, AuditEventFactory.hash(event, event.previousHash))
        }
    }

    @Test fun connectivityTransitionsPersistAsChainedAuditEvents() = runBlocking {
        val lost = AuditEventFactory.connectivity(
            AuditEventCategory.CONNECTIVITY_LOST,
            "Network disconnected on this device",
            "Device-level evidence only; not proof of a router or ISP outage.",
            now = 100L
        )
        val restored = AuditEventFactory.connectivity(
            AuditEventCategory.CONNECTIVITY_RESTORED,
            "Network connectivity restored on this device (wifi)",
            "The handset regained a default network.",
            now = 200L
        )
        assertTrue(dao.addChainedAuditEvent(lost) > 0)
        assertTrue(dao.addChainedAuditEvent(restored) > 0)

        val stored = dao.auditEventList()
        assertEquals(
            listOf(AuditEventCategory.CONNECTIVITY_LOST, AuditEventCategory.CONNECTIVITY_RESTORED),
            stored.map { it.category }
        )
        assertEquals(stored[0].eventHash, stored[1].previousHash)
        assertEquals(AuditOutcome.FAILURE, stored[0].outcome)
        assertEquals(AuditOutcome.SUCCESS, stored[1].outcome)
        assertEquals(AuditEvidenceQuality.OBSERVED, stored[0].evidenceQuality)
    }

    @Test fun concurrentFullScansArePreventedByTheCoordinator() = runBlocking {
        val first = async {
            NetworkDiscovery(dao, probe = { _, _ -> kotlinx.coroutines.delay(200L); true }).scan("192.168.1.0/30")
        }
        kotlinx.coroutines.delay(50L)
        var rejected = false
        try {
            NetworkDiscovery(dao, probe = { _, _ -> true }).scan("192.168.1.0/30")
        } catch (_: IllegalStateException) {
            rejected = true
        }
        assertTrue(rejected)
        first.await()
        Unit
    }

    private fun asset() = AssetEntity(
        ipAddress = "192.168.1.2", firstSeen = 1L, lastSeen = 1L,
        status = AssetStatus.REACHABLE, discoveryMethod = "test"
    )

    private fun alert() = SmartAlertEntity(
        ruleId = "test", category = SmartAlertCategory.REVIEW_REQUIRED,
        severity = SmartAlertSeverity.WARNING, title = "Review",
        detail = "Test", evidenceReference = "fixture", createdAt = 1L
    )

    private fun incident() = IncidentEntity(
        correlationKey = "fixture:incident",
        severity = FindingSeverity.HIGH,
        title = "Fixture incident",
        eventCount = 1,
        firstSeen = 1L,
        lastSeen = 1L,
        evidence = "fixture",
        interpretation = "Unverified fixture",
        confidence = "Low",
        recommendedAction = "Review"
    )

    private fun idsEvent() = SecurityEventEntity(
        dedupeKey = "fixture:1", sourceTimestamp = "2026-01-01T00:00:00Z",
        signatureId = "1", signature = "Fixture", severity = FindingSeverity.HIGH,
        sourceIp = "192.168.1.1", destinationIp = "192.168.1.2", rawReference = "fixture"
    )
}

private object InstrumentionContext {
    val context get() = InstrumentationRegistry.getInstrumentation().targetContext
}
