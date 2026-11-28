package ai.cyberguard.mobile.data

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ai.cyberguard.mobile.security.AuditEventFactory
import ai.cyberguard.mobile.security.EvidenceRetentionPolicy
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class EvidenceRetentionTest {
    private lateinit var database: SecurityDatabase
    private lateinit var dao: SecurityDao

    @Before fun setUp() {
        androidx.work.WorkManager.getInstance(
            InstrumentationRegistry.getInstrumentation().targetContext
        ).cancelAllWork()
        database = Room.inMemoryDatabaseBuilder(
            InstrumentationRegistry.getInstrumentation().targetContext, SecurityDatabase::class.java
        ).allowMainThreadQueries().build()
        dao = database.securityDao()
    }

    @After fun tearDown() = database.close()

    @Test fun pruneExpiresOnlyRetentionEligibleRowsAndAuditsIt() = runBlocking {
        val now = 1_800_000_000_000L
        val cutoff = EvidenceRetentionPolicy.cutoffEpochMillis(now)
        val oldSession = dao.startSession(
            DiscoverySessionEntity(scope = "192.168.1.0/24", startedAt = cutoff - 10, completedAt = cutoff - 5, status = DiscoveryStatus.COMPLETED)
        )
        dao.addDiscoveryObservations(listOf(
            DiscoveryObservationEntity(sessionId = oldSession, ipAddress = "192.168.1.2", port = 80, positivelyObserved = true, attempted = true, observedAt = cutoff - 5)
        ))
        dao.addMdnsAdvertisements(listOf(
            MdnsAdvertisementEntity(discoverySessionId = oldSession, name = "Printer", serviceType = "_ipp._tcp", host = "192.168.1.2", port = 631, observedAt = cutoff - 5)
        ))
        dao.addSsdpAdvertisements(listOf(
            SsdpAdvertisementEntity(discoverySessionId = oldSession, host = "192.168.1.1", st = "upnp:rootdevice", server = "fixture", observedAt = cutoff - 5)
        ))
        val recentSession = dao.startSession(
            DiscoverySessionEntity(scope = "192.168.1.0/24", startedAt = now - 100, completedAt = now - 50, status = DiscoveryStatus.COMPLETED)
        )
        dao.addDiscoveryObservations(listOf(
            DiscoveryObservationEntity(sessionId = recentSession, ipAddress = "192.168.1.3", port = 443, positivelyObserved = true, attempted = true, observedAt = now - 50)
        ))
        dao.addSmartAlerts(listOf(
            SmartAlertEntity(ruleId = "r1", category = SmartAlertCategory.NEW_ENDPOINT, severity = SmartAlertSeverity.WARNING, title = "old ack", detail = "d", evidenceReference = "asset_change:1", createdAt = cutoff - 5, acknowledged = true),
            SmartAlertEntity(ruleId = "r2", category = SmartAlertCategory.NEW_ENDPOINT, severity = SmartAlertSeverity.WARNING, title = "old unack", detail = "d", evidenceReference = "asset_change:2", createdAt = cutoff - 5, acknowledged = false),
            SmartAlertEntity(ruleId = "r3", category = SmartAlertCategory.NEW_ENDPOINT, severity = SmartAlertSeverity.WARNING, title = "recent ack", detail = "d", evidenceReference = "asset_change:3", createdAt = now - 50, acknowledged = true)
        ))

        val auditsBefore = dao.auditEventList().size
        val pruned = dao.pruneExpiredEvidenceWithAudit(cutoff) { observations, mdns, ssdp, alerts ->
            AuditEventFactory.evidenceRetentionApplied(observations, mdns, ssdp, alerts, cutoff, now)
        }

        assertEquals(4, pruned)
        assertTrue(dao.discoveryObservations(oldSession).isEmpty())
        assertTrue(dao.mdnsForSession(oldSession).isEmpty())
        assertTrue(dao.ssdpForSession(oldSession).isEmpty())
        assertEquals(1, dao.discoveryObservations(recentSession).size)
        assertEquals(listOf("old unack", "recent ack"), dao.smartAlertsNow().map { it.title }.sorted())
        assertEquals(auditsBefore + 1, dao.auditEventList().size)
        assertEquals(AuditEventCategory.EVIDENCE_RETENTION_APPLIED, dao.auditEventList().last().category)

        // A second pass with nothing expired appends no audit row.
        val second = dao.pruneExpiredEvidenceWithAudit(cutoff) { observations, mdns, ssdp, alerts ->
            AuditEventFactory.evidenceRetentionApplied(observations, mdns, ssdp, alerts, cutoff, now)
        }
        assertEquals(0, second)
        assertEquals(auditsBefore + 1, dao.auditEventList().size)

        // Session summaries survive pruning; only bulk rows expire.
        assertEquals(DiscoveryStatus.COMPLETED, dao.session(oldSession)!!.status)
    }
}
