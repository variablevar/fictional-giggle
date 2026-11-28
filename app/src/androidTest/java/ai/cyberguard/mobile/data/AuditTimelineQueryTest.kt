package ai.cyberguard.mobile.data

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ai.cyberguard.mobile.security.AuditEventFactory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AuditTimelineQueryTest {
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
        runBlocking {
            dao.addAuditEvent(AuditEventFactory.operator(AuditEventCategory.SCOPE_APPROVED, "Approved discovery scope", "network_scope:192.168.1.0/24", actionId = "q1", now = 1L))
            dao.addAuditEvent(AuditEventFactory.operator(AuditEventCategory.DEVICE_RENAMED, "Named device and marked as the operator's", "asset:7", actionId = "q2", now = 2L))
            dao.addAuditEvent(AuditEventFactory.operator(AuditEventCategory.REPORT_EXPORTED, "Prepared local report for operator sharing", "assessment:3", actionId = "q3", now = 3L))
        }
    }

    @After fun tearDown() = database.close()

    @Test fun unfilteredTimelineIsNewestFirst() = runBlocking {
        val events = dao.auditTimeline(category = null, query = "", limit = 50).first()
        assertEquals(3, events.size)
        assertEquals(AuditEventCategory.REPORT_EXPORTED, events.first().category)
    }

    @Test fun categoryFilterReturnsOnlyThatCategory() = runBlocking {
        val events = dao.auditTimeline(AuditEventCategory.SCOPE_APPROVED.name, "", 50).first()
        assertEquals(1, events.size)
        assertEquals("Approved discovery scope network_scope:192.168.1.0/24", events.single().summary)
    }

    @Test fun textSearchMatchesSummaryAndEvidenceReference() = runBlocking {
        assertEquals(1, dao.auditTimeline(null, "discovery scope", 50).first().size)
        assertEquals(1, dao.auditTimeline(null, "asset:7", 50).first().size)
        assertEquals(0, dao.auditTimeline(null, "no-such-text", 50).first().size)
    }

    @Test fun searchCombinesWithCategoryAndHonoursLimit() = runBlocking {
        assertEquals(0, dao.auditTimeline(AuditEventCategory.DEVICE_RENAMED.name, "discovery scope", 50).first().size)
        val limited = dao.auditTimeline(null, "", 2).first()
        assertEquals(2, limited.size)
        assertTrue(limited.first().id > limited.last().id)
    }
}
