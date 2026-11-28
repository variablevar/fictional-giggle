package ai.cyberguard.mobile.data

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ai.cyberguard.mobile.security.AuditEventFactory
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SiteProfileAuditTest {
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

    @Test fun siteCreationAndArchiveAreAuditedAtomically() = runBlocking {
        val id = dao.createSiteProfileWithAudit(
            SiteProfileEntity(displayName = "Harbour Inn", createdAt = 1L, updatedAt = 1L),
            AuditEventFactory.operator(AuditEventCategory.SITE_CREATED, "Created client site", "site_profile:Harbour Inn", now = 1L)
        )
        assertEquals(id, dao.siteProfile(id)!!.id)
        assertEquals(1, dao.auditEventList().size)
        assertEquals(AuditEventCategory.SITE_CREATED, dao.auditEventList().single().category)

        assertEquals(
            AuditedMutationResult.APPLIED,
            dao.archiveSiteProfileWithAudit(
                id, 2L,
                AuditEventFactory.operator(AuditEventCategory.SITE_ARCHIVED, "Archived client site", "site_profile:$id", now = 2L)
            )
        )
        assertEquals(2L, dao.siteProfile(id)!!.archivedAt)
        assertTrue(dao.activeSiteProfiles().first().none { it.id == id })
        assertEquals(2, dao.auditEventList().size)

        // A repeated archive is a no-op and appends nothing to the ledger.
        assertEquals(
            AuditedMutationResult.NO_CHANGE,
            dao.archiveSiteProfileWithAudit(
                id, 3L,
                AuditEventFactory.operator(AuditEventCategory.SITE_ARCHIVED, "Archived client site", "site_profile:$id", now = 3L)
            )
        )
        assertEquals(2, dao.auditEventList().size)
    }

    @Test fun auditConflictRollsBackSiteArchive() = runBlocking {
        val id = dao.addSiteProfile(SiteProfileEntity(displayName = "Old Mill", createdAt = 1L, updatedAt = 1L))
        val audit = AuditEventFactory.operator(AuditEventCategory.SITE_ARCHIVED, "Archived client site", "site_profile:$id", now = 2L)
        dao.addAuditEvent(audit)
        var threw = false
        try {
            dao.archiveSiteProfileWithAudit(id, 2L, audit)
        } catch (expected: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
        assertNull(dao.siteProfile(id)!!.archivedAt)
    }
}
