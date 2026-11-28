package ai.cyberguard.mobile.data

import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AssessmentSessionMigrationTest {
    @get:Rule
    val migrationHelper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SecurityDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory()
    )

    @Test fun migrate11To12PreservesHistoryAndAddsAssessmentSessions() {
        val name = "migration_11_12.db"
        migrationHelper.createDatabase(name, 11).apply {
            execSQL("INSERT INTO assets (ipAddress, firstSeen, lastSeen, status, services, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) VALUES ('192.168.1.2', 1, 2, 'REACHABLE', 'http', 1, 'test', 45, 0, '192.168.1.0/24')")
            close()
        }

        val db = migrationHelper.runMigrationsAndValidate(name, 12, true, SecurityDatabase.migration11To12)
        db.query("SELECT ipAddress FROM assets").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("192.168.1.2", cursor.getString(0))
        }
        db.query("SELECT COUNT(*) FROM assessment_sessions").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(0, cursor.getInt(0))
        }
        db.close()
    }
}
