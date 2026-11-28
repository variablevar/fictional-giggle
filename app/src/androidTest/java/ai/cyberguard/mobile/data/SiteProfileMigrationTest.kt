package ai.cyberguard.mobile.data

import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SiteProfileMigrationTest {
    @get:Rule val migrationHelper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SecurityDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory()
    )

    @Test fun migrate13To14CreatesOneLegacySiteWithoutChangingExistingAssets() {
        val name = "migration_13_14.db"
        migrationHelper.createDatabase(name, 13).apply {
            execSQL(
                "INSERT INTO assets (ipAddress, firstSeen, lastSeen, status, services, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) " +
                    "VALUES ('192.168.1.2', 1, 2, 'REACHABLE', 'http', 1, 'test', 45, 0, '192.168.1.0/24')"
            )
            close()
        }

        val db = migrationHelper.runMigrationsAndValidate(
            name,
            14,
            true,
            SecurityDatabase.migration13To14
        )

        db.query("SELECT displayName, isLegacy, archivedAt FROM site_profiles").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("Legacy local site", cursor.getString(0))
            assertEquals(1, cursor.getInt(1))
            assertTrue(cursor.isNull(2))
            assertFalse(cursor.moveToNext())
        }
        db.query("SELECT ipAddress FROM assets").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("192.168.1.2", cursor.getString(0))
        }
        db.close()
    }
}
