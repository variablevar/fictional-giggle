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
class SiteScopedAssetMigrationTest {
    @get:Rule val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SecurityDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory()
    )

    @Test fun migrate14To15PreservesAssetAndAllowsSameIpAtAnotherSite() {
        val name = "migration_14_15.db"
        helper.createDatabase(name, 14).apply {
            execSQL("INSERT INTO assets (ipAddress, firstSeen, lastSeen, status, services, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) VALUES ('192.168.1.2', 1, 2, 'REACHABLE', 'http', 1, 'test', 45, 0, '192.168.1.0/24')")
            execSQL("INSERT INTO site_profiles (id, displayName, createdAt, updatedAt, isLegacy) VALUES (2, 'Second site', 1, 1, 0)")
            close()
        }
        val db = helper.runMigrationsAndValidate(name, 15, true, SecurityDatabase.migration14To15)
        db.query("SELECT siteId, ipAddress FROM assets").use {
            assertTrue(it.moveToFirst())
            assertEquals(1, it.getLong(0))
            assertEquals("192.168.1.2", it.getString(1))
        }
        db.execSQL("INSERT INTO assets (siteId, ipAddress, firstSeen, lastSeen, status, services, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) VALUES (2, '192.168.1.2', 3, 4, 'REACHABLE', 'https', 0, 'test', 45, 0, '192.168.1.0/24')")
        db.query("SELECT COUNT(*) FROM assets WHERE ipAddress = '192.168.1.2'").use {
            assertTrue(it.moveToFirst())
            assertEquals(2, it.getInt(0))
        }
        db.close()
    }
}
