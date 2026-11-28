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
class ImportedInventoryMigrationTest {
    @get:Rule val migrationHelper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(), SecurityDatabase::class.java, emptyList(), FrameworkSQLiteOpenHelperFactory()
    )

    @Test fun migrate12To13PreservesAssetsAndAddsImportedInventory() {
        val name = "migration_12_13.db"
        migrationHelper.createDatabase(name, 12).apply {
            execSQL("INSERT INTO assets (ipAddress, firstSeen, lastSeen, status, services, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) VALUES ('192.168.1.2', 1, 2, 'REACHABLE', 'http', 1, 'test', 45, 0, '192.168.1.0/24')")
            close()
        }
        val db = migrationHelper.runMigrationsAndValidate(name, 13, true, SecurityDatabase.migration12To13)
        db.query("SELECT ipAddress FROM assets").use { cursor -> assertTrue(cursor.moveToFirst()); assertEquals("192.168.1.2", cursor.getString(0)) }
        db.execSQL("INSERT INTO imported_inventory (batchId, provider, sourceRow, ipAddress, importedAt, sourceMethod, evidenceQuality) VALUES ('batch-1', 'Router CSV', 2, '192.168.1.10', 3, 'Operator-imported CSV', 'REPORTED')")
        db.query("SELECT ipAddress FROM imported_inventory").use { cursor -> assertTrue(cursor.moveToFirst()); assertEquals("192.168.1.10", cursor.getString(0)) }
        db.close()
    }
}
