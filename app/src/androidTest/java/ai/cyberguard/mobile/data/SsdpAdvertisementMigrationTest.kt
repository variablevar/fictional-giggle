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
class SsdpAdvertisementMigrationTest {
    @get:Rule val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SecurityDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory()
    )

    @Test fun migrate16To17CreatesSsdpTableWithProvenance() {
        val name = "migration_16_17.db"
        helper.createDatabase(name, 16).apply {
            execSQL("INSERT INTO discovery_sessions (siteId, scope, startedAt, completedAt, status, checkedHosts, reachableHosts, newAssets, serviceChanges, missingCandidates, limitations, scanPolicy, observationsComplete, discoveryMethod, candidateAddresses, hostsActuallyChecked, attemptedTcpProbes, positiveTcpObservations, skippedTcpProbes) VALUES (1, '192.168.1.0/24', 1, 2, 'COMPLETED', 254, 3, 0, 0, 0, 'fixture', 'tcp:22,80,443,445', 1, 'fixture', 254, 254, 1016, 3, 0)")
            close()
        }
        val db = helper.runMigrationsAndValidate(name, 17, true, SecurityDatabase.migration16To17)
        db.execSQL("INSERT INTO ssdp_advertisements (discoverySessionId, host, st, server, location, usn, observedAt, sourceMethod, evidenceQuality) VALUES (1, '192.168.1.1', 'upnp:rootdevice', 'fixture-server', 'http://192.168.1.1/d.xml', 'uuid:1', 2, 'SSDP M-SEARCH (self-reported)', 'REPORTED')")
        db.query("SELECT host, st, sourceMethod, evidenceQuality FROM ssdp_advertisements").use {
            assertTrue(it.moveToFirst())
            assertEquals("192.168.1.1", it.getString(0))
            assertEquals("upnp:rootdevice", it.getString(1))
            assertEquals("SSDP M-SEARCH (self-reported)", it.getString(2))
            assertEquals("REPORTED", it.getString(3))
        }
        db.close()
    }
}
