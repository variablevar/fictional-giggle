package ai.cyberguard.mobile.data

import androidx.room.Room
import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MdnsAdvertisementPersistenceTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var database: SecurityDatabase

    @get:Rule
    val migrationHelper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SecurityDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory()
    )

    @Before fun setUp() {
        database = Room.inMemoryDatabaseBuilder(context, SecurityDatabase::class.java)
            .allowMainThreadQueries().build()
    }

    @After fun tearDown() = database.close()

    private fun ad(name: String, sessionId: Long = 7L, host: String? = "192.168.1.10") =
        MdnsAdvertisementEntity(
            discoverySessionId = sessionId, name = name, serviceType = "_http._tcp.",
            host = host, port = 80, observedAt = 100L
        )

    @Test fun advertisementsPersistPerSessionAndDuplicatesAreIgnored() = runBlocking {
        val dao = database.securityDao()
        dao.addMdnsAdvertisements(listOf(ad("Printer"), ad("NAS", host = "192.168.1.20"), ad("Printer")))
        dao.addMdnsAdvertisements(listOf(ad("Printer")))
        val stored = dao.mdnsForSession(7L)
        assertEquals(2, stored.size)
        assertEquals(setOf("Printer", "NAS"), stored.map { it.name }.toSet())
        assertTrue(stored.all { it.sourceMethod.contains("mDNS") })
        assertTrue(dao.mdnsForSession(99L).isEmpty())
    }

    @Test fun migrate10To11PreservesExistingRowsAndAddsMdnsTable() {
        val name = "migration_10_11.db"
        migrationHelper.createDatabase(name, 10).apply {
            execSQL("INSERT INTO assets (ipAddress, firstSeen, lastSeen, status, services, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) VALUES ('192.168.1.2', 1, 2, 'REACHABLE', 'http', 1, 'test', 45, 0, '192.168.1.0/24')")
            close()
        }
        val db = migrationHelper.runMigrationsAndValidate(name, 11, true, SecurityDatabase.migration10To11)
        db.query("SELECT ipAddress, trusted FROM assets").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("192.168.1.2", cursor.getString(0))
            assertEquals(1, cursor.getInt(1))
        }
        db.query("SELECT COUNT(*) FROM mdns_advertisements").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(0, cursor.getInt(0))
        }
        db.close()
    }
}
