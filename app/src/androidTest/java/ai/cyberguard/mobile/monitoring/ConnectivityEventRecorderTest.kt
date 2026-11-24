package ai.cyberguard.mobile.monitoring

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ai.cyberguard.mobile.data.AuditEventCategory
import ai.cyberguard.mobile.data.SecurityDatabase
import ai.cyberguard.mobile.data.SecurityDao
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ConnectivityEventRecorderTest {
    private val prefsName = "cg_connectivity_test"
    private lateinit var database: SecurityDatabase
    private lateinit var dao: SecurityDao
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val wifi = ConnectivitySnapshot(true, ConnectivityTransport.WIFI, true)
    private val offline = ConnectivitySnapshot(false, ConnectivityTransport.NONE, false)

    @Before fun setUp() {
        context.deleteSharedPreferences(prefsName)
        database = Room.inMemoryDatabaseBuilder(context, SecurityDatabase::class.java)
            .allowMainThreadQueries().build()
        dao = database.securityDao()
    }

    @After fun tearDown() {
        database.close()
        context.deleteSharedPreferences(prefsName)
    }

    private fun recorder(sink: ConnectivityAuditSink = RoomConnectivityAuditSink(dao)) =
        ConnectivityEventRecorder(context, sink, prefsName, confirmationMillis = 100L)

    private suspend fun awaitEvents(count: Int) = withTimeout(5_000L) {
        while (dao.auditEventList().size < count) delay(50L)
    }

    @Test fun confirmedLossPersistsChainedAuditEventAndCheckpoint() = runBlocking {
        val recorder = recorder()
        recorder.onSnapshot(wifi)
        recorder.onSnapshot(offline)
        awaitEvents(1)

        val events = dao.auditEventList()
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_LOST), events.map { it.category })
        assertTrue(!events.single().eventHash.isNullOrBlank())
        assertEquals("connectivity:0", events.single().idempotencyKey)

        val restored = ConnectivityEventRecorder(context, RoomConnectivityAuditSink(dao), prefsName, confirmationMillis = 100L)
        assertEquals(offline, restored.committedSnapshot)
    }

    @Test fun quickFlapRecordsNothing() = runBlocking {
        val recorder = recorder()
        recorder.onSnapshot(wifi)
        recorder.onSnapshot(offline)
        recorder.onSnapshot(wifi)
        delay(400L)
        assertTrue(dao.auditEventList().isEmpty())
    }

    @Test fun restartDoesNotDuplicateRecordedTransitions() = runBlocking {
        recorder().apply {
            onSnapshot(wifi)
            onSnapshot(offline)
        }
        awaitEvents(1)

        // Simulated process restart: new recorder, same prefs, same raw state.
        val restarted = recorder()
        restarted.onSnapshot(offline)
        delay(400L)
        assertEquals(1, dao.auditEventList().size)

        // A genuine new transition after restart is recorded with a fresh key.
        restarted.onSnapshot(wifi)
        awaitEvents(2)
        val events = dao.auditEventList()
        assertEquals(
            listOf(AuditEventCategory.CONNECTIVITY_LOST, AuditEventCategory.CONNECTIVITY_RESTORED),
            events.map { it.category }
        )
        assertEquals(setOf("connectivity:0", "connectivity:1"), events.map { it.idempotencyKey }.toSet())
        assertEquals(events[0].eventHash, events[1].previousHash)
    }

    @Test fun failedInsertRollsBackAndRetriesAfterRecovery() = runBlocking {
        val flakySink = object : ConnectivityAuditSink {
            var failuresRemaining = 1
            private val delegate = RoomConnectivityAuditSink(dao)
            override suspend fun record(
                event: ConnectivityStateMachine.TransitionEvent,
                summary: String, details: String, idempotencyKey: String, wallNow: Long
            ) {
                if (failuresRemaining > 0) {
                    failuresRemaining--
                    throw IllegalStateException("database unavailable")
                }
                delegate.record(event, summary, details, idempotencyKey, wallNow)
            }
        }
        val recorder = ConnectivityEventRecorder(context, flakySink, prefsName, confirmationMillis = 100L)
        recorder.onSnapshot(wifi)
        recorder.onSnapshot(offline)
        withTimeout(5_000L) { while (recorder.lastRecordFailure == null) delay(50L) }
        assertTrue(dao.auditEventList().isEmpty())

        // Same instance, rolled back to the pre-transition state: the next identical
        // observation re-pends and the retried commit succeeds.
        recorder.onSnapshot(offline)
        awaitEvents(1)
        assertEquals(AuditEventCategory.CONNECTIVITY_LOST, dao.auditEventList().single().category)
    }
}
