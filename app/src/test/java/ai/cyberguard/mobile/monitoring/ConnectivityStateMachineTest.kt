package ai.cyberguard.mobile.monitoring

import ai.cyberguard.mobile.data.AuditEventCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectivityStateMachineTest {
    private val wifi = ConnectivitySnapshot(true, ConnectivityTransport.WIFI, true)
    private val wifiUnvalidated = ConnectivitySnapshot(true, ConnectivityTransport.WIFI, false)
    private val cellular = ConnectivitySnapshot(true, ConnectivityTransport.CELLULAR, true)
    private val offline = ConnectivitySnapshot(false, ConnectivityTransport.NONE, false)

    private fun machine() = ConnectivityStateMachine(confirmationMillis = 3_000L)

    @Test fun initialObservationEstablishesBaselineWithoutEvents() {
        val step = machine().onObservation(wifi, now = 0L)
        assertTrue(step.events.isEmpty())
        assertEquals(wifi, step.committed)
        assertNull(step.scheduleConfirmationInMillis)
    }

    @Test fun genuineLossFollowedByQuickRecoveryRecordsNothing() {
        val m = machine()
        m.onObservation(wifi, 0L)
        val pending = m.onObservation(offline, 1_000L)
        assertEquals(3_000L, pending.scheduleConfirmationInMillis)
        val recovered = m.onObservation(wifi, 2_000L)
        assertTrue(recovered.events.isEmpty())
        assertNull(recovered.scheduleConfirmationInMillis)
        val timeout = m.onConfirmationTimeout(4_000L)
        assertTrue(timeout.events.isEmpty())
        assertEquals(wifi, timeout.committed)
    }

    @Test fun rapidFlappingNeverCommitsAndRecordsNothing() {
        val m = machine()
        m.onObservation(wifi, 0L)
        var now = 1_000L
        repeat(10) {
            m.onObservation(offline, now)
            now += 500
            m.onObservation(wifi, now)
            now += 500
        }
        val timeout = m.onConfirmationTimeout(now + 10_000L)
        assertTrue(timeout.events.isEmpty())
        assertEquals(wifi, timeout.committed)
    }

    @Test fun stableLossCommitsAfterConfirmationWithoutAnotherCallback() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        val timeout = m.onConfirmationTimeout(4_000L)
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_LOST), timeout.events.map { it.category })
        assertEquals(offline, timeout.committed)
    }

    @Test fun stableRestorationAfterConfirmedLossIsRecordedOnce() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        m.onConfirmationTimeout(4_000L)
        m.onObservation(wifi, 5_000L)
        val restored = m.onConfirmationTimeout(8_000L)
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_RESTORED), restored.events.map { it.category })
        val duplicateTimeout = m.onConfirmationTimeout(20_000L)
        assertTrue(duplicateTimeout.events.isEmpty())
    }

    @Test fun wifiToCellularHandoffInsideWindowIsTransportChangeNotOutage() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        m.onObservation(cellular, 2_000L)
        val step = m.onConfirmationTimeout(5_000L)
        assertEquals(listOf(AuditEventCategory.TRANSPORT_CHANGED), step.events.map { it.category })
        assertEquals(cellular, step.committed)
    }

    @Test fun cellularToWifiReturnIsTransportChange() {
        val m = machine()
        m.onObservation(cellular, 0L)
        m.onObservation(wifi, 1_000L)
        val step = m.onConfirmationTimeout(4_000L)
        assertEquals(listOf(AuditEventCategory.TRANSPORT_CHANGED), step.events.map { it.category })
        assertEquals(ConnectivityTransport.WIFI, step.committed?.transport)
    }

    @Test fun repeatedIdenticalCallbacksAreIgnored() {
        val m = machine()
        m.onObservation(wifi, 0L)
        repeat(5) { assertTrue(m.onObservation(wifi, it * 100L + 1).events.isEmpty()) }
        assertTrue(m.currentCommitted == wifi)
    }

    @Test fun restartFromPersistedStateSuppressesDuplicateEvents() {
        val first = machine()
        first.onObservation(wifi, 0L)
        first.onObservation(offline, 1_000L)
        val committed = first.onConfirmationTimeout(4_000L).committed

        val restarted = machine()
        restarted.restore(committed)
        val repeat = restarted.onObservation(offline, 10_000L)
        assertTrue(repeat.events.isEmpty())
        assertNull(repeat.scheduleConfirmationInMillis)
    }

    @Test fun pendingCandidateIsCancelledWhenRawReturnsToCommitted() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        assertTrue(m.hasPending)
        m.onObservation(wifi, 1_500L)
        assertTrue(!m.hasPending)
        assertTrue(m.onConfirmationTimeout(5_000L).events.isEmpty())
    }

    @Test fun newerCandidateSupersedesObsoletePending() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        m.onObservation(cellular, 2_000L)
        // Old offline deadline passes first; only the cellular candidate may commit.
        val early = m.onConfirmationTimeout(4_000L)
        assertTrue(early.events.isEmpty() || early.committed == cellular)
        val settled = m.onConfirmationTimeout(5_000L)
        assertEquals(cellular, settled.committed)
        val categories = (early.events + settled.events).map { it.category }
        assertTrue(AuditEventCategory.CONNECTIVITY_LOST !in categories)
    }

    @Test fun transitionsHappenInCommittedOrderOnly() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        val lost = m.onConfirmationTimeout(4_000L)
        m.onObservation(cellular, 5_000L)
        val restored = m.onConfirmationTimeout(8_000L)
        assertEquals(
            listOf(AuditEventCategory.CONNECTIVITY_LOST, AuditEventCategory.CONNECTIVITY_RESTORED),
            (lost.events + restored.events).map { it.category }
        )
        assertEquals(ConnectivityTransport.CELLULAR, restored.events.single().to.transport)
    }

    @Test fun earlyTimeoutDoesNotConfirm() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        val early = m.onConfirmationTimeout(2_000L)
        assertTrue(early.events.isEmpty())
        assertEquals(wifi, early.committed)
        assertEquals(2_000L, early.scheduleConfirmationInMillis)
    }

    @Test fun monotonicTimeGovernsDeadlines() {
        val m = machine()
        m.onObservation(wifi, 1_000_000L)
        m.onObservation(offline, 1_001_000L)
        assertTrue(m.onConfirmationTimeout(1_003_999L).events.isEmpty())
        assertEquals(
            listOf(AuditEventCategory.CONNECTIVITY_LOST),
            m.onConfirmationTimeout(1_004_000L).events.map { it.category }
        )
    }

    @Test fun validationLossAndRestorationAreSeparateCommittedTransitions() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(wifiUnvalidated, 1_000L)
        val lost = m.onConfirmationTimeout(4_000L)
        assertEquals(listOf(AuditEventCategory.INTERNET_REACHABILITY_LOST), lost.events.map { it.category })
        m.onObservation(wifi, 5_000L)
        val restored = m.onConfirmationTimeout(8_000L)
        assertEquals(listOf(AuditEventCategory.INTERNET_REACHABILITY_RESTORED), restored.events.map { it.category })
    }

    @Test fun forceCommittedRollsBackAFailedCommitForRetry() {
        val m = machine()
        m.onObservation(wifi, 0L)
        m.onObservation(offline, 1_000L)
        m.onConfirmationTimeout(4_000L)
        m.forceCommitted(wifi)
        m.onObservation(offline, 5_000L)
        val retry = m.onConfirmationTimeout(8_000L)
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_LOST), retry.events.map { it.category })
    }
}
