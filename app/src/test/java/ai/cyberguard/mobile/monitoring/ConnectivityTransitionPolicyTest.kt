package ai.cyberguard.mobile.monitoring

import ai.cyberguard.mobile.data.AuditEventCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectivityTransitionPolicyTest {
    private val wifi = ConnectivitySnapshot(true, ConnectivityTransport.WIFI, true)
    private val wifiUnvalidated = ConnectivitySnapshot(true, ConnectivityTransport.WIFI, false)
    private val cellular = ConnectivitySnapshot(true, ConnectivityTransport.CELLULAR, true)
    private val offline = ConnectivitySnapshot(false, ConnectivityTransport.NONE, false)

    @Test fun firstSnapshotIsBaselineAndRecordsNothing() {
        assertTrue(ConnectivityTransitionPolicy.transitions(null, wifi, now = 100_000L, lastRecordedEventAt = 0L).isEmpty())
        assertTrue(ConnectivityTransitionPolicy.transitions(null, offline, now = 100_000L, lastRecordedEventAt = 0L).isEmpty())
    }

    @Test fun disconnectAndReconnectAreRecorded() {
        val lost = ConnectivityTransitionPolicy.transitions(wifi, offline, now = 100_000L, lastRecordedEventAt = 0L)
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_LOST), lost)
        val restored = ConnectivityTransitionPolicy.transitions(offline, wifi, now = 200_000L, lastRecordedEventAt = 100_000L)
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_RESTORED), restored)
    }

    @Test fun wifiToCellularIsMobileFallbackTransportChange() {
        val events = ConnectivityTransitionPolicy.transitions(wifi, cellular, now = 100_000L, lastRecordedEventAt = 0L)
        assertEquals(listOf(AuditEventCategory.TRANSPORT_CHANGED), events)
    }

    @Test fun validationLossAndRecoveryAreRecordedSeparately() {
        val lost = ConnectivityTransitionPolicy.transitions(wifi, wifiUnvalidated, now = 100_000L, lastRecordedEventAt = 0L)
        assertEquals(listOf(AuditEventCategory.INTERNET_REACHABILITY_LOST), lost)
        val restored = ConnectivityTransitionPolicy.transitions(wifiUnvalidated, wifi, now = 200_000L, lastRecordedEventAt = 100_000L)
        assertEquals(listOf(AuditEventCategory.INTERNET_REACHABILITY_RESTORED), restored)
    }

    @Test fun identicalSnapshotsRecordNothing() {
        assertTrue(ConnectivityTransitionPolicy.transitions(wifi, wifi, now = 100_000L, lastRecordedEventAt = 0L).isEmpty())
    }

    @Test fun transitionsInsideFlapWindowAreSuppressed() {
        val events = ConnectivityTransitionPolicy.transitions(
            wifi, offline,
            now = 100_000L + ConnectivityTransitionPolicy.flapWindowMillis - 1,
            lastRecordedEventAt = 100_000L
        )
        assertTrue(events.isEmpty())
    }

    @Test fun transitionsAfterFlapWindowAreRecorded() {
        val events = ConnectivityTransitionPolicy.transitions(
            wifi, offline,
            now = 100_000L + ConnectivityTransitionPolicy.flapWindowMillis,
            lastRecordedEventAt = 100_000L
        )
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_LOST), events)
    }

    @Test fun reconnectWithoutValidatedInternetRecordsOnlyTheReconnection() {
        val events = ConnectivityTransitionPolicy.transitions(offline, wifiUnvalidated, now = 200_000L, lastRecordedEventAt = 100_000L)
        assertEquals(listOf(AuditEventCategory.CONNECTIVITY_RESTORED), events)
    }
}
