package ai.cyberguard.mobile.monitoring

import org.junit.Assert.assertEquals
import org.junit.Test

class MonitoringStatusReducerTest {
    @Test fun enablingStartsInStartingState() {
        assertEquals(MonitoringEngineState.STARTING, MonitoringStatusReducer.enabled())
    }

    @Test fun disablingStops() {
        assertEquals(MonitoringEngineState.STOPPED, MonitoringStatusReducer.disabled())
    }

    @Test fun successfulCheckActivates() {
        assertEquals(MonitoringEngineState.ACTIVE, MonitoringStatusReducer.checkSucceeded())
    }

    @Test fun failureDegradesThenErrorsWhenAttemptsExhausted() {
        assertEquals(MonitoringEngineState.DEGRADED, MonitoringStatusReducer.checkFailed(attemptsExhausted = false))
        assertEquals(MonitoringEngineState.ERROR, MonitoringStatusReducer.checkFailed(attemptsExhausted = true))
    }

    @Test fun networkLossOnlyMarksUnavailableWhenEnabled() {
        assertEquals(
            MonitoringEngineState.NETWORK_UNAVAILABLE,
            MonitoringStatusReducer.networkUnavailable(MonitoringEngineState.ACTIVE, enabled = true)
        )
        assertEquals(
            MonitoringEngineState.STOPPED,
            MonitoringStatusReducer.networkUnavailable(MonitoringEngineState.STOPPED, enabled = false)
        )
    }

    @Test fun networkRestorationResumesFromUnavailableAndPaused() {
        assertEquals(
            MonitoringEngineState.ACTIVE,
            MonitoringStatusReducer.networkRestored(MonitoringEngineState.NETWORK_UNAVAILABLE, lastSuccessAt = 100L)
        )
        assertEquals(
            MonitoringEngineState.STARTING,
            MonitoringStatusReducer.networkRestored(MonitoringEngineState.PAUSED, lastSuccessAt = 0L)
        )
        assertEquals(
            MonitoringEngineState.ERROR,
            MonitoringStatusReducer.networkRestored(MonitoringEngineState.ERROR, lastSuccessAt = 100L)
        )
    }

    @Test fun dedicatedSessionPausesFromRunningStatesOnly() {
        assertEquals(MonitoringEngineState.PAUSED, MonitoringStatusReducer.dedicatedPausedOnNetworkLoss(MonitoringEngineState.ACTIVE))
        assertEquals(MonitoringEngineState.PAUSED, MonitoringStatusReducer.dedicatedPausedOnNetworkLoss(MonitoringEngineState.DEGRADED))
        assertEquals(MonitoringEngineState.STOPPED, MonitoringStatusReducer.dedicatedPausedOnNetworkLoss(MonitoringEngineState.STOPPED))
    }
}
