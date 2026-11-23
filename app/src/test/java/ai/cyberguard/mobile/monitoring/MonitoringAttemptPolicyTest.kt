package ai.cyberguard.mobile.monitoring

import org.junit.Assert.assertEquals
import org.junit.Test

class MonitoringAttemptPolicyTest {
    @Test fun firstFailureRetries() {
        assertEquals(MonitoringAttemptDecision.RETRY, MonitoringAttemptPolicy.decide(0))
    }

    @Test fun retryStopsBeforeMaxAttemptsIsExceeded() {
        assertEquals(MonitoringAttemptDecision.RETRY, MonitoringAttemptPolicy.decide(MonitoringAttemptPolicy.maxAttempts - 2))
        assertEquals(MonitoringAttemptDecision.FAILURE, MonitoringAttemptPolicy.decide(MonitoringAttemptPolicy.maxAttempts - 1))
    }

    @Test fun unexpectedExtraAttemptsFailInsteadOfLoopingForever() {
        assertEquals(MonitoringAttemptDecision.FAILURE, MonitoringAttemptPolicy.decide(MonitoringAttemptPolicy.maxAttempts))
        assertEquals(MonitoringAttemptDecision.FAILURE, MonitoringAttemptPolicy.decide(MonitoringAttemptPolicy.maxAttempts + 5))
    }
}
