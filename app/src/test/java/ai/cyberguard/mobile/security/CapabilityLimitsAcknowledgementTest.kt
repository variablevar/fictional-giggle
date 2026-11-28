package ai.cyberguard.mobile.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CapabilityLimitsAcknowledgementTest {
    @Test
    fun acknowledgementIsRequiredUntilExplicitlyRecorded() {
        assertTrue(CapabilityLimitsAcknowledgement.isRequired(hasAcknowledged = false))
        assertFalse(CapabilityLimitsAcknowledgement.isRequired(hasAcknowledged = true))
    }

    @Test
    fun acknowledgementExplainsTheImportantPlatformLimits() {
        assertTrue(CapabilityLimitsAcknowledgement.MESSAGE.contains("cannot passively observe traffic"))
        assertTrue(CapabilityLimitsAcknowledgement.MESSAGE.contains("not continuous surveillance"))
        assertTrue(CapabilityLimitsAcknowledgement.MESSAGE.contains("authorised to assess"))
    }
}
