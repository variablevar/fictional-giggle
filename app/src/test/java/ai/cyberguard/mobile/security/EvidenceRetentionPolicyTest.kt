package ai.cyberguard.mobile.security

import org.junit.Assert.assertEquals
import org.junit.Test

class EvidenceRetentionPolicyTest {
    @Test fun retentionWindowIsThirtyDays() {
        assertEquals(30L * 24 * 60 * 60 * 1000, EvidenceRetentionPolicy.RETENTION_MILLIS)
    }

    @Test fun cutoffIsExactlyOneWindowBeforeNow() {
        val now = 1_800_000_000_000L
        assertEquals(now - EvidenceRetentionPolicy.RETENTION_MILLIS, EvidenceRetentionPolicy.cutoffEpochMillis(now))
    }
}
