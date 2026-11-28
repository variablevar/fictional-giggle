package ai.cyberguard.mobile.monitoring

import ai.cyberguard.mobile.data.SiteProfileIds
import org.junit.Assert.assertEquals
import org.junit.Test

class MonitoringSiteBindingTest {
    @Test fun absentBindingResolvesToLegacySite() {
        assertEquals(SiteProfileIds.LEGACY, MonitoringSiteBinding.resolve(null))
    }

    @Test fun invalidBindingResolvesToLegacySite() {
        assertEquals(SiteProfileIds.LEGACY, MonitoringSiteBinding.resolve(0L))
        assertEquals(SiteProfileIds.LEGACY, MonitoringSiteBinding.resolve(-3L))
    }

    @Test fun recordedBindingIsHonoured() {
        assertEquals(2L, MonitoringSiteBinding.resolve(2L))
        assertEquals(SiteProfileIds.LEGACY, MonitoringSiteBinding.resolve(SiteProfileIds.LEGACY))
    }
}
