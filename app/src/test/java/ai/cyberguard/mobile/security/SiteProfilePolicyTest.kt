package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.SiteProfileIds
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SiteProfilePolicyTest {
    @Test fun legacySiteCanNeverBeArchived() {
        assertFalse(SiteProfilePolicy.canArchive(SiteProfileIds.LEGACY, activeSiteId = 9L))
    }

    @Test fun activeSiteCannotBeArchived() {
        assertFalse(SiteProfilePolicy.canArchive(4L, activeSiteId = 4L))
    }

    @Test fun inactiveNonLegacySiteCanBeArchived() {
        assertTrue(SiteProfilePolicy.canArchive(4L, activeSiteId = SiteProfileIds.LEGACY))
    }
}
