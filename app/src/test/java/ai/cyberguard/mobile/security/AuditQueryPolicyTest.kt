package ai.cyberguard.mobile.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditQueryPolicyTest {
    @Test fun searchTextIsLiteralAndNeverALikePattern() {
        assertEquals("scope", AuditQueryPolicy.sanitise("  %sco%pe_  "))
        assertEquals("", AuditQueryPolicy.sanitise("%%%___"))
    }

    @Test fun searchTextIsTrimmedAndBounded() {
        assertEquals("audit", AuditQueryPolicy.sanitise("  audit  "))
        assertEquals(100, AuditQueryPolicy.sanitise("x".repeat(250)).length)
    }

    @Test fun pagingGrowsTheBoundedLimit() {
        assertEquals(AuditQueryPolicy.PAGE_SIZE, AuditQueryPolicy.limitFor(1))
        assertEquals(AuditQueryPolicy.PAGE_SIZE, AuditQueryPolicy.limitFor(0))
        assertEquals(3 * AuditQueryPolicy.PAGE_SIZE, AuditQueryPolicy.limitFor(3))
    }

    @Test fun loadMoreOnlyWhenPageIsFull() {
        assertFalse(AuditQueryPolicy.canLoadMore(visibleCount = 12, pages = 1))
        assertTrue(AuditQueryPolicy.canLoadMore(visibleCount = AuditQueryPolicy.PAGE_SIZE, pages = 1))
        assertFalse(AuditQueryPolicy.canLoadMore(visibleCount = AuditQueryPolicy.PAGE_SIZE, pages = 2))
    }
}
