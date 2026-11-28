package ai.cyberguard.mobile.security

/**
 * Audit timeline search and paging rules. Operator search text is treated
 * literally — LIKE wildcards are stripped so a search can never silently
 * widen into a pattern match. Paging grows a single bounded query rather
 * than offsetting, which stays stable for an append-only ledger.
 */
object AuditQueryPolicy {
    const val PAGE_SIZE = 50

    fun sanitise(raw: String): String = raw.trim().take(100).filter { it != '%' && it != '_' }

    fun limitFor(pages: Int): Int = PAGE_SIZE * pages.coerceAtLeast(1)

    /** A full page of results means older events may still exist. */
    fun canLoadMore(visibleCount: Int, pages: Int): Boolean = visibleCount >= limitFor(pages)
}
