package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.SiteProfileIds

/**
 * Site lifecycle guardrails. The legacy bucket holds all pre-multi-site
 * evidence and must always remain selectable; archiving never deletes data —
 * it only hides a site from new work, and the active site must be switched
 * away from before it can be archived.
 */
object SiteProfilePolicy {
    fun canArchive(siteId: Long, activeSiteId: Long): Boolean =
        siteId != SiteProfileIds.LEGACY && siteId != activeSiteId
}
