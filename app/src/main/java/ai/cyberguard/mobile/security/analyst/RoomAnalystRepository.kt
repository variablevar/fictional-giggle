package ai.cyberguard.mobile.security.analyst

import ai.cyberguard.mobile.data.SecurityDao

/**
 * Investigation evidence is limited to the active site; other sites' records
 * are never mixed in. The site is resolved per request so a site switch takes
 * effect on the next question without rebuilding the repository.
 */
class RoomAnalystRepository(private val dao: SecurityDao, private val siteId: () -> Long) : AnalystRepository {
    override suspend fun context(incidentId: Long?): InvestigationContext {
        val activeSite = siteId()
        return InvestigationContext(
            assets = dao.assetListForSite(activeSite),
            findings = dao.findingListForSite(activeSite),
            incidents = dao.incidentListForSite(activeSite),
            sessions = dao.sessionListForSite(activeSite),
            events = dao.eventListForSite(activeSite),
            telemetry = dao.telemetrySourceNow(),
            incident = incidentId?.let { dao.incident(it) }
        )
    }
}
