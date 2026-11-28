package ai.cyberguard.mobile.security.analyst

import ai.cyberguard.mobile.data.SecurityDao

/** Investigation evidence is limited to the active site; other sites' records are never mixed in. */
class RoomAnalystRepository(private val dao: SecurityDao, private val siteId: Long) : AnalystRepository {
    override suspend fun context(incidentId: Long?): InvestigationContext = InvestigationContext(
        assets = dao.assetListForSite(siteId),
        findings = dao.findingListForSite(siteId),
        incidents = dao.incidentListForSite(siteId),
        sessions = dao.sessionListForSite(siteId),
        events = dao.eventListForSite(siteId),
        telemetry = dao.telemetrySourceNow(),
        incident = incidentId?.let { dao.incident(it) }
    )
}
