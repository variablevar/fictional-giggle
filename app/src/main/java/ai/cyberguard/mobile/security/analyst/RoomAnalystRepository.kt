package ai.cyberguard.mobile.security.analyst

import ai.cyberguard.mobile.data.SecurityDao

class RoomAnalystRepository(private val dao: SecurityDao) : AnalystRepository {
    override suspend fun context(incidentId: Long?): InvestigationContext = InvestigationContext(
        assets = dao.assetList(),
        findings = dao.findingList(),
        incidents = dao.incidentList(),
        sessions = dao.sessionList(),
        events = dao.eventList(),
        telemetry = dao.telemetrySourceNow(),
        incident = incidentId?.let { dao.incident(it) }
    )
}