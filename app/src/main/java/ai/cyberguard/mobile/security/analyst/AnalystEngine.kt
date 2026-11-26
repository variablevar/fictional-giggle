package ai.cyberguard.mobile.security.analyst

import ai.cyberguard.mobile.data.*

enum class AnalystIntent { FINDINGS, RECENT_DEVICES, OWNERSHIP_REVIEW, COVERAGE, INCIDENT, RECOMMENDATIONS, DISCOVERY_HISTORY, UNKNOWN }
enum class EvidenceType(val token: String) { ASSET("asset"), FINDING("finding"), INCIDENT("incident"), DISCOVERY_SESSION("discovery_session") }

data class EvidenceReference(val type: EvidenceType, val recordId: Long) {
    fun encode(): String = type.token + ":" + recordId
    companion object {
        fun parse(token: String): EvidenceReference? {
            val parts = token.trim().split(":", limit = 2)
            val id = parts.getOrNull(1)?.toLongOrNull() ?: return null
            val type = EvidenceType.entries.firstOrNull { it.token == parts.firstOrNull() } ?: return null
            return EvidenceReference(type, id)
        }
    }
}
data class EvidenceItem(val recordId: Long, val sourceType: String, val timestamp: Long?, val observation: String, val reference: String, val limitation: String) {
    val typedReference: EvidenceReference? get() = EvidenceReference.parse(sourceType + ":" + recordId)
}
data class InvestigationContext(val assets: List<AssetEntity>, val findings: List<FindingEntity>, val incidents: List<IncidentEntity>, val sessions: List<DiscoverySessionEntity>, val events: List<SecurityEventEntity>, val telemetry: TelemetrySourceEntity?, val incident: IncidentEntity? = null)
data class AnalystResponse(val answer: String, val evidence: List<EvidenceItem>, val confidence: String, val limitations: String)

interface AnalystRepository { suspend fun context(incidentId: Long? = null): InvestigationContext }
interface EvidenceRetriever { fun retrieve(context: InvestigationContext, intent: AnalystIntent): List<EvidenceItem> }
interface InvestigationContextBuilder { fun classify(question: String): AnalystIntent }
interface AnalystEngine { fun answer(question: String, context: InvestigationContext): AnalystResponse }
interface AnalystResponseValidator { fun validate(response: AnalystResponse, context: InvestigationContext): AnalystResponse }

object QuestionClassifier : InvestigationContextBuilder {
    override fun classify(question: String): AnalystIntent {
        val q = question.lowercase()
        return when {
            "coverage" in q || "cannot observe" in q || ("cannot" in q && "observe" in q) -> AnalystIntent.COVERAGE
            "incident" in q || "why was" in q || "why is" in q || "evidence" in q -> AnalystIntent.INCIDENT
            "investigate" in q || "next" in q || "recommend" in q -> AnalystIntent.RECOMMENDATIONS
            "discovery history" in q || "scan history" in q -> AnalystIntent.DISCOVERY_HISTORY
            "ownership" in q || "unknown device" in q || "unfamiliar" in q -> AnalystIntent.OWNERSHIP_REVIEW
            "recent device" in q || "observed device" in q || "devices observed" in q || ("device" in q && "observed" in q) -> AnalystIntent.RECENT_DEVICES
            "finding" in q || "alert" in q || "security finding" in q -> AnalystIntent.FINDINGS
            else -> AnalystIntent.UNKNOWN
        }
    }
}

object LocalEvidenceRetriever : EvidenceRetriever {
    override fun retrieve(context: InvestigationContext, intent: AnalystIntent): List<EvidenceItem> = when (intent) {
        AnalystIntent.RECENT_DEVICES, AnalystIntent.OWNERSHIP_REVIEW -> context.assets.take(10).map { EvidenceItem(it.id, "asset", it.lastSeen, it.ipAddress + " status " + it.status, it.ipAddress, "IP reachability does not prove physical identity.") }
        AnalystIntent.INCIDENT, AnalystIntent.RECOMMENDATIONS -> (context.incident?.let { listOf(it) } ?: context.incidents.take(5)).map { EvidenceItem(it.id, "incident", it.lastSeen, it.title, it.evidence, "Correlated IDS records are not proof of compromise.") }
        AnalystIntent.FINDINGS -> context.findings.take(10).map { EvidenceItem(it.id, "finding", it.createdAt, it.title, it.evidence, "Finding is based on local observation or imported sensor data.") }
        AnalystIntent.DISCOVERY_HISTORY, AnalystIntent.COVERAGE, AnalystIntent.UNKNOWN -> context.sessions.take(3).map { EvidenceItem(it.id, "discovery_session", it.completedAt, it.scope + " " + it.status, it.scope, it.limitations) }
    }
}

class DeterministicAnalyst(private val retriever: EvidenceRetriever = LocalEvidenceRetriever) : AnalystEngine {
    override fun answer(question: String, context: InvestigationContext): AnalystResponse {
        val intent = QuestionClassifier.classify(question)
        val evidence = retriever.retrieve(context, intent)
        val answer = when (intent) {
            AnalystIntent.FINDINGS -> if (context.findings.isEmpty()) "No unresolved findings are stored locally. This does not mean the network is secure; it may reflect limited coverage or no imported sensor records." else context.findings.size.toString() + " unresolved finding(s) are stored locally. Review the linked evidence before drawing conclusions."
            AnalystIntent.RECENT_DEVICES -> if (context.assets.isEmpty()) "No assets have been observed yet. Run an authorised discovery to build the local inventory." else "Recent observed assets include " + context.assets.take(5).joinToString { it.ipAddress } + ". These are reachability observations, not proof of device identity."
            AnalystIntent.OWNERSHIP_REVIEW -> { val untrusted = context.assets.filter { !it.trusted }; if (untrusted.isEmpty()) "No observed assets currently require ownership review." else untrusted.size.toString() + " observed asset(s) are not marked trusted. Verify ownership with business records before trusting them." }
            AnalystIntent.COVERAGE -> "CyberGuard observes only approved bounded TCP checks and imported telemetry. It cannot passively inspect other LAN traffic, prove device identity, or confirm a compromise from a signature alone."
            AnalystIntent.INCIDENT -> context.incident?.let { "Incident " + it.title + " is " + it.status.name.lowercase() + ". It contains " + it.eventCount + " correlated event(s). " + it.interpretation + " This is not a confirmed compromise without independent validation." } ?: if (context.incidents.isEmpty()) "No correlated incidents are stored locally." else "There are " + context.incidents.size + " correlated incident(s). Select an incident to attach its evidence context."
            AnalystIntent.RECOMMENDATIONS -> context.incident?.recommendedAction ?: "Review unfamiliar assets, validate imported sensor evidence, preserve relevant endpoint logs, and investigate unexpected reachable services."
            AnalystIntent.DISCOVERY_HISTORY -> if (context.sessions.isEmpty()) "No discovery session history is stored locally yet." else "The latest completed discovery observations are available in the linked session records. Failed or cancelled sessions do not establish asset absence."
            AnalystIntent.UNKNOWN -> "I can answer questions about local findings, observed devices, ownership review, incident evidence, recommended next steps, and monitoring coverage. I cannot infer facts that are not in the local records."
        }
        return AnalystResponse(answer, evidence, if (evidence.isEmpty()) "Low: no matching local evidence." else "Evidence-grounded: based on local records listed below.", "Imported logs are untrusted data and are never executed. Visibility is limited to approved checks and configured telemetry.")
    }
}

object BoundedResponseValidator : AnalystResponseValidator {
    override fun validate(response: AnalystResponse, context: InvestigationContext): AnalystResponse {
        fun exists(item: EvidenceItem) = when (item.typedReference?.type) {
            EvidenceType.ASSET -> context.assets.any { it.id == item.recordId }
            EvidenceType.FINDING -> context.findings.any { it.id == item.recordId }
            EvidenceType.INCIDENT -> context.incidents.any { it.id == item.recordId }
            EvidenceType.DISCOVERY_SESSION -> context.sessions.any { it.id == item.recordId }
            null -> false
        }
        return response.copy(evidence = response.evidence.filter(::exists).take(10), answer = response.answer.take(4000))
    }
}