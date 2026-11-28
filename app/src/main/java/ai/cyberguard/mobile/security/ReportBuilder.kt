package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssessmentSessionEntity
import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.FindingEntity
import ai.cyberguard.mobile.data.FindingSeverity
import ai.cyberguard.mobile.data.IncidentEntity
import ai.cyberguard.mobile.data.ImportedInventoryEntity
import java.security.MessageDigest
import java.util.Date

object ReportBuilder {
    fun identifier(assessment: AssessmentSessionEntity?, discovery: DiscoverySessionEntity?): String {
        val seed = listOf(
            assessment?.id ?: 0L,
            assessment?.approvedAt ?: 0L,
            assessment?.scope.orEmpty(),
            assessment?.status.orEmpty(),
            discovery?.id ?: 0L,
            discovery?.startedAt ?: 0L,
            discovery?.status?.name.orEmpty()
        ).joinToString("|")
        val digest = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray())
            .joinToString("") { "%02x".format(it) }
        return "CG-" + digest.take(12).uppercase()
    }
    fun build(
        businessName: String,
        assets: List<AssetEntity>,
        findings: List<FindingEntity>,
        incidents: List<IncidentEntity>,
        posture: PostureAssessment? = null,
        assessment: AssessmentSessionEntity? = null,
        operatorRole: String? = null,
        discovery: DiscoverySessionEntity? = null,
        importedInventory: List<ImportedInventoryEntity> = emptyList()
    ): String = buildString {
        appendLine("CYBERGUARD AI — LOCAL SECURITY REPORT")
        appendLine("Client/site: $businessName")
        operatorRole?.let { appendLine("Prepared by: $it") }
        appendLine("Generated: ${Date()}")
        appendLine("Report ID: ${identifier(assessment, discovery)}")
        appendLine("Inventory: ${assets.size} locally retained observed asset(s) across assessment history")
        appendLine("Known/trusted designations: ${assets.count { it.trusted }}")
        appendLine("Assets needing review: ${assets.count { !it.trusted }}")
        appendLine("Open findings: ${findings.count { !it.resolved }}")
        appendLine("Incident summaries: ${incidents.size}")
        appendLine("Provider-declared inventory rows: ${importedInventory.size}")
        if (importedInventory.isNotEmpty()) appendLine("Provider inventory sources: " + importedInventory.map { it.provider }.distinct().joinToString())

        assessment?.let {
            appendLine()
            appendLine("ASSESSMENT SCOPE")
            appendLine("Approved range: ${it.scope}")
            appendLine("Assessment status: ${it.status}")
            it.discoverySessionId?.let { sessionId -> appendLine("Linked discovery session: #$sessionId") }
        } ?: appendLine("Assessment scope: no linked approved assessment record.")

        discovery?.let { session ->
            appendLine()
            appendLine("ASSESSMENT COVERAGE")
            appendLine("Discovery outcome: ${session.status}")
            appendLine("Candidate addresses in this bounded check: ${session.candidateAddresses}")
            appendLine("Addresses checked: ${session.hostsActuallyChecked}")
            appendLine("Approved TCP probes attempted: ${session.attemptedTcpProbes}")
            appendLine("Positive TCP observations: ${session.positiveTcpObservations}")
            appendLine("Recorded method: handset bounded TCP reachability")
            if (NetworkScopeValidator.isApprovedScope(session.scope) && NetworkScopeValidator.hostCapacity(session.scope) > session.candidateAddresses) {
                appendLine("Coverage warning: the approved range is larger than the 254-address enumeration limit; only the recorded candidate set was checked.")
            }
            appendLine("Session limitation: ${session.limitations}")
        }

        appendLine()
        appendLine("OBSERVATION SOURCES")
        appendLine("Handset evidence: bounded authorised TCP reachability only.")
        if (importedInventory.isNotEmpty()) appendLine("Imported router/AP inventory: provider-declared evidence, retained separately and not identity proof.")

        appendLine("FINDINGS AND INCIDENTS")
        if (findings.isEmpty() && incidents.isEmpty()) appendLine("No local findings or incident summaries are currently recorded. This is not proof that the network is safe.")
        findings.forEach { appendLine("[${it.severity}] ${it.title}: ${it.detail}") }
        incidents.forEach { appendLine("[${it.severity}] ${it.title} (${it.eventCount} events) — ${it.recommendedAction}") }

        posture?.let {
            appendLine()
            appendLine("SECURITY POSTURE — Evidence-based posture assessment")
            appendLine("Assessment coverage: ${it.coveragePercent}%")
            appendLine("Assessed score: " + (it.assessedScore?.toString() ?: "Insufficient evidence"))
            appendLine("Scoring policy: ${it.policyVersion}")
            it.recommendations.take(5).forEach { recommendation -> appendLine("[${recommendation.controlId}] ${recommendation.action}") }
            appendLine("Manual attestations are self-reported and not technically verified.")
        }

        appendLine()
        appendLine("FOLLOW-UP CHECKLIST")
        if (assets.any { !it.trusted }) appendLine("- Review and name ${assets.count { !it.trusted }} recorded asset(s) that still need an ownership decision.")
        else appendLine("- Reconfirm trusted designations during the next authorised assessment; trust does not establish security.")
        val priorityFindings = findings.count { !it.resolved && (it.severity == FindingSeverity.HIGH || it.severity == FindingSeverity.CRITICAL) }
        if (priorityFindings > 0) appendLine("- Validate and act on $priorityFindings high-priority recorded finding(s) using their linked evidence.")
        else appendLine("- Review recorded findings and changes with the client; absence of a high-priority finding is not proof of safety.")
        appendLine("- Compare the next authorised, comparable assessment with this record and document any ownership or configuration changes.")

        appendLine()
        appendLine("Limitations: Android cannot passively observe LAN traffic or prove device identity. Discovery reflects bounded, authorised TCP reachability checks only. Imported IDS logs are evidence references, not independently verified packet evidence. CyberGuard is configured for one local client/site profile; do not use its retained inventory as a multi-client record.")
    }
}
