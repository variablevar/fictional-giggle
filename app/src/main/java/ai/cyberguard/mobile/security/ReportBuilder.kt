package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.FindingEntity
import ai.cyberguard.mobile.data.IncidentEntity
import java.util.Date

object ReportBuilder {
    fun build(businessName: String, assets: List<AssetEntity>, findings: List<FindingEntity>, incidents: List<IncidentEntity>, posture: PostureAssessment? = null): String = buildString {
        appendLine("CYBERGUARD AI — LOCAL SECURITY REPORT")
        appendLine("Business: $businessName")
        appendLine("Generated: ${Date()}")
        appendLine("Inventory: ${assets.size} observed asset(s)")
        appendLine("New/review findings: ${findings.size}")
        appendLine("Incident summaries: ${incidents.size}")
        appendLine()
        findings.forEach { appendLine("[${it.severity}] ${it.title}: ${it.detail}") }
        incidents.forEach { appendLine("[${it.severity}] ${it.title} (${it.eventCount} events) — ${it.recommendedAction}") }
        posture?.let {
            appendLine()
            appendLine("SECURITY POSTURE — Evidence-based posture assessment")
            appendLine("Assessment coverage: ${it.coveragePercent}%")
            appendLine("Assessed score: " + (it.assessedScore?.toString() ?: "Insufficient evidence"))
            appendLine("Scoring policy: ${it.policyVersion}")
            it.recommendations.take(5).forEach { recommendation ->
                appendLine("[${recommendation.controlId}] ${recommendation.action}")
            }
            appendLine("Manual attestations are self-reported and not technically verified.")
        }
        appendLine()
        appendLine("Limitations: Android cannot passively observe LAN traffic or prove device identity. Discovery reflects bounded, authorised TCP reachability checks only. Imported IDS logs are evidence references, not independently verified packet evidence.")
    }
}