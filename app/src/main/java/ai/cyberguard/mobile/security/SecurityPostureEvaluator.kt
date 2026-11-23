package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*

enum class PostureCategory { ASSET_VISIBILITY, MONITORING_COVERAGE, FINDINGS_MANAGEMENT, INCIDENT_READINESS, BUSINESS_CONTROLS }
enum class PostureStatus { PASS, NEEDS_ATTENTION, UNKNOWN, NOT_APPLICABLE }
enum class PostureEvidenceKind { VERIFIED_OBSERVATION, DERIVED_ASSESSMENT, SELF_REPORTED, UNKNOWN }

data class PostureEvidence(val reference: String, val observedAt: Long?, val kind: PostureEvidenceKind)
data class PostureControl(
    val id: String, val category: PostureCategory, val title: String, val purpose: String,
    val status: PostureStatus, val method: String, val evidence: List<PostureEvidence>,
    val explanation: String, val recommendation: String, val limitations: String,
    val stale: Boolean = false
)
data class PostureRecommendation(val controlId: String, val priority: Int, val reason: String, val action: String)
data class PostureAssessment(
    val controls: List<PostureControl>, val assessedScore: Int?, val coveragePercent: Int,
    val recommendations: List<PostureRecommendation>, val policyVersion: String = POLICY_VERSION,
    val assessedAt: Long
) {
    val unknownCount get() = controls.count { it.status == PostureStatus.UNKNOWN }
    val attentionCount get() = controls.count { it.status == PostureStatus.NEEDS_ATTENTION }
    val staleCount get() = controls.count { it.stale }
    companion object { const val POLICY_VERSION = "posture-v1" }
}
data class PostureInput(
    val now: Long, val approvedScope: String, val assets: List<AssetEntity>,
    val sessions: List<DiscoverySessionEntity>, val changes: List<AssetChangeEntity>,
    val findings: List<FindingEntity>, val incidents: List<IncidentEntity>,
    val telemetry: TelemetrySourceEntity?, val attestations: List<SecurityControlAttestationEntity>
)

object SecurityPostureEvaluator {
    private const val freshnessMillis = 7L * 24 * 60 * 60 * 1000
    private val weights = mapOf(
        PostureCategory.ASSET_VISIBILITY to 20,
        PostureCategory.MONITORING_COVERAGE to 25,
        PostureCategory.FINDINGS_MANAGEMENT to 20,
        PostureCategory.INCIDENT_READINESS to 15,
        PostureCategory.BUSINESS_CONTROLS to 20
    )

    fun evaluate(input: PostureInput): PostureAssessment {
        val latest = input.sessions.firstOrNull { it.status == DiscoveryStatus.COMPLETED && it.observationsComplete }
        val fresh = latest?.completedAt?.let { input.now - it <= freshnessMillis } == true
        val controls = mutableListOf<PostureControl>()
        fun automatic(id:String, category:PostureCategory, title:String, pass:Boolean?, detail:String, action:String, evidence:String = latest?.id?.let { "discovery_session:$it" } ?: "") {
            val status = when (pass) { true -> PostureStatus.PASS; false -> PostureStatus.NEEDS_ATTENTION; null -> PostureStatus.UNKNOWN }
            controls += PostureControl(id, category, title, title, status, "Deterministic local assessment",
                if (evidence.isBlank()) emptyList() else listOf(PostureEvidence(evidence, latest?.completedAt, PostureEvidenceKind.VERIFIED_OBSERVATION)),
                detail, action, "Bounded TCP observations do not establish complete LAN visibility.", stale = pass == true && !fresh)
        }
        automatic("A1", PostureCategory.ASSET_VISIBILITY, "Authorised discovery evidence", latest != null,
            if (latest == null) "No completed authorised discovery with recorded coverage exists." else "Completed authorised discovery evidence exists.",
            "Complete an authorised discovery check.")
        automatic("A2", PostureCategory.ASSET_VISIBILITY, "Explained discovery coverage", latest?.observationsComplete,
            if (latest?.observationsComplete == true) "The latest session retained its coverage observations." else "Coverage cannot be explained from a complete observation set.",
            "Complete a fully recorded authorised discovery.")
        automatic("A3", PostureCategory.ASSET_VISIBILITY, "Endpoint ownership review", if (input.assets.isEmpty()) null else input.assets.all { it.trusted },
            "Trust is an operator ownership designation, not proof of safety.", "Review observed endpoints and record an ownership decision.")
        automatic("A4", PostureCategory.ASSET_VISIBILITY, "Endpoint change review", if (input.changes.isEmpty()) null else input.changes.all { it.acknowledged },
            "Unacknowledged changes require operator review.", "Review and acknowledge meaningful endpoint changes.")

        automatic("B1", PostureCategory.MONITORING_COVERAGE, "Approved discovery scope", input.approvedScope.isNotBlank(),
            "Only an explicit private scope permits CyberGuard discovery.", "Configure an authorised private discovery scope.", "configuration:approved_scope")
        automatic("B2", PostureCategory.MONITORING_COVERAGE, "Fresh discovery evidence", if (latest == null) null else fresh,
            "Successful discovery is stale after seven days.", "Complete a fresh authorised discovery.")
        automatic("B3", PostureCategory.MONITORING_COVERAGE, "Complete last discovery", latest?.observationsComplete,
            "Failed or interrupted scans do not establish monitoring coverage.", "Resolve scan conditions and complete an authorised check.")
        automatic("B5", PostureCategory.MONITORING_COVERAGE, "External sensor freshness",
            if (input.telemetry?.enabled != true) null else input.telemetry.lastSuccessAt?.let { input.now - it <= freshnessMillis },
            "External telemetry is optional and is assessed only when configured.", "Verify the configured sensor's latest successful update.",
            input.telemetry?.id?.let { "telemetry:$it" } ?: "")

        automatic("C1", PostureCategory.FINDINGS_MANAGEMENT, "Findings are reviewable", if (latest == null) null else true,
            "CyberGuard stores severity and local finding evidence; no findings do not prove security.", "Review findings using their local evidence.")
        automatic("C2", PostureCategory.FINDINGS_MANAGEMENT, "High-severity findings reviewed",
            if (latest == null) null else input.findings.none { !it.resolved && it.severity in setOf(FindingSeverity.HIGH, FindingSeverity.CRITICAL) },
            "Unresolved high or critical findings require review, not automatic compromise conclusions.", "Review unresolved high-severity findings.")
        automatic("D1", PostureCategory.INCIDENT_READINESS, "Incident workflow records", if (input.incidents.isEmpty()) null else input.incidents.all { it.status != IncidentStatus.NEW },
            "No incidents does not demonstrate a tested incident-response plan.", "Assign open incidents to an explicit review workflow.")
        automatic("D3", PostureCategory.INCIDENT_READINESS, "Incident decision history", if (input.incidents.isEmpty()) null else true,
            "Incident history is available where operator status changes are recorded.", "Record investigation decisions in incident history.")

        listOf(
            "E1" to "Backups and restoration testing", "E2" to "MFA on important accounts",
            "E3" to "Defined patching process", "E4" to "Endpoint protection", "E5" to "Staff cyber-awareness guidance",
            "E6" to "Incident-response contact or procedure"
        ).forEach { (id, title) ->
            val attestation = input.attestations.firstOrNull { it.controlId == id }
            val expired = attestation?.expiresAt?.let { it < input.now } == true
            val status = when {
                attestation == null || expired || attestation.answer == AttestationAnswer.UNKNOWN -> PostureStatus.UNKNOWN
                attestation.answer == AttestationAnswer.YES -> PostureStatus.PASS
                attestation.answer == AttestationAnswer.NO -> PostureStatus.NEEDS_ATTENTION
                attestation.answer == AttestationAnswer.NOT_APPLICABLE && attestation.note.isNotBlank() -> PostureStatus.NOT_APPLICABLE
                else -> PostureStatus.UNKNOWN
            }
            controls += PostureControl(id, PostureCategory.BUSINESS_CONTROLS, title, title, status, "Operator attestation",
                attestation?.let { listOf(PostureEvidence("attestation:$id", it.updatedAt, PostureEvidenceKind.SELF_REPORTED)) } ?: emptyList(),
                if (expired) "Self-reported evidence has expired and requires reassessment." else "Self-reported; CyberGuard cannot technically verify this control.",
                "Record or update this self-reported control.", "Do not store passwords, secrets, or sensitive supporting documents.", expired)
        }

        val eligible = controls.filter { it.status != PostureStatus.NOT_APPLICABLE }
        val assessed = eligible.filter { it.status != PostureStatus.UNKNOWN }
        val coverage = if (eligible.isEmpty()) 0 else assessed.size * 100 / eligible.size
        val score = if (coverage < 50) null else {
            val byCategory = PostureCategory.entries.sumOf { category ->
                val categoryControls = assessed.filter { it.category == category }
                if (categoryControls.isEmpty()) 0.0 else weights.getValue(category) * categoryControls.count { it.status == PostureStatus.PASS }.toDouble() / categoryControls.size
            }
            byCategory.toInt()
        }
        val recommendations = controls.filter { it.status == PostureStatus.NEEDS_ATTENTION || it.status == PostureStatus.UNKNOWN || it.stale }
            .map { control -> PostureRecommendation(control.id,
                when { control.status == PostureStatus.NEEDS_ATTENTION -> 1; control.stale -> 2; else -> 3 },
                control.explanation, control.recommendation) }
            .sortedWith(compareBy<PostureRecommendation> { it.priority }.thenBy { it.controlId })
        return PostureAssessment(controls, score, coverage, recommendations, assessedAt = input.now)
    }
}
