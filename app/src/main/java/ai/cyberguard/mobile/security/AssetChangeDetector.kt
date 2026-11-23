package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetChangeCategory
import ai.cyberguard.mobile.data.AssetChangeEntity
import ai.cyberguard.mobile.data.DiscoveryObservationEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus

data class DiscoverySnapshot(
    val session: DiscoverySessionEntity,
    val observations: List<DiscoveryObservationEntity>
)

object AssetChangeDetector {
    fun comparable(baseline: DiscoverySnapshot, current: DiscoverySnapshot): Boolean =
        baseline.session.status == DiscoveryStatus.COMPLETED &&
            current.session.status == DiscoveryStatus.COMPLETED &&
            baseline.session.completedAt != null &&
            current.session.completedAt != null &&
            baseline.session.observationsComplete &&
            current.session.observationsComplete &&
            baseline.session.scope == current.session.scope &&
            baseline.session.scanPolicy.isNotBlank() &&
            baseline.session.scanPolicy == current.session.scanPolicy &&
            baseline.session.discoveryMethod.isNotBlank() &&
            baseline.session.discoveryMethod == current.session.discoveryMethod

    fun detect(
        baseline: DiscoverySnapshot,
        current: DiscoverySnapshot,
        previouslyObservedEndpoints: Set<String> = emptySet()
    ): List<AssetChangeEntity> {
        if (!comparable(baseline, current)) return emptyList()

        val baselinePositive = positiveByEndpoint(baseline.observations)
        val currentPositive = positiveByEndpoint(current.observations)
        val changes = mutableListOf<AssetChangeEntity>()
        val detectedAt = current.session.completedAt ?: current.session.startedAt

        currentPositive.forEach { (ip, ports) ->
            if (ip !in baselinePositive) {
                val category = if (ip in previouslyObservedEndpoints) {
                    AssetChangeCategory.ENDPOINT_REOBSERVED
                } else {
                    AssetChangeCategory.NEW_OBSERVATION
                }
                changes += endpointChange(
                    category, current, baseline, ip, detectedAt,
                    if (category == AssetChangeCategory.ENDPOINT_REOBSERVED)
                        "Endpoint observed again in this completed authorised TCP check."
                    else
                        "Newly observed endpoint responded during this completed authorised TCP check."
                )
            }
            ports.filter { it !in (baselinePositive[ip] ?: emptySet()) }.forEach { port ->
                changes += serviceChange(
                    AssetChangeCategory.SERVICE_OBSERVED, current, baseline, ip, port, detectedAt,
                    "Approved TCP port $port responded at $ip in this check; this does not identify the service."
                )
            }
        }

        baselinePositive.forEach { (ip, ports) ->
            if (ip !in currentPositive) {
                changes += endpointChange(
                    AssetChangeCategory.ENDPOINT_NOT_OBSERVED, current, baseline, ip, detectedAt,
                    "Previously observed endpoint not seen in this completed comparable check; this does not prove it is offline or removed."
                )
            }
            ports.filter { it !in (currentPositive[ip] ?: emptySet()) }.forEach { port ->
                changes += serviceChange(
                    AssetChangeCategory.SERVICE_NOT_OBSERVED, current, baseline, ip, port, detectedAt,
                    "Previously observed service on approved TCP port $port did not respond at $ip in this check; this does not prove the port closed."
                )
            }
        }
        return changes.distinctBy { listOf(it.currentSessionId, it.baselineSessionId, it.ipAddress, it.port, it.category) }
    }

    private fun positiveByEndpoint(observations: List<DiscoveryObservationEntity>): Map<String, Set<Int>> =
        observations.asSequence()
            .filter { it.attempted && it.positivelyObserved }
            .groupBy { it.ipAddress }
            .mapValues { (_, values) -> values.map { it.port }.toSet() }

    private fun endpointChange(
        category: AssetChangeCategory,
        current: DiscoverySnapshot,
        baseline: DiscoverySnapshot,
        ip: String,
        at: Long,
        explanation: String
    ) = AssetChangeEntity(
        currentSessionId = current.session.id,
        baselineSessionId = baseline.session.id,
        ipAddress = ip,
        category = category,
        detectedAt = at,
        explanation = explanation
    )

    private fun serviceChange(
        category: AssetChangeCategory,
        current: DiscoverySnapshot,
        baseline: DiscoverySnapshot,
        ip: String,
        port: Int,
        at: Long,
        explanation: String
    ) = AssetChangeEntity(
        currentSessionId = current.session.id,
        baselineSessionId = baseline.session.id,
        ipAddress = ip,
        port = port,
        category = category,
        detectedAt = at,
        explanation = explanation
    )
}
