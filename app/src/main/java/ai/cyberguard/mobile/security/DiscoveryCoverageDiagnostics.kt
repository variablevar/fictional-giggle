package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.DiscoveryObservationEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus

data class DiscoveryCoverageReport(
    val sessionId: Long,
    val scope: String,
    val candidateIps: Int,
    val hostsChecked: Int,
    val attemptedTcpChecks: Int,
    val positiveTcpObservations: Int,
    val positivelyObservedEndpoints: Set<String>,
    val positiveResponsesByPort: Map<Int, Int>,
    val skippedOrUnattemptedChecks: Int,
    val durationMillis: Long?,
    val completedAt: Long?,
    val completed: Boolean,
    val limitation: String
) {
    fun exportCsv(): String = buildString {
        appendLine("session_id,scope,completed_at,endpoint_ip")
        positivelyObservedEndpoints.sorted().forEach { ip ->
            append(sessionId).append(',').append(scope).append(',').append(completedAt ?: "")
                .append(',').append(ip).appendLine()
        }
    }
}

data class ScannerComparison(
    val comparable: Boolean,
    val seenByBoth: Set<String> = emptySet(),
    val onlyRoboShadow: Set<String> = emptySet(),
    val onlyCyberGuard: Set<String> = emptySet(),
    val explanation: String
)

object DiscoveryCoverageDiagnostics {
    fun report(
        session: DiscoverySessionEntity,
        observations: List<DiscoveryObservationEntity>
    ): DiscoveryCoverageReport {
        val ports = session.scanPolicy.removePrefix("tcp:")
            .split(',')
            .mapNotNull { it.toIntOrNull() }
            .toSet()
        val attempted = observations.count { it.attempted }
        val positives = observations.filter { it.attempted && it.positivelyObserved }
        val expected = session.checkedHosts * ports.size
        return DiscoveryCoverageReport(
            sessionId = session.id,
            scope = session.scope,
            candidateIps = session.checkedHosts,
            hostsChecked = observations.filter { it.attempted }.map { it.ipAddress }.toSet().size,
            attemptedTcpChecks = attempted,
            positiveTcpObservations = positives.size,
            positivelyObservedEndpoints = positives.mapTo(linkedSetOf()) { it.ipAddress },
            positiveResponsesByPort = positives.groupingBy { it.port }.eachCount(),
            skippedOrUnattemptedChecks = (expected - attempted).coerceAtLeast(0),
            durationMillis = session.completedAt?.minus(session.startedAt),
            completedAt = session.completedAt,
            completed = session.status == DiscoveryStatus.COMPLETED && session.observationsComplete,
            limitation = "A positive TCP response confirms only reachability of an approved port at that time. No response does not prove an endpoint is offline."
        )
    }

    fun compareWithRoboShadow(
        latest: DiscoveryCoverageReport,
        roboShadowCurrentIps: Collection<String>
    ): ScannerComparison {
        if (!latest.completed) {
            return ScannerComparison(
                comparable = false,
                explanation = "CyberGuard's latest session did not complete with full recorded coverage; scanner counts are incomparable."
            )
        }
        val robo = roboShadowCurrentIps.mapNotNull(::normaliseIpv4).toSet()
        val cyber = latest.positivelyObservedEndpoints
        return ScannerComparison(
            comparable = true,
            seenByBoth = cyber intersect robo,
            onlyRoboShadow = robo - cyber,
            onlyCyberGuard = cyber - robo,
            explanation = "Only current, distinct IPv4 endpoint observations are compared. RoboShadow entries may be cached, advertised, or otherwise not comparable to CyberGuard's bounded TCP checks."
        )
    }

    fun parseRoboShadowIpList(text: String): Set<String> =
        text.lineSequence().mapNotNull(::normaliseIpv4).toSet()

    private fun normaliseIpv4(value: String): String? {
        val parts = value.trim().split('.')
        if (parts.size != 4) return null
        if (parts.any { it.toIntOrNull()?.let { octet -> octet !in 0..255 } != false }) return null
        return parts.joinToString(".") { it.toInt().toString() }
    }
}
