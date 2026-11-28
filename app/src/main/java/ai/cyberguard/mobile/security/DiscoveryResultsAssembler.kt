package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetChangeCategory
import ai.cyberguard.mobile.data.AssetChangeEntity
import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.DiscoveryObservationEntity
import ai.cyberguard.mobile.data.DiscoverySessionEntity
import ai.cyberguard.mobile.data.DiscoveryStatus
import ai.cyberguard.mobile.data.FindingEntity
import ai.cyberguard.mobile.data.FindingSeverity

enum class OwnershipReviewState { REVIEWED_TRUSTED, REVIEW_REQUIRED, UNRECOGNISED, UNKNOWN }
enum class SecurityAttentionState { ACTION_REQUIRED, REVIEW_RECOMMENDED, NO_CURRENT_FLAGGED_FINDINGS, INSUFFICIENT_EVIDENCE }

data class EndpointResult(
    val ipAddress: String,
    val serviceNames: List<String>,
    val assetId: Long?,
    val ownership: OwnershipReviewState,
    val attention: SecurityAttentionState,
    val newlyObserved: Boolean
)

data class DiscoveryResults(
    val sessionId: Long,
    val scope: String,
    val status: DiscoveryStatus,
    val coverageComplete: Boolean,
    val candidates: Int,
    /** Total usable addresses in the authorised range; null when the scope cannot be re-validated. */
    val authorisedRangeAddresses: Long?,
    /** True when the bounded enumeration plan covered fewer addresses than the authorised range contains. */
    val enumerationTruncated: Boolean,
    val hostsChecked: Int,
    val attemptedProbes: Int,
    val positiveProbes: Int,
    val endpoints: List<EndpointResult>,
    val changeCount: Int,
    val newlyObservedCount: Int,
    val limitation: String,
    /** Self-reported mDNS advertisements recorded for this session; never part of TCP comparability. */
    val mdnsAdvertisements: List<ai.cyberguard.mobile.data.MdnsAdvertisementEntity> = emptyList(),
    /** Self-reported SSDP/UPnP advertisements recorded for this session; description URLs are never fetched. */
    val ssdpAdvertisements: List<ai.cyberguard.mobile.data.SsdpAdvertisementEntity> = emptyList()
)

/** Assembles the post-scan review view from stored evidence only. Pure and JVM-testable. */
object DiscoveryResultsAssembler {
    private val portNames = mapOf(22 to "ssh", 80 to "http", 443 to "https", 445 to "smb")

    fun build(
        session: DiscoverySessionEntity,
        observations: List<DiscoveryObservationEntity>,
        changes: List<AssetChangeEntity>,
        assets: List<AssetEntity>,
        unresolvedFindings: List<FindingEntity>,
        mdnsAdvertisements: List<ai.cyberguard.mobile.data.MdnsAdvertisementEntity> = emptyList(),
        ssdpAdvertisements: List<ai.cyberguard.mobile.data.SsdpAdvertisementEntity> = emptyList()
    ): DiscoveryResults {
        val complete = session.status == DiscoveryStatus.COMPLETED && session.observationsComplete
        val sessionChanges = changes.filter { it.currentSessionId == session.id }
        val newlyObserved = sessionChanges.asSequence()
            .filter { it.category == AssetChangeCategory.NEW_OBSERVATION }
            .mapTo(mutableSetOf()) { it.ipAddress }
        val assetsByIp = assets.associateBy { it.ipAddress }

        val endpoints = observations.asSequence()
            .filter { it.attempted && it.positivelyObserved }
            .groupBy({ it.ipAddress }, { it.port })
            .map { (ip, ports) ->
                val asset = assetsByIp[ip]
                val findingsForEndpoint = unresolvedFindings.filter { it.assetIp == ip }
                EndpointResult(
                    ipAddress = ip,
                    serviceNames = ports.distinct().sorted().map { portNames[it] ?: "tcp/$it" },
                    assetId = asset?.id,
                    ownership = when {
                        asset == null -> OwnershipReviewState.UNKNOWN
                        asset.trusted -> OwnershipReviewState.REVIEWED_TRUSTED
                        else -> OwnershipReviewState.REVIEW_REQUIRED
                    },
                    attention = when {
                        !complete -> SecurityAttentionState.INSUFFICIENT_EVIDENCE
                        findingsForEndpoint.any { it.severity == FindingSeverity.HIGH || it.severity == FindingSeverity.CRITICAL } -> SecurityAttentionState.ACTION_REQUIRED
                        findingsForEndpoint.isNotEmpty() -> SecurityAttentionState.REVIEW_RECOMMENDED
                        else -> SecurityAttentionState.NO_CURRENT_FLAGGED_FINDINGS
                    },
                    newlyObserved = ip in newlyObserved
                )
            }
            .sortedBy { endpoint -> endpoint.ipAddress.split('.').mapNotNull { it.toIntOrNull() }.fold(0L) { acc, octet -> (acc shl 8) or octet.toLong() } }

        val capacity = runCatching { NetworkScopeValidator.hostCapacity(session.scope) }.getOrNull()
        return DiscoveryResults(
            sessionId = session.id,
            scope = session.scope,
            status = session.status,
            coverageComplete = complete,
            candidates = session.candidateAddresses,
            authorisedRangeAddresses = capacity,
            enumerationTruncated = capacity != null && capacity > session.candidateAddresses,
            hostsChecked = session.hostsActuallyChecked,
            attemptedProbes = session.attemptedTcpProbes,
            positiveProbes = session.positiveTcpObservations,
            endpoints = endpoints,
            changeCount = sessionChanges.count { it.category != AssetChangeCategory.BASELINE_CREATED },
            newlyObservedCount = newlyObserved.size,
            limitation = if (complete)
                "Positive TCP responses confirm approved-port reachability at scan time only; they do not prove device identity or complete LAN coverage."
            else
                "This check did not complete with full recorded coverage; results are partial and must not be compared with complete checks.",
            mdnsAdvertisements = mdnsAdvertisements,
            ssdpAdvertisements = ssdpAdvertisements
        )
    }
}
