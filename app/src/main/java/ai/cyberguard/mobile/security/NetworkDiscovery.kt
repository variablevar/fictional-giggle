package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.CancellationException

data class DiscoveryResult(
    val scope: String,
    val checked: Int,
    val reachable: Int,
    val newAssets: Int,
    val missing: Int,
    val sessionId: Long,
    val changes: Int = 0
)

object AssetObservationPolicy {
    fun eligibleForMissing(asset: AssetEntity, scope: String) =
        asset.lastDiscoveryScope == scope &&
            (asset.status == AssetStatus.REACHABLE || asset.status == AssetStatus.NOT_OBSERVED)

    fun afterMiss(asset: AssetEntity) =
        asset.copy(status = AssetStatus.NOT_OBSERVED, missingObservations = asset.missingObservations + 1)

    fun isNewMissingCandidate(asset: AssetEntity) = asset.missingObservations == 2
}

internal data class HostProbeResult(
    val ipAddress: String,
    val observations: List<DiscoveryObservationEntity>
)

/** Bounded, non-root TCP reachability discovery for a user-approved private subnet. */
class NetworkDiscovery(
    private val dao: SecurityDao,
    private val probe: suspend (String, Int) -> Boolean = { host, port -> tcpProbe(host, port) },
    private val hostProvider: (String) -> List<String> = { NetworkScopeValidator.hosts(it) },
    private val arpTable: () -> Map<String, String> = { ArpTable.read() },
    private val siteId: Long = SiteProfileIds.LEGACY
) {
    private val ports = listOf(22 to "ssh", 80 to "http", 443 to "https", 445 to "smb")
    private val discoveryMethod = "Approved bounded TCP check"
    private val policyFingerprint = "tcp:" + ports.joinToString(",") { it.first.toString() }

    suspend fun scan(scope: String): DiscoveryResult {
        require(NetworkScopeValidator.isApprovedScope(scope)) {
            "Only private /16–/30 scopes are permitted."
        }
        check(DiscoveryScanCoordinator.tryAcquire()) { "A discovery scan is already running." }

        val started = System.currentTimeMillis()
        var sessionId = 0L
        return try {
            sessionId = dao.startSession(
                DiscoverySessionEntity(
                    siteId = siteId,
                    scope = scope,
                    startedAt = started,
                    scanPolicy = policyFingerprint,
                    discoveryMethod = discoveryMethod
                )
            )
            val hosts = hostProvider(scope)
            dao.addChainedAuditEvent(AuditEventFactory.discovery(
                AuditEventCategory.DISCOVERY_STARTED,
                DiscoverySessionEntity(id = sessionId, scope = scope, startedAt = started),
                AuditOutcome.UNKNOWN,
                "Authorised discovery started",
                "Candidates=" + hosts.size
            ))
            hosts.chunked(DiscoveryExecutionPolicy.hostBatchSize).forEach { hostBatch ->
                val completedBatch = DiscoveryExecutionPolicy.mapHosts(hostBatch) { ip -> probeHost(sessionId, ip) }
                val batchObservations = completedBatch.flatMap { it.observations }
                // Batch persistence bounds loss on cancellation; each batch has at most 16 hosts × 4 ports.
                dao.addDiscoveryObservations(batchObservations)
            }

            val completedAt = System.currentTimeMillis()
            val allObservations = dao.discoveryObservations(sessionId)
            val positiveEndpoints = allObservations.asSequence()
                .filter { it.attempted && it.positivelyObserved }
                .mapTo(mutableSetOf()) { it.ipAddress }
            val previous = dao.assetListForSite(siteId).associateBy { it.ipAddress }
            var newAssets = 0
            var serviceChanges = 0

            val arp = arpTable()
            positiveEndpoints.forEach { ip ->
                val old = previous[ip]
                val servicePorts = allObservations.filter { it.ipAddress == ip && it.positivelyObserved }
                    .map { it.port }
                    .toSet()
                val services = ports.filter { it.first in servicePorts }.map { it.second }
                // Reverse DNS is deliberately deferred: it must not delay or determine discovery coverage.
                val (mac, vendor) = NetworkContextEnrichment.enrichAsset(ip, old?.macAddress, old?.classification, arp)
                val saved = AssetEntity(
                    id = old?.id ?: 0, siteId = siteId, ipAddress = ip, hostname = old?.hostname,
                    macAddress = mac, classification = vendor,
                    firstSeen = old?.firstSeen ?: started, lastSeen = started,
                    status = AssetStatus.REACHABLE, services = services.joinToString(","),
                    userName = old?.userName, trusted = old?.trusted ?: false,
                    discoveryMethod = discoveryMethod, confidence = old?.confidence ?: 45,
                    missingObservations = 0, lastDiscoveryScope = scope
                )
                dao.saveAsset(saved)
                when {
                    old == null -> {
                        newAssets++
                        dao.addFinding(FindingEntity(siteId = siteId, type = FindingType.NEW_DEVICE, severity = FindingSeverity.INFO,
                            title = "New reachable device observed",
                            detail = "Observed " + ip + " via " + services.joinToString() + ". Verify ownership before trusting.",
                            assetIp = ip, createdAt = started))
                    }
                    old.status == AssetStatus.NOT_OBSERVED -> dao.addFinding(FindingEntity(
                        siteId = siteId, type = FindingType.REAPPEARED_DEVICE, severity = FindingSeverity.INFO,
                        title = "Previously unobserved device reappeared",
                        detail = ip + " responded to bounded checks again. This is a reachability observation, not identity proof.",
                        assetIp = ip, createdAt = started))
                    old.services != saved.services -> {
                        serviceChanges++
                        dao.addFinding(FindingEntity(siteId = siteId, type = FindingType.SERVICE_CHANGE, severity = FindingSeverity.LOW,
                            title = "Reachable service change",
                            detail = ip + ": " + old.services.ifBlank { "none" } + " → " + saved.services,
                            assetIp = ip, createdAt = started))
                    }
                }
            }

            var missing = 0
            previous.values.filter { it.ipAddress !in positiveEndpoints && AssetObservationPolicy.eligibleForMissing(it, scope) }
                .forEach { old ->
                    val missedAsset = AssetObservationPolicy.afterMiss(old)
                    dao.saveAsset(missedAsset)
                    if (AssetObservationPolicy.isNewMissingCandidate(missedAsset)) {
                        missing++
                        dao.addFinding(FindingEntity(siteId = siteId, type = FindingType.MISSING_DEVICE, severity = FindingSeverity.LOW,
                            title = "Device repeatedly not observed",
                            detail = old.ipAddress + " did not answer two consecutive bounded checks. This is not proof it disconnected.",
                            assetIp = old.ipAddress, createdAt = started))
                    }
                }

            val completed = session(
                id = sessionId, scope = scope, started = started, completedAt = completedAt,
                status = DiscoveryStatus.COMPLETED, candidates = hosts.size, records = allObservations,
                reachable = positiveEndpoints.size, newAssets = newAssets, serviceChanges = serviceChanges, missing = missing
            )
            dao.updateSession(completed)
            dao.addChainedAuditEvent(AuditEventFactory.discovery(
                AuditEventCategory.DISCOVERY_COMPLETED, completed, AuditOutcome.SUCCESS,
                "Authorised discovery completed",
                "Candidates=" + completed.candidateAddresses + "; checked=" + completed.hostsActuallyChecked +
                    "; probes=" + completed.attemptedTcpProbes + "; positive endpoints=" + completed.reachableHosts
            ))
            val changes = persistChanges(completed)
            DiscoveryResult(scope, completed.hostsActuallyChecked, positiveEndpoints.size, newAssets, missing, sessionId, changes)
        } catch (cancelled: CancellationException) {
            if (sessionId != 0L) {
                val session = cancelledOrFailedSession(sessionId, scope, started, DiscoveryStatus.CANCELLED, "Cancelled before completing the observation")
                dao.updateSession(session)
                dao.addChainedAuditEvent(AuditEventFactory.discovery(AuditEventCategory.DISCOVERY_CANCELLED, session, AuditOutcome.UNKNOWN, "Authorised discovery cancelled"))
            }
            throw cancelled
        } catch (error: Exception) {
            if (sessionId != 0L) {
                val session = cancelledOrFailedSession(sessionId, scope, started, DiscoveryStatus.FAILED, error.message ?: error.javaClass.simpleName)
                dao.updateSession(session)
                dao.addChainedAuditEvent(AuditEventFactory.discovery(AuditEventCategory.DISCOVERY_FAILED, session, AuditOutcome.FAILURE, "Authorised discovery failed", session.error ?: "unknown failure"))
            }
            throw error
        } finally {
            DiscoveryScanCoordinator.release()
        }
    }

    private suspend fun probeHost(sessionId: Long, ip: String): HostProbeResult {
        val now = System.currentTimeMillis()
        val results = ports.map { (port, _) ->
            val positive = probe(ip, port)
            DiscoveryObservationEntity(sessionId = sessionId, ipAddress = ip, port = port,
                positivelyObserved = positive, attempted = true, observedAt = now)
        }
        return HostProbeResult(ip, results)
    }

    private suspend fun cancelledOrFailedSession(
        id: Long, scope: String, started: Long, status: DiscoveryStatus, reason: String
    ): DiscoverySessionEntity {
        val recorded = dao.discoveryObservations(id)
        return session(id, scope, started, System.currentTimeMillis(), status, candidateAddresses = 0,
            records = recorded, reachable = recorded.filter { it.positivelyObserved }.map { it.ipAddress }.toSet().size,
            error = reason)
    }

    private fun session(
        id: Long,
        scope: String,
        started: Long,
        completedAt: Long,
        status: DiscoveryStatus,
        candidates: Int = 0,
        candidateAddresses: Int = candidates,
        records: List<DiscoveryObservationEntity>,
        reachable: Int,
        newAssets: Int = 0,
        serviceChanges: Int = 0,
        missing: Int = 0,
        error: String? = null
    ): DiscoverySessionEntity {
        val attempted = records.count { it.attempted }
        return DiscoverySessionEntity(
            id = id, siteId = siteId, scope = scope, startedAt = started, completedAt = completedAt, status = status,
            checkedHosts = candidates, reachableHosts = reachable, newAssets = newAssets,
            serviceChanges = serviceChanges, missingCandidates = missing, error = error,
            scanPolicy = policyFingerprint, observationsComplete = status == DiscoveryStatus.COMPLETED,
            discoveryMethod = discoveryMethod, candidateAddresses = candidateAddresses,
            hostsActuallyChecked = records.filter { it.attempted }.map { it.ipAddress }.toSet().size,
            attemptedTcpProbes = attempted,
            positiveTcpObservations = records.count { it.attempted && it.positivelyObserved },
            skippedTcpProbes = (candidates * ports.size - attempted).coerceAtLeast(0)
        )
    }

    private suspend fun persistChanges(completed: DiscoverySessionEntity): Int {
        val sessions = dao.sessionListForSite(siteId)
        val baseline = sessions.asSequence().filter { it.id != completed.id }.firstOrNull {
            it.status == DiscoveryStatus.COMPLETED && it.scope == completed.scope &&
                it.observationsComplete && it.scanPolicy == completed.scanPolicy &&
                it.discoveryMethod == completed.discoveryMethod
        }
        if (baseline == null) {
            dao.addAssetChanges(listOf(AssetChangeEntity(siteId = siteId, currentSessionId = completed.id, ipAddress = completed.scope,
                category = AssetChangeCategory.BASELINE_CREATED, detectedAt = completed.completedAt ?: completed.startedAt,
                explanation = "Baseline created from a completed authorised TCP check. A further comparable check is required to identify changes.")))
            return 0
        }
        val earlierEndpoints = sessions.filter {
            it.id != completed.id && it.id != baseline.id && it.status == DiscoveryStatus.COMPLETED &&
                it.scope == completed.scope && it.observationsComplete && it.scanPolicy == completed.scanPolicy &&
                it.discoveryMethod == completed.discoveryMethod
        }.flatMap { dao.discoveryObservations(it.id) }
            .filter { it.attempted && it.positivelyObserved }.mapTo(mutableSetOf()) { it.ipAddress }

        val changes = AssetChangeDetector.detect(
            DiscoverySnapshot(baseline, dao.discoveryObservations(baseline.id)),
            DiscoverySnapshot(completed, dao.discoveryObservations(completed.id)),
            earlierEndpoints
        )
        dao.addAssetChanges(changes.map { it.copy(siteId = siteId) })
        return changes.size
    }

    private companion object {
        fun tcpProbe(host: String, port: Int): Boolean = try {
            Socket().use { it.connect(InetSocketAddress(host, port), 350) }
            true
        } catch (_: Exception) {
            false
        }
    }
}
