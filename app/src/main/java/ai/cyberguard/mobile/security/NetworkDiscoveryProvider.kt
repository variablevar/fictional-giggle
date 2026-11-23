package ai.cyberguard.mobile.security

enum class DiscoveryEvidenceKind { TCP_RESPONSE, DNS_SD_ADVERTISEMENT, SSDP_ADVERTISEMENT, ROUTER_REPORTED, OPERATOR_DECLARED, LOCAL_NETWORK_CONTEXT }
enum class TopologyEdgeKind { ROUTER_REPORTED_ATTACHMENT, SWITCH_REPORTED_PORT, LLDP_REPORTED_NEIGHBOUR, OPERATOR_CONFIRMED, INFERRED_SAME_SUBNET, UNKNOWN_ATTACHMENT }

data class ProviderCapability(
    val providerId: String,
    val mechanism: String,
    val available: Boolean,
    val administratorAuthorisationRequired: Boolean,
    val supportedEvidence: Set<DiscoveryEvidenceKind>,
    val limitation: String
)

data class EnrichedDeviceObservation(
    val address: String,
    val ipv6Addresses: Set<String> = emptySet(),
    val hostname: String? = null,
    val macAddress: String? = null,
    val manufacturer: String? = null,
    val model: String? = null,
    val operatingSystem: String? = null,
    val source: DiscoveryEvidenceKind,
    val observedAt: Long,
    val confidence: Int,
    val limitation: String
)

data class NetworkTopologyEdge(
    val from: String,
    val to: String,
    val type: TopologyEdgeKind,
    val source: DiscoveryEvidenceKind,
    val observedAt: Long,
    val limitation: String
)

interface NetworkDiscoveryProvider {
    val capability: ProviderCapability
    suspend fun discover(): List<EnrichedDeviceObservation>
    fun cancel()
}

/** Future authenticated, read-only router/controller integration boundary. */
interface NetworkInventoryAdapter {
    val adapterId: String
    val requiresAdministratorAuthorisation: Boolean
    suspend fun capabilities(): Set<String>
    suspend fun listRouterReportedClients(): List<EnrichedDeviceObservation>
    suspend fun topologyEdges(): List<NetworkTopologyEdge>
}
