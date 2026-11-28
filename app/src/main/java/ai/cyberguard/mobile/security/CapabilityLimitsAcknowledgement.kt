package ai.cyberguard.mobile.security

/**
 * First-use acknowledgement for capabilities that Android cannot provide on an
 * unrooted handset. This is deliberately separate from approval of each scan scope.
 */
object CapabilityLimitsAcknowledgement {
    const val MESSAGE = "CyberGuard checks only the named private range and approved TCP ports. It cannot passively observe traffic, identify every device, prove ownership, or establish that a network is safe. Background monitoring is best effort and is not continuous surveillance. Continue only for a network you own or are authorised to assess."

    fun isRequired(hasAcknowledged: Boolean): Boolean = !hasAcknowledged
}
