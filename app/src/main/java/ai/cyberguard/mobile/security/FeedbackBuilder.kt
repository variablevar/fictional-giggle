package ai.cyberguard.mobile.security

/** Creates a local feedback draft; it never collects or sends anything itself. */
object FeedbackBuilder {
    fun build(
        message: String,
        includeProfileContext: Boolean,
        businessName: String,
        operatorRole: String
    ): String = buildString {
        appendLine("CyberGuard AI feedback")
        appendLine()
        appendLine(message.trim())
        appendLine()
        if (includeProfileContext) {
            appendLine("Optional operator-selected profile context:")
            appendLine("Client/site profile: $businessName")
            appendLine("Operating role: $operatorRole")
            append("No addresses, assets, findings, scans, or assessment evidence are included.")
        } else {
            append("No client, site, asset, finding, scan, or assessment data is included.")
        }
    }
}
