package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*
import org.json.JSONObject
import java.security.MessageDigest

data class ParsedEvent(
    val dedupeKey: String, val timestamp: String, val eventType: String, val signatureId: String,
    val signature: String, val originalPriority: Int, val severity: FindingSeverity,
    val sourceIp: String, val sourcePort: Int?, val destinationIp: String, val destinationPort: Int?,
    val protocol: String, val sensor: String, val rawReference: String
)

object NetworkScopeValidator {
    private val privatePrefixes = listOf("10.", "192.168.").plus((16..31).map { "172.$it." })
    fun isPrivateIpv4(address: String): Boolean = privatePrefixes.any(address::startsWith)
    fun isApprovedScope(scope: String): Boolean {
        val parts = scope.split("/")
        return parts.size == 2 && isPrivateIpv4(parts[0]) && parts[1].toIntOrNull() in 16..30
    }
    fun hosts(scope: String, limit: Int = 254): List<String> {
        require(isApprovedScope(scope))
        val (address, bitsText) = scope.split("/")
        val bits = bitsText.toInt()
        val value = address.split(".").fold(0L) { acc, part -> (acc shl 8) or part.toLong() }
        val mask = (-1L shl (32 - bits)) and 0xffffffffL
        val start = (value and mask) + 1
        val end = ((value and mask) or (0xffffffffL ushr bits)) - 1
        return (start..minOf(end, start + limit - 1)).map { listOf((it shr 24) and 255, (it shr 16) and 255, (it shr 8) and 255, it and 255).joinToString(".") }
    }

    /** Total usable addresses in the approved range, regardless of the enumeration cap. */
    fun hostCapacity(scope: String): Long {
        require(isApprovedScope(scope))
        val bits = scope.split("/")[1].toInt()
        return (1L shl (32 - bits)) - 2
    }
}

object EventParser {
    fun parse(line: String, reference: String = "Imported EVE file", sensor: String = "Imported EVE file"): ParsedEvent? {
        return try {
            val source = JSONObject(line)
            if (source.optString("event_type") != "alert") return null
            val alert = source.optJSONObject("alert") ?: return null
            val timestamp = source.optString("timestamp")
            val id = alert.optString("signature_id")
            val signature = alert.optString("signature")
            val src = source.optString("src_ip")
            val dst = source.optString("dest_ip")
            if (timestamp.isBlank() || id.isBlank() || signature.isBlank() || src.isBlank() || dst.isBlank()) return null
            val priority = alert.optInt("severity", 3)
            val sourcePort = source.takeIf { it.has("src_port") }?.optInt("src_port")
            val destinationPort = source.takeIf { it.has("dest_port") }?.optInt("dest_port")
            val protocol = source.optString("proto").take(16)
            val identity = listOf(timestamp, id, src, sourcePort ?: "", dst, destinationPort ?: "", protocol, signature).joinToString("|")
            ParsedEvent(sha256(identity), timestamp, "alert", id.take(64), signature.take(500), priority, severity(priority), src.take(100), sourcePort, dst.take(100), destinationPort, protocol, sensor.take(100), reference.take(500))
        } catch (_: Exception) { null }
    }

    /** Suricata priority 1→critical, 2→high, 3→medium, 4+→low. */
    fun severity(priority: Int) = when (priority) { 1 -> FindingSeverity.CRITICAL; 2 -> FindingSeverity.HIGH; 3 -> FindingSeverity.MEDIUM; else -> FindingSeverity.LOW }
    private fun sha256(value: String) = MessageDigest.getInstance("SHA-256").digest(value.toByteArray()).joinToString("") { "%02x".format(it) }
}

interface SecurityAnalyst {
    fun analyseIncident(events: List<SecurityEventEntity>): String
    fun summariseFindings(findings: List<FindingEntity>): String
    fun recommendActions(incident: IncidentEntity): String
}

class RuleBasedSecurityAnalyst : SecurityAnalyst {
    override fun analyseIncident(events: List<SecurityEventEntity>): String {
        val endpoints = events.map { it.sourceIp + " → " + it.destinationIp }.distinct().joinToString()
        return "Observed ${events.size} correlated IDS alert record(s) involving $endpoints. This may be suspicious because the same rule and endpoints repeated; it is not a confirmed compromise or cyberattack. Confirm against source sensor evidence and endpoint context."
    }
    override fun summariseFindings(findings: List<FindingEntity>) = "${findings.size} unresolved local finding(s), ordered by recorded severity."
    override fun recommendActions(incident: IncidentEntity) = "Review evidence references ${incident.evidence}, validate affected asset ownership, and preserve source sensor records before containment."
}

object IncidentCorrelator {
    /** Key requires the same rule and both endpoints; IP alone never correlates events. */
    fun correlationKey(event: ParsedEvent) = "${event.signatureId}|${event.sourceIp}:${event.sourcePort ?: 0}|${event.destinationIp}:${event.destinationPort ?: 0}"
    fun toIncident(events: List<SecurityEventEntity>, now: Long = System.currentTimeMillis()): IncidentEntity = fromEvents(events, null, now)

    fun fromEvents(events: List<SecurityEventEntity>, existing: IncidentEntity? = null, now: Long = System.currentTimeMillis()): IncidentEntity {
        require(events.isNotEmpty())
        val first = events.first()
        val analyst = RuleBasedSecurityAnalyst()
        val provisional = IncidentEntity(
            id = existing?.id ?: 0, siteId = existing?.siteId ?: first.siteId, correlationKey = "${first.signatureId}|${first.sourceIp}:${first.sourcePort ?: 0}|${first.destinationIp}:${first.destinationPort ?: 0}",
            severity = events.maxBy { it.severity.ordinal }.severity, title = first.signature, eventCount = events.size,
            firstSeen = existing?.firstSeen ?: now, lastSeen = now, evidence = events.joinToString(",") { it.id.toString() },
            interpretation = "", confidence = "Medium: rule match plus repeated observations; verify sensor context.",
            recommendedAction = "", status = existing?.status ?: IncidentStatus.NEW, notes = existing?.notes ?: ""
        )
        return provisional.copy(interpretation = analyst.analyseIncident(events), recommendedAction = analyst.recommendActions(provisional))
    }
}