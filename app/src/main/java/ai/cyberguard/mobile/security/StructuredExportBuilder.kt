package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssessmentSessionEntity
import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.FindingEntity
import ai.cyberguard.mobile.data.ImportedInventoryEntity
import org.json.JSONObject

/** Local JSONL export. Callers must explicitly share the returned text. */
object StructuredExportBuilder {
    fun jsonl(assessment: AssessmentSessionEntity?, assets: List<AssetEntity>, findings: List<FindingEntity>, importedInventory: List<ImportedInventoryEntity> = emptyList()): String = buildList {
        add(JSONObject().apply {
            put("record_type", "assessment")
            put("assessment_id", assessment?.id)
            put("approved_scope", assessment?.scope)
            put("assessment_status", assessment?.status)
            put("limitation", "Bounded authorised TCP observations only; not complete network visibility or identity proof.")
        }.toString())
        assets.forEach { asset -> add(JSONObject().apply {
            put("record_type", "asset")
            put("asset_id", asset.id); put("ip_address", asset.ipAddress); put("observed_name", asset.userName ?: asset.hostname)
            put("trusted", asset.trusted); put("last_seen", asset.lastSeen); put("source", asset.discoveryMethod)
        }.toString()) }
        importedInventory.forEach { row -> add(JSONObject().apply {
            put("record_type", "imported_inventory")
            put("provider", row.provider); put("batch_id", row.batchId); put("source_row", row.sourceRow)
            put("ip_address", row.ipAddress); put("declared_name", row.declaredName); put("declared_mac", row.declaredMac); put("declared_status", row.declaredStatus)
            put("limitation", "Provider-declared evidence; not identity proof and not merged with handset observations.")
        }.toString()) }
        findings.forEach { finding -> add(JSONObject().apply {
            put("record_type", "finding")
            put("finding_id", finding.id); put("severity", finding.severity.name); put("title", finding.title)
            put("detail", finding.detail); put("evidence", finding.evidence); put("resolved", finding.resolved)
        }.toString()) }
    }.joinToString("\n")

    fun csv(assessment: AssessmentSessionEntity?, assets: List<AssetEntity>, findings: List<FindingEntity>, importedInventory: List<ImportedInventoryEntity> = emptyList()): String = buildString {
        appendLine("record_type,record_id,scope_or_ip,name_or_title,status_or_severity,detail_or_source,evidence_or_limitation")
        appendRow("assessment", assessment?.id, assessment?.scope, null, assessment?.status, null, "Bounded authorised TCP observations only; not complete network visibility or identity proof.")
        assets.forEach { asset -> appendRow("asset", asset.id, asset.ipAddress, asset.userName ?: asset.hostname, if (asset.trusted) "TRUSTED" else "REVIEW_REQUIRED", asset.discoveryMethod, null) }
        importedInventory.forEach { row -> appendRow("imported_inventory", row.id, row.ipAddress, row.declaredName, row.declaredStatus, row.provider + " batch=" + row.batchId + " row=" + row.sourceRow, "Provider-declared evidence; not identity proof and not merged with handset observations.") }
        findings.forEach { finding -> appendRow("finding", finding.id, finding.assetIp, finding.title, finding.severity.name, finding.detail, finding.evidence) }
    }

    private fun StringBuilder.appendRow(vararg fields: Any?) {
        appendLine(fields.joinToString(",") { field -> csvField(field?.toString().orEmpty()) })
    }

    private fun csvField(value: String): String = "\"" + value.replace("\"", "\"\"") + "\""
}

