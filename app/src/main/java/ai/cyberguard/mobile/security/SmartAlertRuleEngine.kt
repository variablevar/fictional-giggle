package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*

object SmartAlertRuleEngine {
    fun evaluateChanges(changes: List<AssetChangeEntity>): List<SmartAlertEntity> =
        changes.mapNotNull { change ->
            when (change.category) {
                AssetChangeCategory.NEW_OBSERVATION -> SmartAlertEntity(
                    siteId = change.siteId,
                    ruleId = "new_endpoint_v1", category = SmartAlertCategory.NEW_ENDPOINT,
                    severity = SmartAlertSeverity.WARNING, title = "New endpoint observed on approved network",
                    detail = "Review ownership of " + change.ipAddress + ". This is an endpoint observation, not proof of a new physical device.",
                    evidenceReference = "asset_change:" + change.id, endpointIp = change.ipAddress, createdAt = change.detectedAt
                )
                AssetChangeCategory.ENDPOINT_NOT_OBSERVED -> SmartAlertEntity(
                    siteId = change.siteId,
                    ruleId = "endpoint_not_observed_v1", category = SmartAlertCategory.ENDPOINT_NOT_OBSERVED,
                    severity = SmartAlertSeverity.INFO, title = "Previously observed endpoint not seen in this check",
                    detail = change.explanation, evidenceReference = "asset_change:" + change.id,
                    endpointIp = change.ipAddress, createdAt = change.detectedAt
                )
                AssetChangeCategory.SERVICE_OBSERVED, AssetChangeCategory.SERVICE_NOT_OBSERVED -> SmartAlertEntity(
                    siteId = change.siteId,
                    ruleId = "service_change_v1", category = SmartAlertCategory.SERVICE_CHANGE,
                    severity = SmartAlertSeverity.INFO, title = "Approved TCP service observation changed",
                    detail = change.explanation, evidenceReference = "asset_change:" + change.id,
                    endpointIp = change.ipAddress, createdAt = change.detectedAt
                )
                else -> null
            }
        }

    fun highSeverityIds(findings: List<FindingEntity>): List<SmartAlertEntity> =
        findings.filter { !it.resolved && it.type == FindingType.SECURITY_ALERT && it.severity in setOf(FindingSeverity.HIGH, FindingSeverity.CRITICAL) }
            .map { finding -> SmartAlertEntity(
                siteId = finding.siteId,
                ruleId = "high_severity_ids_v1", category = SmartAlertCategory.HIGH_SEVERITY_IDS_EVENT,
                severity = SmartAlertSeverity.HIGH, title = "High-severity sensor finding requires review",
                detail = "Imported sensor evidence requires investigation; it does not alone confirm compromise.",
                evidenceReference = "finding:" + finding.id, endpointIp = finding.assetIp, createdAt = finding.createdAt
            ) }
}
