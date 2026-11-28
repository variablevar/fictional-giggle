package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.*
import org.junit.Assert.*
import org.junit.Test

class SmartAlertRuleEngineTest {
    @Test fun newEndpointCreatesOneFactualAlert() {
        val change = AssetChangeEntity(id = 4, siteId = 3, currentSessionId = 2, baselineSessionId = 1, ipAddress = "192.168.1.9", category = AssetChangeCategory.NEW_OBSERVATION, detectedAt = 1, explanation = "Observed")
        val alert = SmartAlertRuleEngine.evaluateChanges(listOf(change)).single()
        assertEquals(SmartAlertCategory.NEW_ENDPOINT, alert.category)
        assertEquals(3, alert.siteId)
        assertEquals("asset_change:4", alert.evidenceReference)
        assertTrue(alert.detail.contains("not proof"))
    }

    @Test fun incompleteOrBaselineChangesDoNotCreateAlerts() {
        val baseline = AssetChangeEntity(id = 1, currentSessionId = 1, ipAddress = "192.168.1.0/24", category = AssetChangeCategory.BASELINE_CREATED, detectedAt = 1, explanation = "baseline")
        assertTrue(SmartAlertRuleEngine.evaluateChanges(listOf(baseline)).isEmpty())
    }

    @Test fun highSeverityIdsRemainEvidenceLinked() {
        val finding = FindingEntity(id = 8, siteId = 5, type = FindingType.SECURITY_ALERT, severity = FindingSeverity.HIGH, title = "sensor", detail = "d", createdAt = 1)
        val alert = SmartAlertRuleEngine.highSeverityIds(listOf(finding)).single()
        assertEquals(SmartAlertCategory.HIGH_SEVERITY_IDS_EVENT, alert.category)
        assertEquals(5, alert.siteId)
        assertEquals("finding:8", alert.evidenceReference)
    }
}
