package ai.cyberguard.mobile.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.test.ext.junit.runners.AndroidJUnit4
import ai.cyberguard.mobile.data.DiscoveryStatus
import ai.cyberguard.mobile.security.DiscoveryResults
import ai.cyberguard.mobile.security.EndpointResult
import ai.cyberguard.mobile.security.OwnershipReviewState
import ai.cyberguard.mobile.security.SecurityAttentionState
import ai.cyberguard.mobile.ui.navigation.DiscoveryResultsContent
import ai.cyberguard.mobile.ui.theme.CyberGuardTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DiscoveryResultsScreenTest {
    @get:Rule val compose = createComposeRule()

    private fun results(
        status: DiscoveryStatus = DiscoveryStatus.COMPLETED,
        complete: Boolean = true,
        truncated: Boolean = false,
        capacity: Long? = 254L,
        endpoints: List<EndpointResult> = listOf(
            EndpointResult(
                ipAddress = "192.168.1.10", serviceNames = listOf("http", "https"),
                assetId = 5L, ownership = OwnershipReviewState.REVIEWED_TRUSTED,
                attention = SecurityAttentionState.NO_CURRENT_FLAGGED_FINDINGS, newlyObserved = false
            ),
            EndpointResult(
                ipAddress = "192.168.1.20", serviceNames = listOf("ssh"),
                assetId = 9L, ownership = OwnershipReviewState.REVIEW_REQUIRED,
                attention = SecurityAttentionState.REVIEW_RECOMMENDED, newlyObserved = true
            )
        )
    ) = DiscoveryResults(
        sessionId = 7L, scope = "192.168.0.0/16", status = status, coverageComplete = complete,
        candidates = 254, authorisedRangeAddresses = capacity, enumerationTruncated = truncated,
        hostsChecked = 254, attemptedProbes = 1016, positiveProbes = 3,
        endpoints = endpoints, changeCount = 1, newlyObservedCount = 1,
        limitation = "fixture limitation"
    )

    private fun show(
        value: DiscoveryResults,
        onEndpointClick: (EndpointResult) -> Unit = {}
    ) {
        compose.setContent {
            CyberGuardTheme {
                DiscoveryResultsContent(
                    results = value, onBack = {}, onEndpointClick = onEndpointClick,
                    onAssetChanges = {}, onFindings = {}, onAudit = {}
                )
            }
        }
    }

    @Test fun completeSessionShowsCoverageAndEndpoints() {
        show(results())
        compose.onNodeWithTag("results_plain_summary").assertIsDisplayed()
        compose.onNodeWithText("2 devices answered on your network.", substring = true).assertIsDisplayed()
        compose.onNodeWithText("1 still need naming so you know what they are", substring = true).assertIsDisplayed()
        compose.onNodeWithTag("discovery_results_summary").assertIsDisplayed()
        compose.onNodeWithText("Coverage recorded · comparable with future complete checks", substring = true).assertIsDisplayed()
        compose.onNodeWithTag("discovery_results_list").performScrollToNode(hasTestTag("endpoint_192.168.1.10"))
        compose.onNodeWithTag("endpoint_192.168.1.10").assertIsDisplayed()
        compose.onNodeWithTag("discovery_results_list").performScrollToNode(hasTestTag("endpoint_192.168.1.20"))
        compose.onNodeWithTag("endpoint_192.168.1.20").assertIsDisplayed()
        compose.onNodeWithText("NEW").assertIsDisplayed()
        compose.onNodeWithText("Current ownership: review required", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Observed in this check · responding services: ssh", substring = true).assertIsDisplayed()
    }

    @Test fun truncatedEnumerationIsExplained() {
        show(results(truncated = true, capacity = 65534L))
        compose.onNodeWithText("first 254 of 65534 usable addresses", substring = true).assertIsDisplayed()
        compose.onNodeWithText("No conclusions apply to addresses outside the checked set", substring = true).assertIsDisplayed()
    }

    @Test fun partialSessionIsNotPresentedAsComplete() {
        show(results(status = DiscoveryStatus.FAILED, complete = false,
            endpoints = listOf(
                EndpointResult("192.168.1.30", listOf("https"), 3L,
                    OwnershipReviewState.UNKNOWN, SecurityAttentionState.INSUFFICIENT_EVIDENCE, false)
            )))
        compose.onNodeWithText("Partial or failed check — coverage is incomplete", substring = true).assertIsDisplayed()
        compose.onNodeWithTag("discovery_results_list").performScrollToNode(hasTestTag("endpoint_192.168.1.30"))
        compose.onNodeWithText("Current security flags: insufficient evidence", substring = true).assertIsDisplayed()
    }

    @Test fun technicalDetailsAreProgressivelyDisclosed() {
        show(results())
        compose.onNodeWithText("Technical details").assertIsDisplayed().performClick()
        compose.onNodeWithText("Approved range: 192.168.0.0/16", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Approved TCP checks: 1016", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Hide technical details").assertIsDisplayed()
    }

    @Test fun endpointClickReportsTheCorrectAsset() {
        var clicked: EndpointResult? = null
        show(results()) { clicked = it }
        compose.onNodeWithTag("discovery_results_list").performScrollToNode(hasTestTag("endpoint_192.168.1.20"))
        compose.onNodeWithTag("endpoint_192.168.1.20").performClick()
        assertEquals(9L, clicked?.assetId)
        assertEquals("192.168.1.20", clicked?.ipAddress)
    }

    @Test fun emptyEndpointsShowHonestEmptyState() {
        show(results(endpoints = emptyList()))
        compose.onNodeWithTag("discovery_results_list").performScrollToNode(hasText("No positive endpoint responses", substring = true))
        compose.onNodeWithText("No positive endpoint responses", substring = true).assertIsDisplayed()
        compose.onNodeWithTag("discovery_results_list").performScrollToNode(hasText("does not prove the network has no connected devices", substring = true))
        compose.onNodeWithText("does not prove the network has no connected devices", substring = true).fetchSemanticsNode()
    }
}
