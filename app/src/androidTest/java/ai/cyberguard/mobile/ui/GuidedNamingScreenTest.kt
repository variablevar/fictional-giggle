package ai.cyberguard.mobile.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.AssetStatus
import ai.cyberguard.mobile.ui.navigation.GuidedNamingContent
import ai.cyberguard.mobile.ui.theme.CyberGuardTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class GuidedNamingScreenTest {
    @get:Rule val compose = createComposeRule()

    private fun asset(id: Long, ip: String, hostname: String? = null, vendor: String? = null) = AssetEntity(
        id = id, ipAddress = ip, hostname = hostname, classification = vendor,
        firstSeen = 1L, lastSeen = 2L, status = AssetStatus.REACHABLE,
        services = "http", discoveryMethod = "test", trusted = false
    )

    @Test fun namingAdeviceCallsBackWithTheEnteredName() {
        var named: Pair<Long, String>? = null
        compose.setContent {
            CyberGuardTheme {
                GuidedNamingContent(devices = listOf(asset(7L, "192.168.1.50", vendor = "Vendor (OUI): TP-Link")), onBack = {}) { asset, name ->
                    named = asset.id to name
                }
            }
        }
        compose.onNodeWithTag("naming_confirm_7").assertIsNotEnabled()
        compose.onNodeWithTag("naming_input_7").performTextInput("Bar till")
        compose.onNodeWithTag("naming_confirm_7").performClick()
        assertEquals(7L to "Bar till", named)
    }

    @Test fun vendorHintIsShownInPlainLanguage() {
        compose.setContent {
            CyberGuardTheme {
                GuidedNamingContent(devices = listOf(asset(3L, "192.168.1.60", vendor = "Vendor (OUI): Google")), onBack = {}) { _, _ -> }
            }
        }
        compose.onNodeWithText("looks like Google equipment", substring = true).assertIsDisplayed()
    }

    @Test fun emptyListShowsAllNamedState() {
        compose.setContent {
            CyberGuardTheme {
                GuidedNamingContent(devices = emptyList(), onBack = {}) { _, _ -> }
            }
        }
        compose.onNodeWithText("No devices waiting for review", substring = true).assertIsDisplayed()
    }

    @Test fun namingExplainerDoesNotPromiseSafety() {
        compose.setContent {
            CyberGuardTheme {
                GuidedNamingContent(devices = listOf(asset(1L, "192.168.1.70")), onBack = {}) { _, _ -> }
            }
        }
        compose.onNodeWithText("does not prove a device is safe", substring = true).assertIsDisplayed()
    }
}
