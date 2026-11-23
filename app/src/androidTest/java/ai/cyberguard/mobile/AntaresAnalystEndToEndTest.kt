package ai.cyberguard.mobile

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AntaresAnalystEndToEndTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    @Test fun importedAntaresLoadsAndReceivesAnalystQuestion() {
        val question = "What security findings do we currently have, and what evidence supports them?"
        compose.onNodeWithContentDescription("Settings").performClick()
        compose.onNodeWithText("Local AI model").assertIsDisplayed()
        if (compose.onAllNodesWithText("Load Local AI").fetchSemanticsNodes().isNotEmpty()) {
            compose.onNodeWithText("Load Local AI").performClick()
        }
        compose.waitUntil(timeoutMillis = 20_000) {
            compose.onAllNodesWithText("Local AI loaded; evidence remains independently validated.").fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithContentDescription("Security Analyst").performClick()
        compose.onNodeWithText("Local AI · evidence-bounded").assertIsDisplayed()
        val existingAssistant = compose.onAllNodesWithTag("analyst_message_analyst", useUnmergedTree = true).fetchSemanticsNodes().size
        compose.onNodeWithTag("analyst_question_input").performTextInput(question)
        compose.onNodeWithTag("analyst_send").performClick()
        compose.waitUntil(timeoutMillis = 180_000) {
            compose.onAllNodesWithTag("analyst_message_analyst", useUnmergedTree = true).fetchSemanticsNodes().size > existingAssistant
        }
        compose.onNodeWithText(question).assertIsDisplayed()
    }
}
