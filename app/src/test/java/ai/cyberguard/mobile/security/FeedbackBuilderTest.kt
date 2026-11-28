package ai.cyberguard.mobile.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FeedbackBuilderTest {
    @Test
    fun defaultFeedbackDoesNotIncludeProfileOrAssessmentData() {
        val feedback = FeedbackBuilder.build(
            message = "The summary was useful.",
            includeProfileContext = false,
            businessName = "Example Pub",
            operatorRole = "IT consultant / MSP"
        )

        assertTrue(feedback.contains("The summary was useful."))
        assertTrue(feedback.contains("No client, site, asset, finding, scan, or assessment data is included."))
        assertFalse(feedback.contains("Example Pub"))
        assertFalse(feedback.contains("IT consultant / MSP"))
    }

    @Test
    fun profileContextRequiresExplicitSelectionAndStillExcludesEvidence() {
        val feedback = FeedbackBuilder.build(
            message = "Please add CSV export.",
            includeProfileContext = true,
            businessName = "Example Pub",
            operatorRole = "IT consultant / MSP"
        )

        assertTrue(feedback.contains("Example Pub"))
        assertTrue(feedback.contains("IT consultant / MSP"))
        assertTrue(feedback.contains("No addresses, assets, findings, scans, or assessment evidence are included."))
    }
}
