package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.DiscoveryStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PlainEnglishPresenterTest {
    private fun results(
        endpoints: Int,
        complete: Boolean = true,
        truncated: Boolean = false,
        capacity: Long? = 254L,
        newCount: Int = 0,
        needNaming: Int = 0
    ): DiscoveryResults {
        val list = (1..endpoints).map { i ->
            EndpointResult(
                ipAddress = "192.168.1.$i", serviceNames = emptyList(), assetId = i.toLong(),
                ownership = if (i <= endpoints - needNaming) OwnershipReviewState.REVIEWED_TRUSTED else OwnershipReviewState.REVIEW_REQUIRED,
                attention = SecurityAttentionState.NO_CURRENT_FLAGGED_FINDINGS, newlyObserved = i > endpoints - newCount
            )
        }
        return DiscoveryResults(
            sessionId = 1L, scope = "192.168.1.0/24",
            status = if (complete) DiscoveryStatus.COMPLETED else DiscoveryStatus.FAILED,
            coverageComplete = complete, candidates = 254, authorisedRangeAddresses = capacity,
            enumerationTruncated = truncated, hostsChecked = 254, attemptedProbes = 1016,
            positiveProbes = endpoints, endpoints = list, changeCount = newCount,
            newlyObservedCount = newCount, limitation = "fixture"
        )
    }

    @Test fun foundDevicesAreCountedInPlainEnglish() {
        assertEquals("12 devices answered on your network.", PlainEnglishPresenter.resultsSummary(results(12)))
        assertEquals("1 device answered on your network.", PlainEnglishPresenter.resultsSummary(results(1)))
    }

    @Test fun emptyCompleteCheckNeverClaimsEmptyNetwork() {
        val summary = PlainEnglishPresenter.resultsSummary(results(0))
        assertTrue(summary.contains("does not prove the network is empty"))
    }

    @Test fun incompleteCheckSaysSo() {
        assertTrue(PlainEnglishPresenter.resultsSummary(results(3, complete = false)).contains("did not finish"))
    }

    @Test fun changesSummaryNamesNewAndUnnamedDevices() {
        assertEquals("2 new since your last comparable check · 3 still need naming so you know what they are.",
            PlainEnglishPresenter.changesSummary(results(8, newCount = 2, needNaming = 3)))
        assertNull(PlainEnglishPresenter.changesSummary(results(4)))
    }

    @Test fun coverageNoteExplainsTruncationAndCompletion() {
        assertTrue(PlainEnglishPresenter.coverageNote(results(4, truncated = true, capacity = 65534L)).contains("first 254 of 65534"))
        assertTrue(PlainEnglishPresenter.coverageNote(results(4, complete = false)).contains("partial"))
        assertEquals("We checked 254 addresses on your network.", PlainEnglishPresenter.coverageNote(results(4)))
    }

    @Test fun consentTextNamesNetworkScopeAndKeepsAuthorisationExplicit() {
        val text = PlainEnglishPresenter.consentText("TheCrownInn", "192.168.50.0/24", "Crown Inn - Main Site")
        assertTrue(text.contains("'Crown Inn - Main Site'"))
        assertTrue(text.contains("'TheCrownInn'"))
        assertTrue(text.contains("192.168.50.0/24"))
        assertTrue(text.contains("own or manage"))
        assertTrue(PlainEnglishPresenter.consentText(null, "10.0.0.0/24").contains("this network"))
    }

    @Test fun scanCompletionLineIsPlainAndAccurate() {
        assertEquals(
            "Checked 254 addresses: 12 device(s) answered — 2 new, 3 to name.",
            PlainEnglishPresenter.scanCompletionLine(254, 12, 2, 3)
        )
        assertEquals("Checked 254 addresses: 5 device(s) answered.", PlainEnglishPresenter.scanCompletionLine(254, 5, 0, 0))
    }
}
